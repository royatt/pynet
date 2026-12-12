# pynet tutorial

This tutorial walks through both halves of `pynet`:

- **Part A** — the rootless firewall harness: real kernel TCP sessions
  behind a UNIX-socket firewall, with a pluggable encapsulation pipeline.
- **Part B** — the mock Wi-Fi toolkit: WPA2-PSK handshake and CCMP data
  over a pluggable air link.
- **Part C** — running the suite, benchmarks, and the CLI.

All examples assume the package is installed (see
[index.md](index.md#running-the-suite)).

---

## Part A: the firewall harness

The harness spawns two unprivileged endpoint processes (user + network
namespaces, virtual TAPs), bridges raw L2 frames between them through
your firewall's UNIX socket, and hands you plain Python stream sockets
for the TCP session.  Your firewall only ever sees encapsulated frames.

### A1: talk to a firewall directly

The minimal surface is a UNIX-socket client plus verdict protocol: send
one frame, get back `1 byte verdict (0x01 = pass, 0x00 = drop) || echoed
frame`.

```python
from pynet import FirewallClient, MockFirewall

with MockFirewall("/tmp/firewall") as fw:      # conntrack mock for tests
    with FirewallClient("/tmp/firewall") as client:
        valid, echo = client.send_packet(frame)
        assert valid is True
        assert echo == frame
```

`MockFirewall` is a stand-in conntracker for development; swap it for
your real C binary's socket path in production runs.  `FirewallClient`
also works over `SOCK_DGRAM` (`sock_type=socket.SOCK_DGRAM`).

### A2: build an encapsulation pipeline

`HeaderPipeline` wraps each raw L2 frame before it hits the firewall and
unwraps it on the way back.  Layers apply in order: PPPoE, then VLAN
tags, then EtherIP, then an optional custom mutator.

```python
from pynet import HeaderPipeline, PPPoEHeader, VlanTag, EtherIPHeader

pipeline = HeaderPipeline(
    pppoe=PPPoEHeader(session_id=0x1234),
    vlan_tags=[VlanTag(vid=100, pcp=3)],       # add a second tag for
    etherip=EtherIPHeader(src_ip="192.168.100.1",   # 802.1ad Q-in-Q
                          dst_ip="192.168.100.2"),  # optional tunnel
    mutator=lambda f: f,                        # fuzzing hook: any callable
)
```

### A3: run a full TCP session

`FirewallBridge` ties it together: endpoints, TAPs, the bridge loop, and
stats.  `start_session()` signals both endpoints and waits for readiness,
returning ordinary Python sockets:

```python
from pynet import FirewallBridge, HeaderPipeline, VlanTag

with FirewallBridge(firewall_socket_path="/tmp/firewall",
                    pipeline=HeaderPipeline(vlan_tags=[VlanTag(vid=100)])) as bridge:
    cli, srv = bridge.start_session(port=8080)

    cli.sendall(b"USER_PAYLOAD" * 10000)   # hundreds of real TCP packets
    assert srv.recv(65536) == b"USER_PAYLOAD" * 10000
    srv.sendall(b"RESPONSE")
    assert cli.recv(1024) == b"RESPONSE"

    stats = bridge.stats
    assert stats.valid_packets > 100
    assert stats.dropped_packets == 0
```

`BridgeStats` counts `client_to_server_pkts`, `server_to_client_pkts`,
`valid_packets`, `dropped_packets` (and `total_packets`).  Dropped
frames are counted, never forwarded — that is how you assert drop
behavior.  `bridge.error` carries the first endpoint failure for
diagnostics; failures raise loudly rather than hanging.

---

## Part B: the mock Wi-Fi toolkit

`pynet.wifi` implements the air side in Python: `MockAP` (BSS hub) and
`MockSTA` (station) speak raw 802.11 frames — beacons, auth, assoc,
EAPOL 4-way, CCMP-encrypted data — over a **transport** (see B3).  The
wire contract itself is specified in
[wifi-mock-protocol.md](wifi-mock-protocol.md).

### B1: first handshake

The simplest setup is a socketpair (both air ends pre-connected) plus a
socket-pair **uplink** standing in for a TAP:

```python
import socket

from pynet.wifi.ap import MockAP
from pynet.wifi.client import MockSTA
from pynet.wifi.uplink import Uplink

air_ap, air_sta = socket.socketpair()
up_ap, up_wired = Uplink.pair()

ap = MockAP(sock=air_ap, uplink=up_ap, beacon_interval=0.02)
sta = MockSTA(sock=air_sta)          # defaults: ssid b"pynet-mock",
ap.start()                           # passphrase "pynet-pass" — must
sta.start()                          # match on both sides

assert sta.wait_handshake(5.0)       # assoc + full 4-way handshake
assert sta.state == "secured"
```

`wait_handshake` blocks until the 4-way completes (or times out,
returning `False` — check `sta.error`/`ap.error` for the cause).  The AP
side confirms via `ap.session_info(sta.addr)`: AID, PMK/TK/GTK, and a
`secured` flag.

### B2: move data both ways

The uplink side is driven by the AP's loop thread, so read it with a
short poll (same pattern as the test suite).  The AP also marks the
session *secured* one frame after the STA completes M4, so wait for
that before pushing data:

```python
import time


def _wait_for(pred, timeout=2.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if pred():
            return True
        time.sleep(0.01)
    return False


def _read_uplink(up, timeout=2.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            return up.read()
        except BlockingIOError:
            time.sleep(0.01)
    return None


assert _wait_for(lambda: (ap.session_info(sta.addr) or {}).get("secured"))

eth = bytes.fromhex("02ab000000cd") + sta.addr + b"\x08\x00" + b"hi"

sta.send_ethernet(eth)                # CCMP-encrypted STA -> AP -> uplink
assert _read_uplink(up_wired) == eth  # decrypted on the wired side

back = sta.addr + bytes.fromhex("02ab000000cd") + b"\x08\x00" + b"ho"
up_wired.send(back)                   # unicast to the STA: GTK on the air
assert sta.wait_data(2.0)
assert sta.poll_data() == [back]      # decrypted at the station
```

Uplink→air unicast frames are delivered only to the station whose
address matches the Ethernet destination (broadcast/multicast fan out
under the GTK); the mock is a hub — no MAC learning, no filtering.

`send_ethernet` requires the STA to be associated (`secured` or open);
otherwise it raises `StateError`.  Frames too short to carry MAC
addresses raise `FrameError`.

### B3: transports

`MockAP`/`MockSTA` take exactly one air-link source — `socket_path=`,
`sock=`, or `transport=` (anything else is a `ConfigError`):

```python
from pynet.wifi.transport import TcpTransport, UnixPathTransport

# (a) UNIX path: AP listens, STA connects.
ap = MockAP(socket_path="/tmp/air.sock")
sta = MockSTA(socket_path="/tmp/air.sock")

# (b) kernel TCP: real AF_INET stack — exercises TCP segmentation
#     and buffering instead of a socketpair.  port=0 => ephemeral.
ap_tr = TcpTransport(port=0)
ap = MockAP(transport=ap_tr)
ap.start()
sta = MockSTA(transport=TcpTransport("127.0.0.1", ap_tr.port))

# (c) pre-connected sockets (socketpair) — see B1.
```

`MockAP` stays single-BSS: compose a "multi-BSS" scenario by running
several `MockAP`s, each with its own transport.  Role logic is
transport-agnostic — everything above the MAC layer is identical.

### B4: wired uplink

`Uplink` wraps either end of a `socketpair()` (`Uplink.pair()`) or a
pre-created TAP fd (`Uplink(fd=...)`).  The AP bridges decrypted
Ethernet between air and uplink; stats (`ap.stats()["air_to_uplink"]`,
`uplink_to_air`, `uplink_dropped`) account for every frame.  Sustained
throughput is ≥10 Mbps in-process; the pacing scheme that gets there is
documented in [wifi-mock-protocol.md §9](wifi-mock-protocol.md).

### B5: configuration dataclasses

`APConfig`/`STAConfig` capture every tunable and can reproduce
constructor kwargs — useful for parameterized tests:

```python
from pynet.wifi.config import APConfig, STAConfig

cfg = APConfig(ssid=b"guest", passphrase="secret", beacon_interval=0.05)
ap = MockAP(**cfg.to_kwargs())
```

### B6: hooks

`ap.hooks` / `sta.hooks` are `HookRegistry`s (`add`/`remove`/`fire`).
Firing never raises and snapshots the listener list, so handlers may
safely mutate.  Useful events:

| Side | Events |
| --- | --- |
| AP | `associate(sta_addr)`, `deauth(sta_addr, reason)`, `handshake(sta_addr)`, `send(frame)`, `frame(frame)` |
| STA | `state(new_state)`, `deauth(reason)`, `beacon(parsed)`, `data(eth)`, `send(frame)`, `frame(frame)` |

```python
seen = []
sta.hooks.add("state", seen.append)
# seen now tracks every state transition the station goes through
```

### B7: raw frame injection

`inject_raw` delivers a hand-crafted frame through the *normal receive
path* (hooks included) without hand-rolling the length-prefix wire
format — for hostile/malformed-frame tests:

```python
sta.inject_raw(beacon_bytes)          # STA side
ap.inject_raw(link, frame)            # AP side, per air link (ap.links())
```

Delivery happens on the loop thread, not synchronously; both raise
`StateError` if the role is not running.

### B8: open networks

Pass `passphrase=None` for an open BSS: no RSN IE, no CCMP — data flies
in the clear, and `send_ethernet`/receive skip encryption entirely.

```python
ap = MockAP(sock=air_ap, passphrase=None)
sta = MockSTA(sock=air_sta, passphrase=None)
```

---

## Part C: tests, benchmarks, CLI

```bash
uv run pytest                    # full suite (any warning fails the run)
uv run pytest -m 'not bench'     # skip timing-sensitive throughput tests
uv run pytest tests/test_wifi_ap.py -k handshake   # targeted
uv run pytest tests/test_netns_wifi_iperf.py -v    # iperf3 e2e demo

uv run ruff check .              # lint (py38 floor, E/F/W/I/B)
uv run mypy                      # typing gate (fully annotated)

uv run pynet version             # installed version
uv run pynet selftest            # rootless WPA2 handshake sanity check
uv run pynet bench --frames 400  # informational STA->wired throughput

uv run python tools/smoke_wifi_ap.py    # AP/STA handshake diagnostics
uv run python tools/smoke_tutorial.py   # execute every tutorial snippet
```

The `bench` marker separates timing-sensitive sustained-throughput
checks from the deterministic suite; `tests/test_properties.py` adds
hypothesis property tests over the crypto and framing primitives.  The
end-to-end centerpiece is `tests/test_netns_wifi_iperf.py`: a real
iperf3 session between two rootless network namespaces across the mock
WPA2 air link (skipped automatically where user namespaces, `/dev/net/tun`,
iproute2, or an iperf3 binary are unavailable).
