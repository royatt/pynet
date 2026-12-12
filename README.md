# PyNet: Rootless Full-Session TCP/UDP Traffic Generator

`pynet` is a lightweight Python framework designed to test stateful firewall and DPDK plugins communicating over named UNIX sockets (`/tmp/firewall`).

## Key Highlights

- **100% Real Linux Kernel TCP**: Uses real kernel sockets (`CLONE_NEWUSER | CLONE_NEWNET`), avoiding Scapy's slow, buggy state machine for multi-packet sessions. Streams 100s or 10,000s of real TCP packets in milliseconds (SYN, ACK, SACK, window scale, retransmissions, keepalive, FIN/RST).
- **Non-Root & CI/CD Friendly**: Requires **zero `sudo` or host root permissions**. Runs entirely in userspace using unprivileged user namespaces and virtual TAP devices.
- **Custom Header Pipeline**: Intercepts L2 Ethernet frames on the wire and encapsulates them with arbitrary layers before forwarding to `/tmp/firewall`:
  - 802.1Q VLAN tags (VID, PCP, DEI)
  - 802.1ad Q-in-Q (Outer Service VLAN + Inner Customer VLAN)
  - PPPoE Session (RFC 2516) + PPP Protocol (RFC 1661)
  - EtherIP (RFC 3378 Ethernet-in-IPv4 tunneling)
- **Minimal UNIX Socket Client**: Communicates with `/tmp/firewall`, checking the 1-byte verdict prefix (`0x01` = valid, `0x00` = invalid) and the echoed frame.
- **Built-in Mock Firewall**: Includes a mock TCP conntracker for testing before running against your friend's real C ELF.
- **Mock Wi-Fi Toolkit**: A Python AP/STA speaking raw 802.11 frames (WPA2-PSK-CCMP or open) over UNIX sockets, so a QEMU guest running OpenWrt with a mocked Wi-Fi driver bridges through the real kernel stack — ≥10 Mbps, zero sudo (see below). The flagship e2e test runs real `iperf3` between two rootless netns across the mock air link.

---

## Architecture

```
+------------------------------------------------------------------------------------+
| Rootless Sandbox (via unshare -r -n)                                               |
|                                                                                    |
|  [ Client Socket ]                                      [ Server Socket ]          |
|    10.0.0.1:45678                                           10.0.0.2:80            |
|          |                                                       |                 |
|   (Kernel TCP/IP)                                         (Kernel TCP/IP)          |
|          |                                                       |                 |
|     [ tap_cli ]                                             [ tap_srv ]            |
+----------|-------------------------------------------------------|-----------------+
           | (Raw L2 Frames)                                       ^ (Raw L2 Frames)
           v                                                       |
+------------------------------------------------------------------------------------+
| Python Packet Bridge (Test Runner)                                                 |
|                                                                                    |
|  1. Intercepts L2 frame from tap_cli                                               |
|  2. Encapsulates via HeaderPipeline:                                               |
|     [Outer L2] + [802.1Q VLAN] + [PPPoE/PPP] + [EtherIP] + [Inner IP/TCP]          |
|  3. Writes to /tmp/firewall UNIX domain socket                                     |
|  4. Reads [1-byte verdict][echoed packet]                                          |
|  5. If verdict == PASS (0x01):                                                      |
|        Strips custom encapsulation -> writes inner frame into tap_srv              |
|     If verdict == DROP (0x00):                                                      |
|        Records drop; does not forward to server                                    |
+------------------------------------------------------------------------------------+
```

---

## Quickstart

### 1. Set Up Virtual Environment with `uv`

```bash
uv venv .venv
source .venv/bin/activate
uv pip install -e ".[dev]"
```

### 2. Run Tests with `pytest`

```bash
pytest
```

### 3. Smoke-Test the Installed Package

```bash
pynet selftest   # rootless WPA2 handshake sanity check
pynet bench      # informational mock air-link throughput
```

---

## Test Usage Example

```python
from pynet import (
    FirewallBridge,
    HeaderPipeline,
    VlanTag,
    PPPoEHeader
)

def test_full_session(tmp_path):
    sock_path = str(tmp_path / "firewall.sock")

    # 1. Configure custom outer headers (e.g., VLAN 100 + PPPoE)
    pipeline = HeaderPipeline(
        vlan_tags=[VlanTag(vid=100, pcp=3)],
        pppoe=PPPoEHeader(session_id=0x1234)
    )

    # 2. Start bridge connected to your friend's C binary socket
    with FirewallBridge(firewall_socket_path=sock_path, pipeline=pipeline) as bridge:
        cli, srv = bridge.start_session(port=8080)

        # 3. Stream user-controlled data (generates 100s of valid TCP packets)
        cli.sendall(b"USER_PAYLOAD" * 10000)
        data = srv.recv(65536)

        # 4. Bidirectional reply
        srv.sendall(b"RESPONSE")
        reply = cli.recv(1024)

        # 5. Check firewall stats
        assert bridge.stats.valid_packets > 100
        assert bridge.stats.dropped_packets == 0
```

---

## Wi-Fi Mock Toolkit (`pynet.wifi`)

A mock AP/STA pair that speaks raw 802.11 frames over length-prefixed
UNIX sockets.  Intended for exercising OpenWrt bridge mode in a QEMU
guest with a user-built mocked Wi-Fi driver: everything above the MAC
layer stays real kernel traffic, pynet only replaces the radio.

- **Security**: WPA2-PSK-CCMP (hostap-exact 4-way handshake, key
  derivation, AES-CCMP with kernel-style replay windows) and open BSSes.
- **Roles**: `MockAP` (BSS + hub bridging to a TAP fd or socket-pair
  uplink) and `MockSTA` (station + bridge mode); ≥10 Mbps sustained
  in-process (`tests/test_wifi_throughput.py`).
- **Wire contract**: the full protocol is specified for guest-driver
  authors in [docs/wifi-mock-protocol.md](docs/wifi-mock-protocol.md).

```python
import socket
import time

from pynet.wifi.ap import MockAP
from pynet.wifi.client import MockSTA
from pynet.wifi.uplink import Uplink

air_ap, air_sta = socket.socketpair()
up_ap, up_wired = Uplink.pair()  # wired end; stands in for a pre-created TAP

ap = MockAP(sock=air_ap, ssid=b"guest", passphrase="secret", uplink=up_ap)
sta = MockSTA(sock=air_sta, ssid=b"guest", passphrase="secret",
              addr=bytes.fromhex("0200000000bb"))
ap.start()
sta.start()
assert sta.wait_handshake(5.0)  # association + 4-way handshake

sta.send_ethernet(bytes.fromhex("02ab000000cd") + sta.addr
                  + b"\x08\x00" + b"hi")
time.sleep(0.1)
print(up_wired.read())  # decrypted Ethernet frame on the wired side

sta.stop()
ap.stop()
```

---

## Try it

Requirements: Linux with unprivileged user namespaces, Python ≥ 3.8,
[uv](https://docs.astral.sh/uv/).  The namespace end-to-end demo also
needs `/dev/net/tun` and `ip` (iproute2); iperf3 is optional — a
static build is vendored at `tests/data/iperf3`.

```bash
uv sync --extra dev
uv run pytest                                    # full suite, zero sudo
uv run pynet selftest                            # rootless WPA2 handshake sanity
uv run pytest tests/test_netns_wifi_iperf.py -v  # iperf3 across netns over mock Wi-Fi
```

---

## Documentation

Full docs live in [docs/index.md](docs/index.md):

- [docs/tutorial.md](docs/tutorial.md) — firewall harness + Wi-Fi toolkit walkthroughs.
- [docs/architecture.md](docs/architecture.md) — module map and design decisions.
- [docs/wifi-mock-protocol.md](docs/wifi-mock-protocol.md) — air-interface wire contract for guest drivers.
- [CHANGELOG.md](CHANGELOG.md) — release history.

---

## Directory Structure

```
/home/roy/code/pynet/
├── pynet/
│   ├── headers/
│   │   ├── ethernet.py     # L2 frame parsing/packing
│   │   ├── vlan.py         # 802.1Q and Q-in-Q encapsulation
│   │   ├── pppoe.py        # PPPoE (RFC 2516) & PPP (RFC 1661)
│   │   ├── etherip.py      # EtherIP (RFC 3378)
│   │   └── pipeline.py     # Pluggable encapsulation pipeline
│   ├── errors.py           # PyNetError hierarchy (+ builtin aliases)
│   ├── hooks.py            # HookRegistry (Wi-Fi event fan-out)
│   ├── firewall_client.py  # Minimal UNIX socket client
│   ├── mock_firewall.py    # Mock TCP conntracker daemon for /tmp/firewall
│   ├── netns.py            # Unprivileged user/net namespace & TAP manager
│   ├── _endpoint_child.py  # Fresh-interpreter child: namespace + TAP + endpoint sockets
│   ├── bridge.py           # Bi-directional packet bridge & stats
│   ├── cli.py              # `pynet` CLI: version / selftest / bench
│   └── wifi/               # Mock Wi-Fi toolkit (docs/wifi-mock-protocol.md)
│       ├── frames.py       # 802.11 / EAPOL / air-framing codecs
│       ├── crypto.py       # AES-CCMP, AES-KWP, PRF primitives
│       ├── keys.py         # PMK/PTK/GTK derivation, RSN IE builders
│       ├── handshake.py    # 4-way handshake builders + MIC verification
│       ├── role.py         # Air frontend, sessions, replay window
│       ├── transport.py    # Transport seam: UNIX path / kernel TCP
│       ├── config.py       # APConfig / STAConfig dataclasses
│       ├── ap.py           # MockAP: BSS + hub bridging
│       ├── client.py       # MockSTA: station + bridge mode
│       └── uplink.py       # Wired-side endpoint (TAP fd / socket pair)
├── docs/
│   ├── index.md            # Docs hub
│   ├── tutorial.md         # Getting-started walkthroughs
│   ├── architecture.md     # Module map + design decisions
│   └── wifi-mock-protocol.md  # Guest-driver wire contract
├── CHANGELOG.md
└── tests/
    ├── test_headers.py
    ├── test_mock_firewall.py
    ├── test_firewall_client.py
    ├── test_full_tcp_session.py
    ├── test_failure_paths.py
    ├── test_properties.py    # hypothesis property tests
    ├── test_wifi_frames.py
    ├── test_wifi_crypto.py
    ├── test_wifi_keys.py
    ├── test_wifi_handshake.py
    ├── test_wifi_ap.py
    ├── test_wifi_data.py
    ├── test_wifi_open.py
    ├── test_wifi_transport.py
    ├── test_wifi_config.py
    ├── test_wifi_hooks.py
    ├── test_wifi_throughput.py   # marked `bench`
    ├── test_netns_wifi_iperf.py  # e2e: iperf3 across netns pair over mock Wi-Fi
    ├── iperf_child.py            # namespace child: TAP setup + exec iperf3
    ├── data/iperf3               # vendored static iperf3 3.16 (x86_64)
    └── wifi_vectors.py     # Shared handshake/key vectors
```
