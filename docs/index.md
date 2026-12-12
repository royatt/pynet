# pynet documentation

`pynet` is a Python networking library with two halves:

1. **Rootless firewall harness** — full-session TCP/UDP traffic through
   real kernel TCP stacks inside unprivileged user/network namespaces,
   with a pluggable L2/L3 encapsulation pipeline and a UNIX-socket
   firewall interface (`/tmp/firewall`).  Zero sudo, CI-friendly.
2. **Mock Wi-Fi toolkit** (`pynet.wifi`) — a Python AP/STA pair speaking
   raw 802.11 frames (WPA2-PSK-CCMP or open) over a pluggable air link
   (UNIX path, kernel TCP, or pre-connected socket), bridging decrypted
   Ethernet to a wired uplink.  Intended for exercising OpenWrt bridge
   mode in a QEMU guest with a mocked Wi-Fi driver.

## Documents

| Document | What it covers |
| --- | --- |
| [tutorial.md](tutorial.md) | Step-by-step: install, firewall harness, full TCP sessions, Wi-Fi handshake and data path, transports, hooks, raw injection. |
| [architecture.md](architecture.md) | Module map, threading model, and the design decisions behind them (real kernel stacks, exec-not-fork, transport seam, error hierarchy). |
| [wifi-mock-protocol.md](wifi-mock-protocol.md) | The air-interface wire contract for guest-driver authors: framing, management frames, EAPOL, CCMP, throughput pacing. |
| [../CHANGELOG.md](../CHANGELOG.md) | Release history (Keep a Changelog + SemVer). |

## Quick orientation

```python
# Firewall harness: real kernel TCP behind a UNIX-socket firewall.
from pynet import FirewallBridge, HeaderPipeline, VlanTag, PPPoEHeader

pipeline = HeaderPipeline(vlan_tags=[VlanTag(vid=100, pcp=3)],
                          pppoe=PPPoEHeader(session_id=0x1234))
with FirewallBridge(firewall_socket_path="/tmp/firewall",
                    pipeline=pipeline) as bridge:
    cli, srv = bridge.start_session(port=8080)
    cli.sendall(b"hello")          # hundreds of real TCP packets
    assert srv.recv(1024) == b"hello"
```

```python
# Wi-Fi toolkit: WPA2-PSK handshake + CCMP data over a socketpair.
import socket
import time

from pynet.wifi.ap import MockAP
from pynet.wifi.client import MockSTA
from pynet.wifi.uplink import Uplink

air_ap, air_sta = socket.socketpair()
up_ap, up_wired = Uplink.pair()
ap = MockAP(sock=air_ap, uplink=up_ap)
sta = MockSTA(sock=air_sta)
ap.start(); sta.start()
assert sta.wait_handshake(5.0)
sta.send_ethernet(bytes.fromhex("02ab000000cd") + sta.addr + b"\x08\x00" + b"hi")
time.sleep(0.1)
print(up_wired.read())   # decrypted Ethernet frame on the wired side
sta.stop(); ap.stop()
```

## Running the suite

```bash
uv sync --extra dev        # or: uv venv && uv pip install -e ".[dev]"
uv run pytest              # full suite; any warning is a failure
uv run pytest -m 'not bench'   # skip timing-sensitive throughput checks
uv run pytest tests/test_netns_wifi_iperf.py -v   # iperf3 e2e demo
uv run ruff check . && uv run mypy   # lint + typing gates
uv run pynet selftest      # installed-package smoke test
```
