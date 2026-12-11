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
│   ├── firewall_client.py  # Minimal UNIX socket client
│   ├── mock_firewall.py    # Mock TCP conntracker daemon for /tmp/firewall
│   ├── netns.py            # Unprivileged user/net namespace & TAP manager
│   ├── _endpoint_child.py  # Fresh-interpreter child: namespace + TAP + endpoint sockets
│   └── bridge.py           # Bi-directional packet bridge & stats
└── tests/
    ├── test_headers.py
    ├── test_mock_firewall.py
    └── test_full_tcp_session.py
```
