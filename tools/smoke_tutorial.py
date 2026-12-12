"""Execute the docs/tutorial.md code snippets to prove they run.

Covers Part A (firewall harness) and Part B (Wi-Fi toolkit) snippets:
direct firewall talk, handshake, data both ways, hooks, kernel-TCP
transport, and open BSS.  Any regression in the documented APIs fails
here with an assertion.

Run from the repo root:  uv run python tools/smoke_tutorial.py
"""
import os
import socket
import tempfile
import time

from pynet import FirewallClient, MockFirewall
from pynet.headers import EthernetFrame
from pynet.wifi.ap import MockAP
from pynet.wifi.client import MockSTA
from pynet.wifi.transport import TcpTransport
from pynet.wifi.uplink import Uplink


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

# --- A1: talk to a firewall directly ---
path = os.path.join(tempfile.mkdtemp(prefix="tut"), "fw.sock")


def _ip_frame(src_ip, dst_ip, sport, dport, flags):
    """Minimal Ethernet/IPv4/TCP frame (same shape as the test suite)."""
    ip_hdr = (b"\x45\x00\x00\x28\x00\x01\x00\x00\x40\x06\x00\x00"
              + src_ip + dst_ip)
    tcp = (sport.to_bytes(2, 'big') + dport.to_bytes(2, 'big')
           + b"\x00\x00\x00\x01" + b"\x00\x00\x00\x01"
           + bytes([0x50, flags, 0x20, 0x00]) + b"\x00\x00\x00\x00")
    return EthernetFrame(ethertype=0x0800, payload=ip_hdr + tcp).pack()


with MockFirewall(path) as fw:
    with FirewallClient(path) as client:
        frame = _ip_frame(b"\x0a\x00\x00\x01", b"\x0a\x00\x00\x02",
                          0x1770, 0x0050, 0x02)  # SYN
        valid, echo = client.send_packet(frame)
        assert valid is True and echo == frame, (valid, echo)
print("A1 ok")

# --- B1: first handshake ---
air_ap, air_sta = socket.socketpair()
up_ap, up_wired = Uplink.pair()
ap = MockAP(sock=air_ap, uplink=up_ap, beacon_interval=0.02)
sta = MockSTA(sock=air_sta)
ap.start()
sta.start()
assert sta.wait_handshake(5.0)
assert sta.state == "secured"
print("B1 ok")

# --- B2: move data both ways ---
assert _wait_for(lambda: (ap.session_info(sta.addr) or {}).get("secured"))

eth = bytes.fromhex("02ab000000cd") + sta.addr + b"\x08\x00" + b"hi"
sta.send_ethernet(eth)
assert _read_uplink(up_wired) == eth
back = sta.addr + bytes.fromhex("02ab000000cd") + b"\x08\x00" + b"ho"
up_wired.send(back)
assert sta.wait_data(2.0)
assert sta.poll_data() == [back]
print("B2 ok")

# --- B6: hooks ---
seen, deauths = [], []
sta.hooks.add("state", seen.append)
sta.hooks.add("deauth", deauths.append)
sta.deauth(3)
assert deauths == [3]
assert sta.state == "down"
assert seen  # state transitions were observed
sta.hooks.remove("state", seen.append)  # bound methods compare equal
sta.hooks.remove("deauth", deauths.append)
print("B6 ok", seen)

sta.stop()
ap.stop()
up_wired.close()
up_ap.close()
air_ap.close()
air_sta.close()

# --- B3: kernel-TCP transport ---
ap_tr = TcpTransport(port=0)
ap2 = MockAP(transport=ap_tr, beacon_interval=0.02)
ap2.start()
sta2 = MockSTA(transport=TcpTransport("127.0.0.1", ap_tr.port))
sta2.start()
assert sta2.wait_handshake(5.0)
assert ap_tr.port > 0
sta2.stop()
ap2.stop()
print("B3 ok")

# --- B8: open network ---
a3, b3 = socket.socketpair()
ap3 = MockAP(sock=a3, passphrase=None, beacon_interval=0.02)
sta3 = MockSTA(sock=b3, passphrase=None,
               addr=bytes.fromhex("0200000000bb"))
ap3.start()
sta3.start()
assert sta3.wait_handshake(5.0)
eth3 = bytes.fromhex("02ab000000cd") + sta3.addr + b"\x08\x00" + b"open"
sta3.send_ethernet(eth3)
print("B8 ok")
sta3.stop()
ap3.stop()

print("tutorial snippets: ALL OK")
