"""Smoke test: MockAP + MockSTA WPA2 handshake diagnostics.

Exercises the full 4-way handshake over a socketpair air link and
prints AP/STA session state, key agreement, and counters; exits
non-zero if anything disagrees.

Run from the repo root:  uv run python tools/smoke_wifi_ap.py
"""
import socket
import time

from pynet.wifi.ap import MockAP
from pynet.wifi.client import MockSTA

AP_ADDR = b"\x02\x00\x00\x00\x00\x01"
STA_ADDR = b"\x02\x00\x00\x00\x00\x02"

ap_sock, sta_sock = socket.socketpair()
ap = MockAP(sock=ap_sock, bssid=AP_ADDR, beacon_interval=0.02)
sta = MockSTA(sock=sta_sock, addr=STA_ADDR)
ap.start()
sta.start()
ok = sta.wait_handshake(5.0)

# Wait for the AP to process M4 and mark the session secured.
deadline = time.monotonic() + 2.0
info = None
while time.monotonic() < deadline:
    info = ap.session_info(STA_ADDR)
    if info and info["secured"]:
        break
    time.sleep(0.02)

print("handshake:", ok)
print("ap error:", ap.error)
print("sta error:", sta.error)
print("sta state:", sta.state)
print("ap session:", info and {k: info[k] for k in
      ("authenticated", "associated", "secured", "expect", "aid")})
print("gtk match:", sta.gtk == (info and info["gtk"]))
print("kck match:", sta.kck == (info and info["kck"]))
print("tk match:", sta.tk == (info and info["tk"]))
print("ap stats:", ap.beacons_sent, ap.auth_frames, ap.assoc_frames,
      ap.eapol_frames, ap.handshakes_completed)
print("sta beacons:", sta.last_beacon is not None, "aid:", sta.aid)

ap.stop()
sta.stop()
ap_sock.close()
sta_sock.close()

assert ok and sta.state == "secured", (ok, sta.state, sta.error)
assert ap.error is None and sta.error is None
assert info and info["secured"], info
assert sta.gtk == info["gtk"] and sta.kck == info["kck"]
assert sta.tk == info["tk"]
assert ap.handshakes_completed == 1
print("smoke_wifi_ap: OK")
