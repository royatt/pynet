"""Open-network and bridged-STA tests (Phase 4).

An open BSS (``passphrase=None``) skips the RSN IE and the 4-way
handshake and carries plain data frames; a MockSTA with ``uplink=``
bridges between the air link and a wired endpoint in both directions.
"""
import socket
import time

import pytest

from pynet.wifi.ap import MockAP
from pynet.wifi.client import MockSTA
from pynet.wifi.frames import (
    EID_RSN,
    FCTL_PROTECTED,
    build_data_frame,
    find_ie,
)
from pynet.wifi.role import AirSocket
from pynet.wifi.uplink import Uplink

AP_ADDR = bytes.fromhex("0200000000aa")
STA_ADDR = bytes.fromhex("0200000000bb")
SSID = b"pynet-mock"
PASSPHRASE = "pynet-pass"
OTHER = bytes.fromhex("0200000000cc")


def _wait_for(pred, timeout=2.0, interval=0.01):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if pred():
            return True
        time.sleep(interval)
    return False


def _eth(dst=OTHER, src=STA_ADDR, size=46):
    return dst + src + b"\x08\x00" + bytes(i % 251 for i in range(size))


def _read(up, timeout=2.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            return up.read()
        except BlockingIOError:
            time.sleep(0.01)
    return None


def _open_pair(with_uplink=True):
    """Socketpair AP+STA on an open BSS; returns (ap, sta, peers)."""
    a, b = socket.socketpair()
    ap_kwargs = {"passphrase": None}
    sta_kwargs = {"passphrase": None}
    peers = {}
    if with_uplink:
        up_ap, up_test = Uplink.pair()
        up_sta, up_peer = Uplink.pair()
        ap_kwargs["uplink"] = up_ap
        sta_kwargs["uplink"] = up_sta
        peers = {"ap": up_test, "sta": up_peer}
    ap = MockAP(sock=a, bssid=AP_ADDR, beacon_interval=0.02, **ap_kwargs)
    sta = MockSTA(sock=b, addr=STA_ADDR, **sta_kwargs)
    ap.start()
    sta.start()
    return ap, sta, peers


# ---------------------------------------------------------------------------
# open association
# ---------------------------------------------------------------------------

def test_open_beacon_and_fast_association():
    ap, sta, _ = _open_pair(with_uplink=False)
    try:
        assert sta.wait_beacon(2.0), f"no beacon: {sta.error}"
        assert find_ie(sta.last_beacon["ies"], EID_RSN) is None
        # Open network: usable as soon as association is accepted.
        assert sta.wait_handshake(2.0), f"handshake: {sta.error}"
        assert sta.state == "secured"
        assert ap.assoc_rejected == 0
        assert (ap.session_info(STA_ADDR) or {}).get("secured")
    finally:
        sta.stop()
        ap.stop()


def test_open_sta_against_secured_ap_rejected():
    a, b = socket.socketpair()
    ap = MockAP(sock=a, bssid=AP_ADDR, beacon_interval=0.02)
    sta = MockSTA(sock=b, addr=STA_ADDR, passphrase=None)
    ap.start()
    sta.start()
    try:
        # The AP counts the rejection when it *sends* the response; the
        # STA reaches "down" only when it *processes* that response.
        # Wait for the whole chain, not just the AP-side counter.
        assert _wait_for(lambda: ap.assoc_rejected == 1
                         and sta.state == "down"), (
            f"rejection never reached the STA: state={sta.state} "
            f"error={sta.error}")
        assert isinstance(sta.error, RuntimeError)
        assert "association rejected" in str(sta.error)
    finally:
        sta.stop()
        ap.stop()


def test_secured_sta_against_open_ap_fails_fast():
    # The AP accepts the association (SSID matches) but its response
    # carries no RSN IE: a WPA-configured station treats that as a
    # rejected association instead of waiting for an M1 that never comes.
    a, b = socket.socketpair()
    ap = MockAP(sock=a, bssid=AP_ADDR, beacon_interval=0.02, passphrase=None)
    sta = MockSTA(sock=b, addr=STA_ADDR)
    ap.start()
    sta.start()
    try:
        assert not sta.wait_handshake(0.5)
        assert sta.state == "down"
        assert isinstance(sta.error, RuntimeError)
        assert "no RSN IE" in str(sta.error)
        with pytest.raises(RuntimeError):
            sta.send_ethernet(_eth())
    finally:
        sta.stop()
        ap.stop()


def test_open_ap_never_sees_wrong_ssid_sta():
    # Passive scan filters beacons by SSID, so a station configured for
    # another network never even authenticates against this BSS.
    a, b = socket.socketpair()
    ap = MockAP(sock=a, bssid=AP_ADDR, beacon_interval=0.02, passphrase=None)
    sta = MockSTA(sock=b, addr=STA_ADDR, passphrase=None, ssid=b"other-ssid")
    ap.start()
    sta.start()
    try:
        time.sleep(0.5)
        assert sta.state == "auth"  # still waiting for a matching beacon
        assert ap.auth_frames == 0
        assert ap.assoc_frames == 0 and ap.assoc_rejected == 0
    finally:
        sta.stop()
        ap.stop()


# ---------------------------------------------------------------------------
# open data path (plain frames)
# ---------------------------------------------------------------------------

def test_open_plain_data_both_directions():
    ap, sta, peers = _open_pair()
    try:
        assert sta.wait_handshake(2.0), sta.error
        # STA -> air -> AP -> AP uplink (station's own send).
        eth = _eth()
        sta.send_ethernet(eth)
        assert _read(peers["ap"]) == eth
        # AP uplink -> AP -> air -> STA bridge -> STA uplink peer.
        eth2 = _eth(dst=STA_ADDR, src=OTHER)
        peers["ap"].send(eth2)
        assert _read(peers["sta"]) == eth2
        # STA uplink peer -> STA bridge -> air -> AP (bridged up).
        eth3 = _eth()
        peers["sta"].send(eth3)
        assert _read(peers["ap"]) == eth3
        assert ap.data_frames == 2 and ap.air_to_uplink == 2
        assert ap.uplink_to_air == 1  # only eth2 came down from the AP uplink
        assert sta.data_from_uplink == 1 and sta.data_to_uplink == 1
        assert sta.data_frames == 1
    finally:
        peers["ap"].close()
        peers["sta"].close()
        sta.stop()
        ap.stop()


def _with_protected_bit(frame: bytes) -> bytes:
    fc = int.from_bytes(frame[0:2], "little") | FCTL_PROTECTED
    return fc.to_bytes(2, "little") + frame[2:]


def test_open_protected_frame_dropped_by_ap():
    ap, sta, _ = _open_pair(with_uplink=False)
    try:
        assert sta.wait_handshake(2.0), sta.error
        eth = _eth()
        plain = build_data_frame(AP_ADDR, STA_ADDR, eth[0:6], eth,
                                 seq=1, to_ds=True, qos_ctl=0)
        sta._link.send(_with_protected_bit(plain))
        assert _wait_for(lambda: ap.data_dropped == 1)
        assert ap.data_frames == 0 and sta.error is None
    finally:
        sta.stop()
        ap.stop()


def test_open_protected_frame_dropped_by_sta():
    # Same rule on the receive side: inject a PROTECTED frame from the
    # AP end of a fresh air pair.
    air_ap, air_sta = AirSocket.pair()
    sta = MockSTA(sock=air_sta.sock, addr=STA_ADDR, passphrase=None)
    sta.start()
    try:
        eth = _eth()
        plain = build_data_frame(STA_ADDR, AP_ADDR, OTHER, eth,
                                 seq=2, from_ds=True, qos_ctl=0)
        air_ap.send(_with_protected_bit(plain))
        assert _wait_for(lambda: sta.data_dropped == 1)
        assert sta.data_frames == 0 and sta.error is None
    finally:
        sta.stop()
        air_ap.close()


def test_open_data_before_uplink_still_counts():
    ap, sta, _ = _open_pair(with_uplink=False)
    try:
        assert sta.wait_handshake(2.0), sta.error
        sta.send_ethernet(_eth())
        assert _wait_for(lambda: ap.data_dropped == 1)
        assert ap.data_frames == 1 and ap.air_to_uplink == 0
    finally:
        sta.stop()
        ap.stop()
