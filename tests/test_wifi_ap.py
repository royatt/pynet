"""Mock AP/STA role tests: beacons, association gating, and the full
WPA2-PSK 4-way handshake over socketpair and UNIX-socket air links.

The happy-path e2e drives :class:`~pynet.wifi.ap.MockAP` against
:class:`~pynet.wifi.client.MockSTA`; the negative paths drive the AP with
hand-built frames over a raw air socket so replay/MIC/SSID gating can be
pinned without going through the supplicant state machine.
"""
import os
import socket
import tempfile
import time

import pytest

from pynet.wifi.ap import MockAP
from pynet.wifi.client import MockSTA
from pynet.wifi.frames import (
    EID_RSN,
    FTYPE_MGMT,
    STYPE_ASSOC_REQ,
    STYPE_ASSOC_RESP,
    STYPE_AUTH,
    STYPE_DEAUTH,
    STYPE_PROBE_REQ,
    STYPE_PROBE_RESP,
    Dot11Header,
    build_association_request,
    build_authentication,
    build_probe_request,
    eapol_data_frame,
    find_ie,
    is_mgmt,
    pack_air_frame,
    parse_authentication,
    parse_beacon,
    parse_deauth,
)
from pynet.wifi.handshake import build_m2, replay_counter_bytes
from pynet.wifi.keys import build_rsn_ie, parse_rsn_ie
from pynet.wifi.role import AirSocket, ConnectionClosed, random_mac

AP_ADDR = bytes.fromhex("0200000000aa")
STA_ADDR = bytes.fromhex("0200000000bb")
SSID = b"pynet-mock"
PASSPHRASE = "pynet-pass"
RATES = (0x82, 0x84, 0x8b, 0x96)


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _wait_for(pred, timeout=2.0, interval=0.01):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if pred():
            return True
        time.sleep(interval)
    return False


def _pair(ap_kwargs=None, sta_kwargs=None):
    """Socketpair-connected MockAP + MockSTA, both started."""
    a, b = socket.socketpair()
    ap = MockAP(sock=a, bssid=AP_ADDR, beacon_interval=0.02,
                **(ap_kwargs or {}))
    sta = MockSTA(sock=b, addr=STA_ADDR, **(sta_kwargs or {}))
    ap.start()
    sta.start()
    return ap, sta


def _ap_secured(ap, timeout=2.0):
    return _wait_for(lambda: (ap.session_info(STA_ADDR) or {}).get("secured"),
                     timeout)


def _fc(frame):
    return int.from_bytes(frame[0:2], "little")


def _subtype(frame):
    return _fc(frame) & 0x00F0


def _raw_frame(subtype, body, a1, a2, a3, seq=0):
    hdr = Dot11Header(FTYPE_MGMT | subtype, 0, a1, a2, a3,
                      (seq << 4) & 0xFFF0)
    return hdr.pack() + body


class RawPeer:
    """AirSocket wrapper that never discards frames: anything that does
    not match the current read stays queued for the next one."""

    def __init__(self, raw):
        self.raw = raw
        self._queue = []
        self._closed = False

    def send(self, frame):
        self.raw.send(frame)

    def close(self):
        self.raw.close()

    def read(self, pred, timeout=2.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            for i, frame in enumerate(self._queue):
                if pred(frame):
                    return self._queue.pop(i)
            if self._closed:
                return None
            try:
                self._queue.extend(self.raw.poll_frames(timeout=0.05))
            except ConnectionClosed:
                self._closed = True
        return None


def _expect_closed(peer, timeout=2.0):
    """True when the AP closes the link (draining anything still queued)."""
    peer.read(lambda frame: False, timeout)
    return peer._closed


def _auth_assoc(peer, ssid=SSID, with_rsn=True, timeout=2.0):
    """Run open auth + association against the AP; return the assoc resp."""
    peer.send(_raw_frame(STYPE_AUTH, build_authentication(0, 0, 0),
                         STA_ADDR, AP_ADDR, AP_ADDR))
    auth_resp = peer.read(lambda f: _subtype(f) == STYPE_AUTH, timeout)
    assert auth_resp is not None, "no auth response"
    assert parse_authentication(auth_resp[24:])["status_code"] == 0
    ies = ((EID_RSN, build_rsn_ie()[2:]),) if with_rsn else ()
    peer.send(_raw_frame(STYPE_ASSOC_REQ,
                         build_association_request(ssid=ssid, extra_ies=ies),
                         STA_ADDR, AP_ADDR, AP_ADDR, seq=1))
    return peer.read(lambda f: _subtype(f) == STYPE_ASSOC_RESP, timeout)


# ---------------------------------------------------------------------------
# happy path e2e
# ---------------------------------------------------------------------------

def test_handshake_socketpair_e2e():
    ap, sta = _pair()
    try:
        assert sta.wait_handshake(5.0), f"handshake timed out: {sta.error}"
        assert sta.error is None and ap.error is None
        assert sta.state == "secured"
        assert _ap_secured(ap), f"AP never secured: {ap.error}"
        info = ap.session_info(STA_ADDR)
        assert info["authenticated"] and info["associated"]
        assert info["expect"] is None
        assert info["aid"] == sta.aid == 1
        # Key agreement: both sides derived identical material.
        assert sta.pmk == info["pmk"]
        assert sta.kck == info["kck"] and sta.kek == info["kek"]
        assert sta.tk == info["tk"]
        assert sta.gtk == info["gtk"]
        assert ap.handshakes_completed == 1
        assert ap.eapol_frames == 2  # M2 + M4 processed by the AP
        assert ap.mic_failures == 0 and ap.replay_failures == 0
    finally:
        ap.stop()
        sta.stop()


def test_handshake_unix_socket_path():
    tmpdir = tempfile.mkdtemp(prefix="wifi", dir="/tmp")
    path = os.path.join(tmpdir, "ap.sock")
    ap = MockAP(socket_path=path, bssid=AP_ADDR, beacon_interval=0.02)
    sta = MockSTA(socket_path=path, addr=STA_ADDR)
    ap.start()
    try:
        assert os.path.exists(path)
        sta.start()
        assert sta.wait_handshake(5.0), f"handshake timed out: {sta.error}"
        assert _ap_secured(ap)
        assert sta.gtk == ap.session_info(STA_ADDR)["gtk"]
    finally:
        sta.stop()
        ap.stop()
        os.rmdir(tmpdir)
    assert not os.path.exists(path)


def test_beacon_advertises_ssid_and_rsn():
    ap, sta = _pair()
    try:
        assert sta.wait_beacon(2.0), f"no beacon: {sta.error}"
        beacon = sta.last_beacon
        assert beacon["ssid"] == SSID
        assert beacon["supported_rates"] == bytes(RATES)
        rsn = find_ie(beacon["ies"], EID_RSN)
        assert rsn is not None
        parsed = parse_rsn_ie(rsn)
        assert parsed["pairwise"] == [bytes.fromhex("000fac04")]  # CCMP
        assert parsed["akms"] == [bytes.fromhex("000fac02")]     # PSK
        # Beacons continue after association, like a real AP: a station
        # must not see beacon loss while associated.
        assert sta.wait_handshake(5.0)
        count = ap.beacons_sent
        assert _wait_for(lambda: ap.beacons_sent > count, 1.0)
    finally:
        ap.stop()
        sta.stop()


# ---------------------------------------------------------------------------
# negative handshake paths (raw air driver)
# ---------------------------------------------------------------------------

def _raw_ap():
    """MockAP with a raw socketpair end for hand-built frames."""
    raw_sock, ap_sock = socket.socketpair()
    ap = MockAP(sock=ap_sock, bssid=AP_ADDR, beacon_interval=0.02)
    ap.start()
    return ap, RawPeer(AirSocket(raw_sock))


def test_wrong_psk_mic_failure():
    ap, sta = _pair(sta_kwargs={"passphrase": "wrong-pass"})
    try:
        assert _wait_for(lambda: sta.deauth_reason == 2)  # MIC failure
        assert sta.state == "down"
        assert _wait_for(lambda: ap.mic_failures == 1)
        assert ap.handshakes_completed == 0
        assert not sta._handshake_event.is_set()
    finally:
        ap.stop()
        sta.stop()


def test_forged_m2_replay_rejected():
    ap, peer = _raw_ap()
    try:
        resp = _auth_assoc(peer)
        assert resp is not None
        # M1 arrives as a data frame; answer with a bogus replay counter.
        m1 = peer.read(lambda f: not is_mgmt(_fc(f)))
        assert m1 is not None
        m2 = build_m2(None, os.urandom(32), replay_counter_bytes(5),
                      build_rsn_ie())
        peer.send(eapol_data_frame(AP_ADDR, STA_ADDR, m2, to_sta=False))
        deauth = peer.read(lambda f: _subtype(f) == STYPE_DEAUTH)
        assert deauth is not None
        assert parse_deauth(deauth[24:])["reason_code"] == 2
        assert ap.replay_failures == 1 and ap.mic_failures == 0
        assert _expect_closed(peer)
    finally:
        ap.stop()
        peer.close()


def test_bad_mic_m2_rejected():
    ap, peer = _raw_ap()
    try:
        assert _auth_assoc(peer) is not None
        m1 = peer.read(lambda f: not is_mgmt(_fc(f)))
        assert m1 is not None
        # Correct replay counter but a zero MIC: the AP's KCK check fails.
        m2 = build_m2(None, os.urandom(32), replay_counter_bytes(0),
                      build_rsn_ie())
        peer.send(eapol_data_frame(AP_ADDR, STA_ADDR, m2, to_sta=False))
        deauth = peer.read(lambda f: _subtype(f) == STYPE_DEAUTH)
        assert deauth is not None
        assert parse_deauth(deauth[24:])["reason_code"] == 2
        assert ap.mic_failures == 1 and ap.replay_failures == 0
    finally:
        ap.stop()
        peer.close()


# ---------------------------------------------------------------------------
# association gating and management behavior
# ---------------------------------------------------------------------------

def test_assoc_wrong_ssid_rejected():
    ap, peer = _raw_ap()
    try:
        resp = _auth_assoc(peer, ssid=b"other-network")
        assert resp is not None
        status = int.from_bytes(resp[24 + 2:24 + 4], "little")
        assert status == 1  # rejected
        assert ap.assoc_rejected == 1 and ap.assoc_frames == 1
        # The link stays alive after a rejection: auth again for proof.
        peer.send(_raw_frame(STYPE_AUTH, build_authentication(0, 1, 0),
                             STA_ADDR, AP_ADDR, AP_ADDR, seq=2))
        assert peer.read(lambda f: _subtype(f) == STYPE_AUTH) is not None
    finally:
        ap.stop()
        peer.close()


def test_assoc_without_rsn_rejected():
    ap, peer = _raw_ap()
    try:
        resp = _auth_assoc(peer, with_rsn=False)
        assert resp is not None
        status = int.from_bytes(resp[26:28], "little")
        assert status == 1
        assert ap.assoc_rejected == 1
    finally:
        ap.stop()
        peer.close()


def test_assoc_before_auth_deauthed():
    ap, peer = _raw_ap()
    try:
        peer.send(_raw_frame(STYPE_ASSOC_REQ,
                             build_association_request(
                                 ssid=SSID,
                                 extra_ies=((EID_RSN, build_rsn_ie()[2:]),)),
                             STA_ADDR, AP_ADDR, AP_ADDR))
        deauth = peer.read(lambda f: _subtype(f) == STYPE_DEAUTH)
        assert deauth is not None
        assert parse_deauth(deauth[24:])["reason_code"] == 3
        assert _expect_closed(peer)
    finally:
        ap.stop()
        peer.close()


def test_probe_response_matches_ssid_only():
    ap, peer = _raw_ap()
    try:
        peer.send(_raw_frame(STYPE_PROBE_REQ, build_probe_request(ssid=SSID),
                             STA_ADDR, AP_ADDR, AP_ADDR))
        resp = peer.read(lambda f: _subtype(f) == STYPE_PROBE_RESP)
        assert resp is not None
        parsed = parse_beacon(resp[24:])
        assert parsed["ssid"] == SSID
        assert find_ie(parsed["ies"], EID_RSN) is not None
        # A probe for another network gets no response.
        peer.send(_raw_frame(STYPE_PROBE_REQ,
                             build_probe_request(ssid=b"other"),
                             STA_ADDR, AP_ADDR, AP_ADDR, seq=1))
        assert peer.read(lambda f: _subtype(f) == STYPE_PROBE_RESP,
                         timeout=0.3) is None
    finally:
        ap.stop()
        peer.close()


def test_deauth_after_handshake_closes_session():
    ap, sta = _pair()
    try:
        assert sta.wait_handshake(5.0)
        assert _ap_secured(ap)
        sta.deauth(reason=3)
        assert _wait_for(lambda: ap.session_info(STA_ADDR) is None)
        assert sta.deauth_reason == 3
        assert ap.error is None
    finally:
        ap.stop()
        sta.stop()


def test_malformed_frame_counted_link_survives():
    ap, peer = _raw_ap()
    try:
        peer.send(pack_air_frame(b"\x00" * 10))  # too short for a MAC header
        peer.send(_raw_frame(STYPE_AUTH, build_authentication(0, 0, 0),
                             STA_ADDR, AP_ADDR, AP_ADDR))
        auth_resp = peer.read(lambda f: _subtype(f) == STYPE_AUTH)
        assert auth_resp is not None
        assert ap.malformed_frames == 1 and ap.auth_frames == 1
    finally:
        ap.stop()
        peer.close()


# ---------------------------------------------------------------------------
# lifecycle and transport
# ---------------------------------------------------------------------------

def test_transport_argument_validation():
    with pytest.raises(ValueError):
        MockAP()
    with pytest.raises(ValueError):
        MockSTA()
    sock = socket.socket()
    try:
        with pytest.raises(ValueError):
            MockAP(sock=sock, socket_path="/tmp/whatever.sock")
    finally:
        sock.close()


def test_stop_idempotent_and_context_manager():
    a, b = socket.socketpair()
    ap = MockAP(sock=a, bssid=AP_ADDR)
    ap.start()
    assert ap.running
    ap.stop()
    assert not ap.running
    ap.stop()  # idempotent
    b.close()
    c, d = socket.socketpair()
    try:
        with MockAP(sock=c) as ap2:
            assert ap2.running
        assert not ap2.running
    finally:
        d.close()


def test_random_mac_format():
    for _ in range(20):
        mac = random_mac()
        assert len(mac) == 6
        assert mac[0] & 0x02  # locally administered
        assert not mac[0] & 0x01  # unicast


def test_air_socket_streaming_framing():
    a, b = AirSocket.pair()
    try:
        frame = bytes(range(30))
        data = pack_air_frame(frame)
        b.sock.sendall(data[:6])  # prefix only: nothing complete yet
        assert a.poll_frames(timeout=0.05) == []
        b.sock.sendall(data[6:])
        assert a.poll_frames(timeout=1.0) == [frame]
        # Two frames back to back in one write.
        b.sock.sendall(pack_air_frame(b"\xaa" * 4) + pack_air_frame(b"\xbb" * 4))
        assert a.poll_frames(timeout=1.0) == [b"\xaa" * 4, b"\xbb" * 4]
    finally:
        a.close()
        b.close()


def test_air_socket_peer_close_raises():
    a, b = AirSocket.pair()
    try:
        b.close()
        with pytest.raises(ConnectionClosed):
            a.poll_frames(timeout=1.0)
    finally:
        a.close()
