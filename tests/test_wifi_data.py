"""CCMP data-path tests: STA<->AP user traffic and the wired uplink.

The happy paths drive a handshaken MockAP/MockSTA pair and compare the
Ethernet frames that come out the far end byte-for-byte; the negative
paths (replay, bad tag, unprotected frames) re-inject hand-built frames
through the STA's own link.
"""
import os
import socket
import tempfile
import time

import pytest

from pynet.wifi.ap import MockAP
from pynet.wifi.client import MockSTA
from pynet.wifi.crypto import ccmp_decrypt, ccmp_encrypt, ccmp_header_to_pn
from pynet.wifi.frames import Dot11Header, build_data_frame, llc_snap_unwrap
from pynet.wifi.role import ReplayWindow
from pynet.wifi.uplink import Uplink

AP_ADDR = bytes.fromhex("0200000000aa")
STA1_ADDR = bytes.fromhex("0200000000bb")
STA2_ADDR = bytes.fromhex("0200000000cc")
SSID = b"pynet-mock"
PASSPHRASE = "pynet-pass"
BROADCAST = b"\xff" * 6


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


def _eth(dst=STA2_ADDR, src=STA1_ADDR, size=46):
    """A minimal Ethernet II frame with an IPv4-ish ethertype."""
    return dst + src + b"\x08\x00" + bytes(i % 251 for i in range(size))


def _read_uplink(up, timeout=2.0):
    """One Ethernet frame from the uplink within ``timeout``, else None."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            return up.read()
        except BlockingIOError:
            time.sleep(0.01)
    return None


def _drain_uplink(up, timeout=0.2):
    """Every frame pending on the uplink within ``timeout``."""
    out = []
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            out.append(up.read())
        except BlockingIOError:
            if out:
                break
            time.sleep(0.01)
    return out


def _recv_data(sta, count=1, timeout=2.0):
    """Wait for ``count`` frames on the STA, then return them all."""
    if not _wait_for(lambda: sta.data_frames >= count, timeout):
        return None
    return sta.poll_data()


def _pair(ap_kwargs=None, sta_kwargs=None):
    a, b = socket.socketpair()
    ap = MockAP(sock=a, bssid=AP_ADDR, beacon_interval=0.02,
               **(ap_kwargs or {}))
    sta = MockSTA(sock=b, addr=STA1_ADDR, **(sta_kwargs or {}))
    ap.start()
    sta.start()
    return ap, sta


def _connected_pair(ap_kwargs=None):
    """Handshaken AP+STA pair; returns (ap, sta, uplink_for_test)."""
    up_ap, up_test = Uplink.pair()
    ap_kwargs = dict(ap_kwargs or {}, uplink=up_ap)
    ap, sta = _pair(ap_kwargs=ap_kwargs)
    assert sta.wait_handshake(5.0), f"handshake timed out: {sta.error}"
    assert _wait_for(lambda: (ap.session_info(STA1_ADDR) or {}).get("secured"))
    return ap, sta, up_test


def _capture_tx(sta):
    """Wrap the STA link send to record frames; returns the capture list."""
    captured = []
    orig = sta._link.send

    def spy(frame):
        captured.append(frame)
        orig(frame)

    sta._link.send = spy
    return captured


# ---------------------------------------------------------------------------
# ReplayWindow unit
# ---------------------------------------------------------------------------

def test_replay_window_order_and_duplicates():
    w = ReplayWindow()
    assert w.check_and_mark(1)
    assert w.check_and_mark(2)
    assert not w.check_and_mark(2)  # duplicate of newest
    assert not w.check_and_mark(1)  # duplicate inside the window
    assert w.check_and_mark(5)      # forward jump
    assert w.check_and_mark(3)      # gap inside the window is fresh
    assert not w.check_and_mark(3)  # ... and now consumed
    assert not w.check_and_mark(-1)


def test_replay_window_expiry():
    w = ReplayWindow()
    assert w.check_and_mark(64)
    assert w.check_and_mark(1)   # delta 63: still inside the window
    assert not w.check_and_mark(0)  # delta 64: outside
    w2 = ReplayWindow()
    assert w2.check_and_mark(100)
    assert w2.check_and_mark(200)  # jump past the window resets it
    assert w2.check_and_mark(150)  # fresh: the jump cleared the history


# ---------------------------------------------------------------------------
# uplink transport unit
# ---------------------------------------------------------------------------

def test_uplink_pair_preserves_frames():
    a, b = Uplink.pair()
    try:
        frame = _eth(size=100)
        a.send(frame)
        assert b.read() == frame
        b.send(frame)
        assert a.read() == frame
        with pytest.raises(BlockingIOError):
            a.read()
    finally:
        a.close()
        b.close()


def test_uplink_fd_mode():
    a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    try:
        up_fd = Uplink(fd=a.fileno())
        up_sock = Uplink(sock=b)
        frame = _eth(size=64)
        up_sock.send(frame)
        assert up_fd.read() == frame
    finally:
        a.close()
        b.close()


def test_uplink_argument_validation():
    with pytest.raises(ValueError):
        Uplink()
    sock = socket.socket()
    try:
        with pytest.raises(ValueError):
            Uplink(fd=sock.fileno(), sock=sock)
    finally:
        sock.close()


# ---------------------------------------------------------------------------
# STA -> uplink
# ---------------------------------------------------------------------------

def test_sta_to_uplink_single_frame():
    ap, sta, up = _connected_pair()
    try:
        eth = _eth()
        sta.send_ethernet(eth)
        assert _read_uplink(up) == eth
        assert ap.data_frames == 1 and ap.air_to_uplink == 1
        assert sta.data_decrypt_failures == 0 and ap.data_replay_failures == 0
    finally:
        up.close()
        sta.stop()
        ap.stop()


def test_send_ethernet_llc_snap_on_air():
    # 802.11 data frames must carry the Ethernet payload inside an
    # LLC/SNAP (RFC 1042) header; without it a real kernel cannot derive
    # the EtherType and silently drops the frame after decryption.
    ap, sta, up = _connected_pair()
    try:
        captured = _capture_tx(sta)
        eth = _eth()
        sta.send_ethernet(eth)
        assert len(captured) == 1
        frame = captured[0]
        hdr = Dot11Header.parse(frame)
        body = frame[hdr.body_offset:]
        pn = ccmp_header_to_pn(body[:8])
        plain = ccmp_decrypt(sta.tk, frame, pn, ta=sta.addr)
        payload = plain[hdr.body_offset:]
        assert payload[:8] == b"\xaa\xaa\x03\x00\x00\x00" + eth[12:14]
        # ToDS: DA=A3, SA=A2 -- unwrap reconstructs the Ethernet header.
        assert llc_snap_unwrap(payload, eth[0:6], eth[6:12]) == eth
        # The AP strips the SNAP header before forwarding uplink.
        assert _read_uplink(up) == eth
    finally:
        up.close()
        sta.stop()
        ap.stop()


def test_sta_rx_strips_llc_snap():
    # The inverse direction: an SNAP-wrapped frame from the AP yields the
    # bare Ethernet frame on poll_data().  FromDS addressing: DA=A1, SA=A3,
    # TA=A2=BSSID; unicast to the STA itself rides on the TK.
    ap, sta, up = _connected_pair()
    try:
        eth = _eth(dst=sta.addr, src=STA2_ADDR)
        plain = build_data_frame(
            eth[0:6], sta.ap_addr, eth[6:12],
            b"\xaa\xaa\x03\x00\x00\x00" + eth[12:14] + eth[14:],
            seq=9, from_ds=True, qos_ctl=0)
        frame = ccmp_encrypt(sta.tk, plain, (1).to_bytes(6, "big"),
                             sta.ap_addr)
        ap._fixed_link.send(frame)  # inject into the STA's receive direction
        assert _recv_data(sta) == [eth]
    finally:
        up.close()
        sta.stop()
        ap.stop()


def test_sta_to_uplink_no_uplink_drops():
    ap, sta = _pair()
    try:
        assert sta.wait_handshake(5.0)
        sta.send_ethernet(_eth())
        assert _wait_for(lambda: ap.data_frames == 1)
        assert ap.data_dropped == 1  # decrypted, but nowhere to forward
        assert ap.air_to_uplink == 0
    finally:
        sta.stop()
        ap.stop()


def test_sta_to_uplink_bulk():
    ap, sta, up = _connected_pair()
    try:
        frames = [_eth(size=1500, src=STA1_ADDR) for _ in range(40)]
        for eth in frames:
            sta.send_ethernet(eth)
        got = []
        deadline = time.monotonic() + 3.0
        while len(got) < len(frames) and time.monotonic() < deadline:
            batch = _drain_uplink(up, timeout=0.1)
            got.extend(batch)
        assert got == frames
        assert ap.data_frames == 40 and ap.air_to_uplink == 40
    finally:
        up.close()
        sta.stop()
        ap.stop()


def test_send_ethernet_before_secured_raises():
    a, b = socket.socketpair()
    sta = MockSTA(sock=b, addr=STA1_ADDR)
    sta.start()
    try:
        with pytest.raises(RuntimeError):
            sta.send_ethernet(_eth())
    finally:
        sta.stop()
        a.close()


# ---------------------------------------------------------------------------
# uplink -> STA
# ---------------------------------------------------------------------------

def test_uplink_unicast_to_sta():
    ap, sta, up = _connected_pair()
    try:
        eth = _eth(dst=STA1_ADDR, src=BROADCAST)
        up.send(eth)
        got = _recv_data(sta)
        assert got == [eth]
        assert ap.uplink_to_air == 1 and sta.data_frames == 1
    finally:
        up.close()
        sta.stop()
        ap.stop()


def test_uplink_broadcast_uses_gtk():
    ap, sta, up = _connected_pair()
    try:
        eth = _eth(dst=BROADCAST, src=STA2_ADDR)
        up.send(eth)
        got = _recv_data(sta)
        assert got == [eth]  # decrypted under the GTK, not the TK
        assert ap.uplink_to_air == 1
    finally:
        up.close()
        sta.stop()
        ap.stop()


def test_uplink_unknown_unicast_dropped():
    ap, sta, up = _connected_pair()
    try:
        up.send(_eth(dst=bytes.fromhex("02deadbeef00"), src=STA2_ADDR))
        assert _wait_for(lambda: ap.uplink_dropped == 1)
        assert sta.data_frames == 0
        assert sta.error is None and ap.error is None
    finally:
        up.close()
        sta.stop()
        ap.stop()


# ---------------------------------------------------------------------------
# two stations: unicast selection and multicast fanout (path mode)
# ---------------------------------------------------------------------------

def _two_stations():
    tmpdir = tempfile.mkdtemp(prefix="wifi", dir="/tmp")
    path = os.path.join(tmpdir, "ap.sock")
    up_ap, up_test = Uplink.pair()
    ap = MockAP(socket_path=path, bssid=AP_ADDR, beacon_interval=0.02,
                uplink=up_ap)
    sta1 = MockSTA(socket_path=path, addr=STA1_ADDR)
    sta2 = MockSTA(socket_path=path, addr=STA2_ADDR)
    ap.start()
    sta1.start()
    sta2.start()
    assert sta1.wait_handshake(5.0) and sta2.wait_handshake(5.0)
    assert _wait_for(lambda: (ap.session_info(STA1_ADDR) or {}).get("secured"))
    assert _wait_for(lambda: (ap.session_info(STA2_ADDR) or {}).get("secured"))
    return ap, sta1, sta2, up_test, tmpdir


def test_two_stations_unicast_relay_and_broadcast():
    ap, sta1, sta2, up, tmpdir = _two_stations()
    try:
        # STA1 -> uplink, then the harness feeds the frame back as if it
        # came from the wired side toward STA2.
        eth = _eth(dst=STA2_ADDR, src=STA1_ADDR)
        sta1.send_ethernet(eth)
        assert _read_uplink(up) == eth
        up.send(eth)
        assert _recv_data(sta2) == [eth]
        assert sta1.data_frames == 0  # unicast to STA2 does not reach STA1
        # Broadcast fans out to both stations under the GTK.
        bcast = _eth(dst=BROADCAST, src=STA1_ADDR)
        up.send(bcast)
        assert _recv_data(sta1) == [bcast]
        assert _recv_data(sta2) == [bcast]
        assert ap.uplink_to_air == 3
    finally:
        up.close()
        sta1.stop()
        sta2.stop()
        ap.stop()
        os.rmdir(tmpdir)


# ---------------------------------------------------------------------------
# negative data paths
# ---------------------------------------------------------------------------

def test_replayed_data_frame_rejected():
    ap, sta, up = _connected_pair()
    try:
        captured = _capture_tx(sta)
        eth = _eth()
        sta.send_ethernet(eth)
        assert _read_uplink(up) == eth
        assert len(captured) == 1
        # Re-inject the exact same protected frame: PN replay rejection.
        sta._link.send(captured[0])
        assert _wait_for(lambda: ap.data_replay_failures == 1)
        assert ap.data_frames == 1
        assert _drain_uplink(up) == []
    finally:
        up.close()
        sta.stop()
        ap.stop()


def test_bad_tag_data_frame_counted():
    ap, sta, up = _connected_pair()
    try:
        # Hand-build a frame with a fresh PN and corrupt its ciphertext.
        eth = _eth()
        plain = build_data_frame(sta.ap_addr, sta.addr, eth[0:6], eth,
                                 seq=5, to_ds=True, qos_ctl=0)
        frame = ccmp_encrypt(sta.tk, plain, (2).to_bytes(6, "big"), sta.addr)
        bad = frame[:40] + bytes([frame[40] ^ 0xFF]) + frame[41:]
        sta._link.send(bad)
        assert _wait_for(lambda: ap.data_decrypt_failures == 1)
        assert ap.data_frames == 0 and ap.air_to_uplink == 0
        assert _drain_uplink(up) == []
        assert sta.error is None and ap.error is None  # link survives
    finally:
        up.close()
        sta.stop()
        ap.stop()


def test_unprotected_data_frame_dropped():
    ap, sta, up = _connected_pair()
    try:
        plain = build_data_frame(sta.ap_addr, sta.addr, _eth()[0:6], _eth(),
                                 seq=7, to_ds=True)
        sta._link.send(plain)
        assert _wait_for(lambda: ap.data_dropped == 1)
        assert ap.data_frames == 0 and ap.air_to_uplink == 0
        assert sta.error is None and ap.error is None
    finally:
        up.close()
        sta.stop()
        ap.stop()
