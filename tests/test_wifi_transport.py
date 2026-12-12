"""Air-link transport seam: kernel-TCP e2e, ctor validation, multi-AP composition.

Item-4 design decisions: MockAP stays single-BSS — a "multi-BSS"
scenario is composed by running several MockAP instances, each with its
own Transport (one UNIX path, one kernel TCP here).  The TCP transport
rides a real AF_INET kernel stack, so the handshake and CCMP data path
are exercised over actual TCP segmentation/buffering, not a socketpair.
"""
import os
import socket
import tempfile
import time

import pytest

from pynet.errors import ConfigError
from pynet.wifi.ap import MockAP
from pynet.wifi.client import MockSTA
from pynet.wifi.transport import TcpTransport, Transport, UnixPathTransport
from pynet.wifi.uplink import Uplink

AP_ADDR = bytes.fromhex("0200000000aa")
STA_ADDR = bytes.fromhex("0200000000bb")
BROADCAST = bytes.fromhex("ffffffffffff")


def _wait_for(pred, timeout=2.0, interval=0.01):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if pred():
            return True
        time.sleep(interval)
    return False


def _eth(dst=BROADCAST, src=STA_ADDR, size=46):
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


# ---------------------------------------------------------------------------
# Transport base + unit behavior
# ---------------------------------------------------------------------------

def test_transport_base_defaults():
    t = Transport()
    t.listen()  # no-op default
    assert t.listen_sock is None
    t.close()  # no-op default, safe to call twice
    t.close()
    with pytest.raises(NotImplementedError):
        t.accept()
    with pytest.raises(NotImplementedError):
        t.connect()


def test_tcp_transport_ephemeral_port_after_listen():
    t = TcpTransport(port=0)
    assert t.port == 0  # not bound yet: the configured port
    try:
        t.listen()
        assert t.port > 0  # kernel picked one
        assert t.listen_sock is not None
    finally:
        t.close()
    assert t.listen_sock is None  # close releases the listener


# ---------------------------------------------------------------------------
# kernel-TCP air link e2e
# ---------------------------------------------------------------------------

def test_tcp_transport_handshake_e2e():
    ap_tr = TcpTransport(port=0)
    ap = MockAP(transport=ap_tr, bssid=AP_ADDR, beacon_interval=0.02)
    ap.start()
    try:
        assert ap_tr.port > 0
        sta = MockSTA(transport=TcpTransport("127.0.0.1", ap_tr.port),
                      addr=STA_ADDR)
        sta.start()
        try:
            assert sta.wait_handshake(5.0), f"handshake timed out: {sta.error}"
            assert sta.error is None and ap.error is None
            assert sta.state == "secured"
            assert _wait_for(
                lambda: (ap.session_info(STA_ADDR) or {}).get("secured"))
            info = ap.session_info(STA_ADDR)
            assert info["aid"] == sta.aid == 1
            assert sta.pmk == info["pmk"]
            assert sta.tk == info["tk"]
            assert sta.gtk == info["gtk"]
            assert ap.handshakes_completed == 1
        finally:
            sta.stop()
    finally:
        ap.stop()


def test_tcp_transport_data_round_trip():
    up_ap, up_test = Uplink.pair()
    ap_tr = TcpTransport(port=0)
    ap = MockAP(transport=ap_tr, bssid=AP_ADDR, beacon_interval=0.02,
                uplink=up_ap)
    ap.start()
    try:
        sta = MockSTA(transport=TcpTransport("127.0.0.1", ap_tr.port),
                      addr=STA_ADDR)
        sta.start()
        try:
            assert sta.wait_handshake(5.0), f"handshake timed out: {sta.error}"
            assert _wait_for(
                lambda: (ap.session_info(STA_ADDR) or {}).get("secured"))

            # STA -> AP: CCMP-encrypted over TCP, decrypted, on the uplink.
            out = _eth()
            sta.send_ethernet(out)
            assert _read_uplink(up_test) == out

            # AP -> STA: GTK/TK-encrypted on the air link, decrypted at STA.
            back = _eth(dst=STA_ADDR)
            up_test.send(back)
            assert _wait_for(lambda: sta.data_frames >= 1)
            assert sta.poll_data() == [back]
            assert sta.error is None and ap.error is None
        finally:
            sta.stop()
            up_test.close()
    finally:
        ap.stop()


# ---------------------------------------------------------------------------
# constructor validation across the three source kinds
# ---------------------------------------------------------------------------

def test_transport_argument_validation():
    with pytest.raises(ConfigError):
        MockAP()
    with pytest.raises(ConfigError):
        MockSTA()
    sock = socket.socket()
    try:
        for cls in (MockAP, MockSTA):
            with pytest.raises(ConfigError):
                cls(sock=sock, transport=TcpTransport())
            with pytest.raises(ConfigError):
                cls(sock=sock, socket_path="/tmp/whatever.sock")
    finally:
        sock.close()


# ---------------------------------------------------------------------------
# multi-BSS by composition: two single-BSS MockAPs, one per transport flavor
# ---------------------------------------------------------------------------

def test_multi_ap_composition():
    """Two APs coexist; each STA secures only with its own AP."""
    tmpdir = tempfile.mkdtemp(prefix="wifi", dir="/tmp")
    path = os.path.join(tmpdir, "ap-b.sock")
    try:
        ap_a_tr = TcpTransport(port=0)
        ap_a = MockAP(transport=ap_a_tr, ssid=b"pynet-a",
                      bssid=bytes.fromhex("0200000000a1"),
                      beacon_interval=0.02)
        ap_b = MockAP(transport=UnixPathTransport(path), ssid=b"pynet-b",
                      bssid=bytes.fromhex("0200000000a2"),
                      beacon_interval=0.02)
        ap_a.start()
        ap_b.start()
        try:
            sta_a = MockSTA(transport=TcpTransport("127.0.0.1", ap_a_tr.port),
                            ssid=b"pynet-a", addr=STA_ADDR)
            sta_b = MockSTA(transport=UnixPathTransport(path), ssid=b"pynet-b",
                            addr=bytes.fromhex("0200000000bc"))
            sta_a.start()
            sta_b.start()
            try:
                assert sta_a.wait_handshake(5.0), f"A timed out: {sta_a.error}"
                assert sta_b.wait_handshake(5.0), f"B timed out: {sta_b.error}"
                # Each STA only ever saw its own BSS's beacon.
                assert sta_a.last_beacon["ssid"] == b"pynet-a"
                assert sta_b.last_beacon["ssid"] == b"pynet-b"
                # Independent sessions: both AIDs start at 1 on their own AP.
                assert ap_a.session_info(STA_ADDR)["aid"] == 1
                assert ap_b.session_info(
                    bytes.fromhex("0200000000bc"))["aid"] == 1
                assert ap_a.error is None and ap_b.error is None
            finally:
                sta_a.stop()
                sta_b.stop()
        finally:
            ap_a.stop()
            ap_b.stop()
        assert not os.path.exists(path)  # UNIX transport cleaned up
    finally:
        os.rmdir(tmpdir)
