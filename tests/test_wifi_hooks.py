"""Hook registry units, AP/STA event-hook integration, and raw injection.

``inject_raw`` complements the wire-level tests: frames take the same
receive path (including the ``frame`` hook) without hand-rolling the
4-byte air length prefix.
"""
import socket
import time

import pytest

from pynet.errors import StateError
from pynet.hooks import HookRegistry
from pynet.wifi.ap import MockAP
from pynet.wifi.client import MockSTA
from pynet.wifi.role import AirSocket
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


def _pair(ap_kwargs=None, sta_kwargs=None):
    """Socketpair-connected MockAP + MockSTA, both started."""
    a, b = socket.socketpair()
    ap = MockAP(sock=a, bssid=AP_ADDR, beacon_interval=0.02,
                **(ap_kwargs or {}))
    sta = MockSTA(sock=b, addr=STA_ADDR, **(sta_kwargs or {}))
    ap.start()
    sta.start()
    return ap, sta


def _recorder(sink, name):
    def fn(*args):
        sink[name].append(args)
    return fn


# ---------------------------------------------------------------------------
# HookRegistry unit
# ---------------------------------------------------------------------------

def test_registry_add_fire():
    r = HookRegistry()
    seen = []
    r.add("e", seen.append)
    r.fire("e", 42)
    r.fire("e", 43)
    assert seen == [42, 43]


def test_registry_fires_in_registration_order():
    r = HookRegistry()
    order = []
    r.add("e", lambda: order.append(1))
    r.add("e", lambda: order.append(2))
    r.fire("e")
    assert order == [1, 2]


def test_registry_swallows_handler_errors(caplog):
    r = HookRegistry()

    def boom():
        raise RuntimeError("boom")

    r.add("e", boom)
    r.fire("e")  # must not propagate to the caller
    assert "boom" in caplog.text


def test_registry_fire_snapshots_listeners():
    r = HookRegistry()
    seen = []

    def outer():
        r.add("e", inner)  # registering during fire must not affect this fire
        seen.append("outer")

    def inner():
        seen.append("inner")

    r.add("e", outer)
    r.fire("e")
    assert seen == ["outer"]
    r.fire("e")
    assert seen == ["outer", "outer", "inner"]


def test_registry_remove():
    r = HookRegistry()
    calls = []

    def fn():
        calls.append(1)

    r.add("e", fn)
    r.fire("e")
    r.remove("e", fn)
    r.fire("e")
    assert calls == [1]
    with pytest.raises(ValueError):
        r.remove("e", fn)


# ---------------------------------------------------------------------------
# AP / STA hooks over a live handshake
# ---------------------------------------------------------------------------

def test_ap_hooks_during_handshake():
    ap, sta = _pair()
    sink = {"frame": [], "send": [], "associate": [], "handshake": [],
            "deauth": []}
    for name in sink:
        ap.hooks.add(name, _recorder(sink, name))
    try:
        assert sta.wait_handshake(5.0), f"handshake timed out: {sta.error}"
        assert _wait_for(lambda: sink["handshake"] == [(STA_ADDR,)])
        assert sink["associate"] == [(STA_ADDR,)]
        # rx: auth, assoc req, M2, M4; tx: beacons, auth/assoc resp, M1, M3
        assert len(sink["frame"]) >= 4
        assert len(sink["send"]) >= 5
        assert sink["deauth"] == []
    finally:
        ap.stop()
        sta.stop()


def test_sta_hooks_states_beacons_frames():
    ap, sta = _pair()
    states, beacons, frames, sends = [], [], [], []
    sta.hooks.add("state", states.append)
    sta.hooks.add("beacon", beacons.append)
    sta.hooks.add("frame", frames.append)
    sta.hooks.add("send", sends.append)
    try:
        assert sta.wait_handshake(5.0), f"handshake timed out: {sta.error}"
        assert states == ["m1", "m3", "secured"]
        assert len(beacons) >= 1  # the STA authenticates only after a beacon
        # rx: beacons, auth resp, assoc resp, M1, M3; tx: auth, assoc, M2, M4
        assert len(frames) >= 4
        assert len(sends) >= 4
    finally:
        ap.stop()
        sta.stop()


def test_deauth_hooks_both_sides():
    ap, sta = _pair()
    ap_deauths, sta_deauths = [], []
    ap.hooks.add("deauth",
                 lambda addr, reason: ap_deauths.append((addr, reason)))
    sta.hooks.add("deauth", sta_deauths.append)
    try:
        assert sta.wait_handshake(5.0), f"handshake timed out: {sta.error}"
        sta.deauth(reason=3)
        assert _wait_for(lambda: ap_deauths == [(STA_ADDR, 3)])
        assert sta_deauths == [3]
        assert sta.state == "down"
    finally:
        ap.stop()
        sta.stop()


def test_raising_hook_does_not_kill_loop():
    ap, sta = _pair()

    def boom(frame):
        raise RuntimeError("boom")

    ap.hooks.add("frame", boom)
    try:
        assert sta.wait_handshake(5.0), f"handshake timed out: {sta.error}"
        assert _wait_for(
            lambda: (ap.session_info(STA_ADDR) or {}).get("secured")
        ), f"AP never secured: {ap.error}"
        assert ap.error is None
    finally:
        ap.stop()
        sta.stop()


def test_sta_data_hook_downlink():
    up_ap, up_test = Uplink.pair()
    ap, sta = _pair(ap_kwargs={"uplink": up_ap})
    data = []
    sta.hooks.add("data", data.append)
    try:
        assert sta.wait_handshake(5.0), f"handshake timed out: {sta.error}"
        eth = STA_ADDR + BROADCAST + b"\x08\x00" + b"hi"
        up_test.send(eth)
        assert _wait_for(lambda: data == [eth])
    finally:
        up_test.close()
        ap.stop()
        sta.stop()


# ---------------------------------------------------------------------------
# inject_raw
# ---------------------------------------------------------------------------

def test_ap_inject_raw_malformed():
    a, b = socket.socketpair()
    ap = MockAP(sock=a, bssid=AP_ADDR, beacon_interval=0.02)
    ap.start()
    peer = AirSocket(b)  # connected but unauthenticated: a link exists
    seen = []
    ap.hooks.add("frame", seen.append)
    try:
        assert _wait_for(lambda: len(ap.links) == 1)
        link = ap.links[0]
        n = ap.malformed_frames
        ap.inject_raw(link, b"\x00" * 10)
        assert _wait_for(lambda: ap.malformed_frames == n + 1)
        assert b"\x00" * 10 in seen  # the frame hook saw the injected frame
    finally:
        ap.stop()
        peer.close()


def test_sta_inject_raw_malformed():
    ap, sta = _pair()
    seen = []
    sta.hooks.add("frame", seen.append)
    try:
        assert sta.wait_handshake(5.0), f"handshake timed out: {sta.error}"
        n = sta.malformed_frames
        sta.inject_raw(b"\x00" * 10)
        assert _wait_for(lambda: sta.malformed_frames == n + 1)
        assert b"\x00" * 10 in seen
    finally:
        ap.stop()
        sta.stop()


def test_inject_raw_requires_running():
    ap, sta = _pair()
    ap.stop()
    sta.stop()
    with pytest.raises(StateError):
        ap.inject_raw(None, b"x")
    with pytest.raises(StateError):
        sta.inject_raw(b"x")
