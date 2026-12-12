"""Config dataclass validation, constructor round-trip, and live tunables."""
import socket
import time

import pytest

from pynet.errors import ConfigError
from pynet.wifi.ap import MockAP
from pynet.wifi.client import MockSTA
from pynet.wifi.config import APConfig, STAConfig
from pynet.wifi.keys import build_rsn_ie
from pynet.wifi.role import AirSocket

AP_ADDR = bytes.fromhex("0200000000aa")
STA_ADDR = bytes.fromhex("0200000000bb")


def _wait_for(pred, timeout=2.0, interval=0.01):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if pred():
            return True
        time.sleep(interval)
    return False


# ---------------------------------------------------------------------------
# validation
# ---------------------------------------------------------------------------

def test_apconfig_defaults():
    c = APConfig()
    assert c.ssid == b"pynet-mock"
    assert c.passphrase == "pynet-pass"
    assert c.beacon_interval == 0.1
    assert c.rates == (0x82, 0x84, 0x8b, 0x96)
    assert c.ds_params == 6
    assert c.gtk is None and c.gmk is None and c.gnonce is None


def test_apconfig_rejects_bad_values():
    with pytest.raises(ConfigError):
        APConfig(ssid=b"x" * 33)
    with pytest.raises(ConfigError):
        APConfig(bssid=b"\x02\x00")
    with pytest.raises(ConfigError):
        APConfig(rates=(0x82, 256))
    with pytest.raises(ConfigError):
        APConfig(beacon_interval=0)
    with pytest.raises(ConfigError):
        APConfig(passphrase=b"not-a-str")


def test_staconfig_defaults_and_validation():
    c = STAConfig()
    assert c.capability == 0x0011
    assert c.listen_interval == 0
    assert c.rsn_ie == build_rsn_ie()
    with pytest.raises(ConfigError):
        STAConfig(addr=b"\x02\x00")
    with pytest.raises(ConfigError):
        STAConfig(rates=(300,))


# ---------------------------------------------------------------------------
# round-trip: config mirrors constructor kwargs and back
# ---------------------------------------------------------------------------

def test_config_round_trip():
    a, b = socket.socketpair()
    ap = MockAP(sock=a, bssid=AP_ADDR, beacon_interval=0.02)
    sta = MockSTA(sock=b, addr=STA_ADDR)
    try:
        assert ap.config.to_kwargs()["bssid"] == AP_ADDR
        assert APConfig(**ap.config.to_kwargs()) == ap.config
        assert sta.config.to_kwargs()["addr"] == STA_ADDR
        assert STAConfig(**sta.config.to_kwargs()) == sta.config
    finally:
        ap.stop()
        sta.stop()
        a.close()
        b.close()


# ---------------------------------------------------------------------------
# live tunables: mutating config changes loop behaviour
# ---------------------------------------------------------------------------

def test_beacon_interval_live_read():
    a, b = socket.socketpair()
    ap = MockAP(sock=a, bssid=AP_ADDR, beacon_interval=0.02)
    ap.start()
    peer = AirSocket(b)  # silent peer: the AP beacons to it
    try:
        assert _wait_for(lambda: ap.beacons_sent >= 2)
        ap.config.beacon_interval = 30.0
        time.sleep(0.1)  # let the reschedule tick land, then measure
        n = ap.beacons_sent
        time.sleep(0.15)  # > 7x the original interval, << the new one
        assert ap.beacons_sent == n
    finally:
        ap.stop()
        peer.close()
