"""End-to-end showdown: iperf3 across two rootless netns over mock Wi-Fi.

Real kernel TCP stacks in two unprivileged user+net namespaces, a real
WPA2-PSK/CCMP air link, and the mock AP/STA bridging both sides to TAP
fds handed over from the namespace children:

    netns A (10.0.0.1, clitap) --tap fd--> MockAP.uplink
        MockAP  <== air socketpair (WPA2-PSK) ==>  MockSTA (bridged)
        MockSTA.uplink <--tap fd-- netns B (10.0.0.2, srvtap)

iperf3 runs *inside* each namespace (tests/iperf_child.py execs it
after the TAP fd handoff), so every byte crosses the full stack:
kernel TCP -> TAP -> CCMP encrypt -> 802.11 -> CCMP decrypt -> TAP ->
kernel TCP, both directions.

Skipped unless user+net namespaces, /dev/net/tun, iproute2 and an
iperf3 binary ($PYNET_IPERF3, PATH, or the vendored static build at
tests/data/iperf3) are all available.  Runtime is ~7 s (3 s of iperf3).
"""
import os
import shutil
import socket
import subprocess
import sys
import time

import pytest

import pynet.netns as netns
from pynet.netns import (
    child_stderr_tail,
    spawn_rootless_endpoint,
    terminate_child,
)
from pynet.wifi.ap import MockAP
from pynet.wifi.client import MockSTA
from pynet.wifi.uplink import Uplink

CLI_TAP = "clitap"
CLI_IP = "10.0.0.1"
CLI_MAC = "02:00:00:00:00:0a"
SRV_TAP = "srvtap"  # srv* name => iperf3 server role in the child script
SRV_IP = "10.0.0.2"
SRV_MAC = "02:00:00:00:00:0b"
# The STA's 802.11 address is TAP-B's MAC: the AP's unicast
# uplink->air matching then delivers wired frames to the station that
# bridges them into namespace B.
STA_ADDR = bytes.fromhex(SRV_MAC.replace(":", ""))
AP_BSSID = bytes.fromhex("0200000000aa")

_HERE = os.path.dirname(os.path.abspath(__file__))
_CHILD_SCRIPT = os.path.join(_HERE, "iperf_child.py")
_VENDORED_IPERF3 = os.path.join(_HERE, "data", "iperf3")


def _userns_available():
    """Probe unprivileged user+net namespaces in a throwaway interpreter."""
    code = (
        "import ctypes, sys;"
        "libc = ctypes.CDLL(None);"
        "sys.exit(0 if libc.unshare(0x10000000 | 0x40000000) == 0 else 1)"
    )
    proc = subprocess.run([sys.executable, "-c", code],
                          stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL)
    return proc.returncode == 0


def _find_iperf3():
    """Resolve the iperf3 binary: env override, PATH, then vendored."""
    env = os.environ.get("PYNET_IPERF3")
    if env:
        return env
    path = shutil.which("iperf3")
    if path:
        return path
    if os.access(_VENDORED_IPERF3, os.X_OK):
        return _VENDORED_IPERF3
    return None


def _wait_for(pred, timeout=5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if pred():
            return True
        time.sleep(0.01)
    return False


def test_iperf3_over_mock_wifi_between_netns(monkeypatch):
    if not _userns_available():
        pytest.skip("unprivileged user+net namespaces unavailable")
    if not os.path.exists("/dev/net/tun"):
        pytest.skip("/dev/net/tun unavailable")
    if shutil.which("ip") is None:
        pytest.skip("iproute2 (ip) unavailable")
    iperf3 = _find_iperf3()
    if iperf3 is None:
        pytest.skip("no iperf3 binary (set PYNET_IPERF3 or vendor "
                    "tests/data/iperf3)")

    monkeypatch.setenv("PYNET_IPERF3", iperf3)
    monkeypatch.setattr(netns, "_CHILD_SCRIPT", _CHILD_SCRIPT)

    children, sockets = [], []
    ap = sta = None
    try:
        cli_proc, cli_ctl, cli_data, tap_a = spawn_rootless_endpoint(
            CLI_TAP, CLI_IP, CLI_MAC, SRV_IP, SRV_MAC)
        srv_proc, srv_ctl, srv_data, tap_b = spawn_rootless_endpoint(
            SRV_TAP, SRV_IP, SRV_MAC, CLI_IP, CLI_MAC)
        children += [cli_proc, srv_proc]
        sockets += [cli_ctl, cli_data, srv_ctl, srv_data]

        air_ap, air_sta = socket.socketpair()
        sockets += [air_ap, air_sta]
        ap = MockAP(sock=air_ap, uplink=Uplink(fd=tap_a), bssid=AP_BSSID,
                    beacon_interval=0.02)
        sta = MockSTA(sock=air_sta, addr=STA_ADDR, uplink=Uplink(fd=tap_b))
        ap.start()
        sta.start()

        assert sta.wait_handshake(5.0), f"WPA2 handshake: {sta.error}"
        assert _wait_for(
            lambda: (ap.session_info(sta.addr) or {}).get("secured")), \
            f"AP never secured the session: {ap.error}"

        # Go: both children exec iperf3 inside their namespaces.
        cli_ctl.sendall(b"I")
        srv_ctl.sendall(b"I")

        try:
            rc_cli = cli_proc.wait(timeout=60)
            rc_srv = srv_proc.wait(timeout=60)
        except subprocess.TimeoutExpired:
            pytest.fail(
                "iperf3 did not finish within 60 s:\n"
                f"client: {child_stderr_tail(cli_proc)}\n"
                f"server: {child_stderr_tail(srv_proc)}")

        assert rc_cli == 0 and rc_srv == 0, (
            f"iperf3 failed (client={rc_cli} server={rc_srv}):\n"
            f"client: {child_stderr_tail(cli_proc)}\n"
            f"server: {child_stderr_tail(srv_proc)}")

        ap_stats, sta_stats = ap.stats(), sta.stats()
        # Crypto integrity across ~3 s of real TCP traffic.
        assert ap_stats["handshakes_completed"] == 1
        for name in ("mic_failures", "data_decrypt_failures",
                     "data_replay_failures", "replay_failures"):
            assert ap_stats[name] == 0, name
        for name in ("data_decrypt_failures", "data_replay_failures"):
            assert sta_stats[name] == 0, name
        # Both directions carried real payload (3 s of iperf3).
        assert ap_stats["uplink_to_air"] > 100    # client -> server
        assert ap_stats["air_to_uplink"] > 100    # server -> client
        assert sta_stats["data_to_uplink"] > 100  # air -> namespace B
        assert sta_stats["data_from_uplink"] > 100  # namespace B -> air
    finally:
        if sta is not None:
            sta.stop()
        if ap is not None:
            ap.stop()
        for sock in sockets:
            sock.close()
        for proc in children:
            terminate_child(proc)  # idempotent: kill/reap/close stderr
