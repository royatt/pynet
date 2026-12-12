"""Sustained-throughput check: >= 10 Mbps through the mock air link.

The harness target for OpenWrt bridge-mode exercises is 10 Mbps; the
reference Python implementation sustains ~25 Mbps in-process.  The
pacing scheme is the one documented in ``docs/wifi-mock-protocol.md``
section 9: send in chunks and drain the wired side *inline* from the
sender thread.  A competing reader thread starves under GIL pressure and
turns the run bimodal (fast/slow alternating), while inline draining is
deterministic.  The AF_UNIX datagram buffer (~208 KB) only absorbs ~140
full-size frames, so chunks must stay small and the AP pipeline must be
allowed to catch up between them.

Timing is only meaningful on an unloaded machine: a short /proc/stat
sample detects CPU contention (busy fraction > 50%) and then the Mbps
assertion drops to a low floor (the delivery/correctness assertions are
unchanged) so a plain ``pytest`` run stays green under CPU contention.
"""
import socket
import time

import pytest

from pynet.wifi.ap import MockAP
from pynet.wifi.client import MockSTA
from pynet.wifi.uplink import Uplink

AP_ADDR = bytes.fromhex("0200000000aa")
STA_ADDR = bytes.fromhex("0200000000bb")

FRAME_COUNT = 400
FRAME_SIZE = 1500
CHUNK = 25
TARGET_MBPS = 10.0
BUSY_FLOOR_MBPS = 2.0


def _cpu_busy_fraction(sample: float = 0.1) -> float:
    """Fraction of total CPU time spent busy over a short window.

    Direct /proc/stat sampling: no lag like loadavg, works the moment
    contention starts.  Returns 0.0 when unreadable (non-Linux).
    """
    try:
        def _snap():
            with open("/proc/stat") as fh:
                vals = [int(x) for x in fh.readline().split()[1:]]
            return sum(vals), vals[3] + vals[4]  # total, idle+iowait

        total1, idle1 = _snap()
        time.sleep(sample)
        total2, idle2 = _snap()
    except (OSError, ValueError, IndexError):
        return 0.0
    dt = total2 - total1
    if dt <= 0:
        return 0.0
    return max(0.0, min(1.0, 1.0 - (idle2 - idle1) / dt))


def _eth_frame():
    payload = bytes(i % 251 for i in range(FRAME_SIZE))
    return STA_ADDR + bytes(6) + b"\x08\x00" + payload


def _drain(uplink):
    """Read every frame currently available without blocking."""
    got = 0
    while True:
        try:
            uplink.read()
            got += 1
        except BlockingIOError:
            return got


def _start_pair():
    a, b = socket.socketpair()
    up_ap, up_test = Uplink.pair()
    ap = MockAP(sock=a, bssid=AP_ADDR, beacon_interval=0.02, uplink=up_ap)
    sta = MockSTA(sock=b, addr=STA_ADDR)
    ap.start()
    sta.start()
    try:
        assert sta.wait_handshake(5.0), "handshake did not complete"
    except BaseException:
        sta.stop()
        ap.stop()
        up_test.close()
        a.close()
        b.close()
        raise
    return ap, sta, up_test, a, b


def _stop(ap, sta, up_test, a, b):
    # ap.stop() closes the AP-side uplink; the test end is ours.
    if sta is not None:
        sta.stop()
    if ap is not None:
        ap.stop()
    for s in (up_test, a, b):
        if s is not None:
            s.close()


def _mbits(frames, dt):
    return frames * FRAME_SIZE * 8 / dt / 1e6


@pytest.mark.bench
def test_throughput_sta_to_wired():
    busy = _cpu_busy_fraction() > 0.5
    floor = BUSY_FLOOR_MBPS if busy else TARGET_MBPS
    ap = sta = up_test = a = b = None
    try:
        ap, sta, up_test, a, b = _start_pair()
        eth = _eth_frame()
        got = 0
        t0 = time.monotonic()
        for sent in range(CHUNK, FRAME_COUNT + 1, CHUNK):
            for _ in range(CHUNK):
                sta.send_ethernet(eth)
            got += _drain(up_test)
            # Let the AP loop finish this chunk before the next one.
            deadline = time.monotonic() + 0.5
            while ap.air_to_uplink + ap.data_dropped < sent:
                if time.monotonic() > deadline:
                    break
                time.sleep(0.0005)
                got += _drain(up_test)
        deadline = time.monotonic() + 5.0
        while got < FRAME_COUNT and time.monotonic() < deadline:
            time.sleep(0.001)
            got += _drain(up_test)
        dt = time.monotonic() - t0
        detail = (f"delivered {got}/{FRAME_COUNT}, "
                  f"ap.data_dropped={ap.data_dropped}, "
                  f"ap.err={ap.error}, sta.err={sta.error}")
    finally:
        _stop(ap, sta, up_test, a, b)
    assert got == FRAME_COUNT, detail
    assert ap.error is None and sta.error is None, detail
    mbps = _mbits(FRAME_COUNT, dt)
    assert mbps >= floor, f"{mbps:.1f} Mbps < {floor} ({detail})"


@pytest.mark.bench
def test_throughput_wired_to_sta():
    busy = _cpu_busy_fraction() > 0.5
    floor = BUSY_FLOOR_MBPS if busy else TARGET_MBPS
    ap = sta = up_test = a = b = None
    try:
        ap, sta, up_test, a, b = _start_pair()
        eth = _eth_frame()
        t0 = time.monotonic()
        sent = 0
        while sent < FRAME_COUNT:
            try:
                up_test.send(eth)
                sent += 1
            except BlockingIOError:
                time.sleep(0.001)
        delivered = 0
        deadline = time.monotonic() + 30.0
        while delivered < FRAME_COUNT and time.monotonic() < deadline:
            if sta.wait_data(2.0):
                delivered += len(sta.poll_data())
        dt = time.monotonic() - t0
        detail = (f"delivered {delivered}/{FRAME_COUNT}, "
                  f"ap.data_dropped={ap.data_dropped}, "
                  f"sta.data_dropped={sta.data_dropped}, "
                  f"ap.err={ap.error}, sta.err={sta.error}")
    finally:
        _stop(ap, sta, up_test, a, b)
    assert delivered == FRAME_COUNT, detail
    assert ap.error is None and sta.error is None, detail
    assert ap.data_dropped == 0, detail
    mbps = _mbits(FRAME_COUNT, dt)
    assert mbps >= floor, f"{mbps:.1f} Mbps < {floor} ({detail})"
