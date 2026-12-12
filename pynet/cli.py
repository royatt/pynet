"""``pynet`` command-line interface.

A small, dependency-free diagnostic surface for the harness:

* ``pynet version``  — print the installed version;
* ``pynet selftest`` — run a rootless socketpair WPA2-PSK handshake and
  verify both sides derive identical key material; exits non-zero on
  failure (a packaging/install smoke test);
* ``pynet bench``    — measure STA->wired throughput through the mock
  air link and print the result (informational; exits 0).

These are sanity checks, not the pytest suite: they prove an *installed*
``pynet`` works end-to-end on the local kernel without any test runner.
"""
import argparse
import socket
import sys
import time
from typing import TYPE_CHECKING, List, Optional

from . import __version__

if TYPE_CHECKING:
    from .wifi.uplink import Uplink

__all__ = ["main"]


def _cmd_version(_args: argparse.Namespace) -> int:
    print(f"pynet {__version__}")
    return 0


def _cmd_selftest(_args: argparse.Namespace) -> int:
    """Full WPA2-PSK handshake over a socketpair; verify key agreement."""
    from .wifi.ap import MockAP
    from .wifi.client import MockSTA

    a, b = socket.socketpair()
    ap = MockAP(sock=a, beacon_interval=0.02)
    sta = MockSTA(sock=b)
    ap.start()
    sta.start()
    try:
        handshook = sta.wait_handshake(5.0)
        # The AP processes M4 a frame behind the STA, so poll for the
        # secured flag rather than reading it once.
        info: dict = {}
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            info = ap.session_info(sta.addr) or {}
            if info.get("secured") and sta.state == "secured":
                break
            time.sleep(0.01)
        secured = bool(info.get("secured")) and sta.state == "secured"
        keys_ok = (sta.pmk == info.get("pmk") and sta.tk == info.get("tk")
                   and sta.gtk == info.get("gtk"))
        ok = handshook and secured and keys_ok
        print(f"selftest {'OK' if ok else 'FAIL'}: handshake={handshook} "
              f"secured={secured} keys={keys_ok}")
        if ap.error is not None or sta.error is not None:
            print(f"  ap.error={ap.error!r} sta.error={sta.error!r}",
                  file=sys.stderr)
        return 0 if ok else 1
    finally:
        sta.stop()
        ap.stop()


def _drain_uplink(up_test: "Uplink") -> int:
    """Read every frame currently pending on the wired uplink."""
    got = 0
    while True:
        try:
            up_test.read()
            got += 1
        except BlockingIOError:
            return got


def _cmd_bench(args: argparse.Namespace) -> int:
    """Measure STA->wired throughput; informational, always exits 0.

    Uses the same inline chunk-drain pacing as the throughput test: the
    AF_UNIX datagram buffer only absorbs ~140 full-size frames, so the
    wired side must be drained between chunks or backpressure stalls the
    air link.
    """
    from .wifi.ap import MockAP
    from .wifi.client import MockSTA
    from .wifi.uplink import Uplink

    frame_count = args.frames
    chunk = 25
    sta_addr = bytes.fromhex("0200000000bb")
    eth = sta_addr + bytes(6) + b"\x08\x00" + bytes(1500)

    a, b = socket.socketpair()
    up_ap, up_test = Uplink.pair()
    ap = MockAP(sock=a, beacon_interval=0.02, uplink=up_ap)
    sta = MockSTA(sock=b, addr=sta_addr)
    ap.start()
    sta.start()
    try:
        if not sta.wait_handshake(5.0):
            print(f"bench FAIL: handshake did not complete "
                  f"(sta.error={sta.error!r})", file=sys.stderr)
            return 1
        sent = delivered = 0
        t0 = time.monotonic()
        while sent < frame_count:
            for _ in range(min(chunk, frame_count - sent)):
                sta.send_ethernet(eth)
                sent += 1
            delivered += _drain_uplink(up_test)
            deadline = time.monotonic() + 0.5
            while (ap.air_to_uplink + ap.data_dropped < sent
                   and time.monotonic() < deadline):
                time.sleep(0.0005)
                delivered += _drain_uplink(up_test)
        deadline = time.monotonic() + 10.0
        while delivered < sent and time.monotonic() < deadline:
            time.sleep(0.001)
            delivered += _drain_uplink(up_test)
        dt = time.monotonic() - t0
        mbits = delivered * 1500 * 8 / dt / 1e6 if dt > 0 else 0.0
        print(f"bench: {delivered}/{sent} frames of 1500 B in {dt:.3f}s "
              f"= {mbits:.1f} Mbps STA->wired")
        return 0
    finally:
        sta.stop()
        ap.stop()
        for s in (up_test, a, b):
            s.close()


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pynet",
        description="Rootless network-testing harness diagnostics.",
    )
    parser.add_argument("--version", action="version",
                        version=f"pynet {__version__}")
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("version", help="print the installed version")
    sub.add_parser("selftest",
                   help="run a rootless WPA2 handshake sanity check")
    bench = sub.add_parser("bench", help="measure mock air-link throughput")
    bench.add_argument("--frames", type=int, default=400,
                       help="number of 1500-byte frames to push (default 400)")
    return parser


_COMMANDS = {
    "version": _cmd_version,
    "selftest": _cmd_selftest,
    "bench": _cmd_bench,
}


def main(argv: Optional[List[str]] = None) -> int:
    """CLI entry point; returns the process exit code."""
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 0
    return _COMMANDS[args.command](args)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
