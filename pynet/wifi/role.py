"""Shared AP/STA role plumbing: air-socket transport and session state.

Both mock roles talk over an :class:`AirSocket` — one end of a
bidirectional stream socket carrying length-prefixed 802.11 frames (the
wire format the guest's mocked Wi-Fi driver will use in the QEMU
integration).  The AP tracks one :class:`StaSession` per connected link.
"""
import os
import select
import socket
import threading
from dataclasses import dataclass, fields
from typing import Dict, List, Optional, Tuple

from .frames import AirDecoder, pack_air_frame

__all__ = [
    "BROADCAST_ADDR",
    "AirSocket",
    "ConnectionClosed",
    "StaSession",
    "random_mac",
]

_RECV_CHUNK = 65536
BROADCAST_ADDR = b"\xff" * 6


def random_mac() -> bytes:
    """Locally-administered unicast MAC (02/06/0A/0E prefix bit pattern)."""
    b = bytearray(os.urandom(6))
    b[0] = (b[0] & 0xFE) | 0x02  # clear multicast bit, set local bit
    return bytes(b)


class ConnectionClosed(ConnectionError):
    """Raised when the peer of an :class:`AirSocket` goes away."""


class AirSocket:
    """One end of a bidirectional 802.11 air link.

    Wraps a connected stream socket (UNIX path connect, ``socketpair``,
    or any socket the caller hands in) with the length-prefixed air
    framing of :mod:`pynet.wifi.frames` and a send lock.  Readers call
    :meth:`poll_frames`; writers call :meth:`send`.  The socket is put
    into non-blocking mode; :meth:`poll_frames` waits up to ``timeout``
    via :func:`select.select` and returns every frame that completed.
    """

    def __init__(self, sock: socket.socket):
        self.sock = sock
        self._decoder = AirDecoder()
        self._send_lock = threading.Lock()
        self.sock.setblocking(False)

    @classmethod
    def connect(cls, path: str, timeout: float = 5.0) -> "AirSocket":
        """Connect to a listening air socket at ``path``."""
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            sock.connect(path)
        except OSError:
            sock.close()
            raise
        return cls(sock)

    @classmethod
    def pair(cls) -> Tuple["AirSocket", "AirSocket"]:
        """Two connected ends for in-process e2e tests."""
        a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        return cls(a), cls(b)

    @property
    def closed(self) -> bool:
        return self.sock.fileno() == -1

    @property
    def pending(self) -> int:
        """Bytes buffered but not yet framed into complete air frames."""
        return self._decoder.pending

    def send(self, frame: bytes) -> None:
        """Frame one 802.11 frame and write it to the link."""
        data = pack_air_frame(frame)
        with self._send_lock:
            self.sock.sendall(data)

    def poll_frames(self, timeout: float = 0.0) -> List[bytes]:
        """Return every air frame that arrived within ``timeout``.

        Raises :class:`ConnectionClosed` when the peer closes the link.
        A would-block on recv simply ends the poll round (the select
        already reported readability).
        """
        r, _, _ = select.select([self.sock], [], [], timeout)
        if not r:
            return []
        out: List[bytes] = []
        while True:
            try:
                data = self.sock.recv(_RECV_CHUNK)
            except OSError:
                break  # would block: drained for this round
            if not data:
                raise ConnectionClosed("air peer closed the link")
            out.extend(self._decoder.feed(data))
            if len(data) < _RECV_CHUNK:
                break
        return out

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


@dataclass
class StaSession:
    """Per-station state tracked by the mock AP.

    The handshake progresses through ``authenticated`` -> ``associated``
    -> ``expect == "m2"`` (M1 sent) -> ``expect == "m4"`` (M3 sent) ->
    ``secured``.  Key material fills in as the handshake proceeds; the
    GTK is derived at association time (hostap derives it when the group
    cipher is configured, well before any station needs it).
    """

    sta_addr: bytes = b""
    aid: int = 0
    authenticated: bool = False
    associated: bool = False
    secured: bool = False
    expect: Optional[str] = None  # "m2" | "m4" | None
    replay: int = 0
    anonce: bytes = b""
    snonce: bytes = b""
    rsn_ie: bytes = b""
    pmk: bytes = b""
    gmk: bytes = b""
    gnonce: bytes = b""
    kck: bytes = b""
    kek: bytes = b""
    tk: bytes = b""
    gtk: bytes = b""

    def snapshot(self) -> Dict:
        """Plain dict of every field, for test assertions."""
        return {f.name: getattr(self, f.name) for f in fields(self)}