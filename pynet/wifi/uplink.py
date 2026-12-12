"""Uplink endpoint for the mock AP: Ethernet frames in, Ethernet frames out.

The mock AP bridges a secured station's decrypted 802.11 payload to a
wired-side endpoint.  Two flavors are supported, mirroring the v1 bridge's
TAP convention:

* a raw TAP file descriptor (``fd=``): one ``read`` yields one unpadded
  Ethernet frame, exactly like :mod:`pynet.bridge`;
* a connected UNIX socket (``sock=``): datagram boundaries are preserved,
  so one ``recv`` is one frame.  :meth:`Uplink.pair` hands back a matched
  socketpair for in-process tests (and stands in for a pre-created TAP
  in rootless environments).

The AP treats the uplink as a hub: frames read from it are forwarded to
every secured station (no MAC learning in the mock).
"""
import os
import socket
from typing import Optional, Tuple

from ..errors import ConfigError
from .role import ConnectionClosed

__all__ = ["Uplink"]

_MAX_FRAME = 65536


class Uplink:
    """One wired-side Ethernet endpoint (TAP fd or datagram socket)."""

    def __init__(self, fd: Optional[int] = None,
                 sock: Optional[socket.socket] = None):
        if (fd is None) == (sock is None):
            raise ConfigError("provide exactly one of fd or sock")
        self.fd: Optional[int] = None
        self.sock: Optional[socket.socket] = None
        if fd is not None:
            self.fd = fd
            os.set_blocking(fd, False)
        else:
            assert sock is not None
            self.sock = sock
            sock.setblocking(False)

    @classmethod
    def pair(cls) -> Tuple["Uplink", "Uplink"]:
        """Two datagram-boundary-preserving ends for in-process tests."""
        a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
        return cls(sock=a), cls(sock=b)

    @property
    def fileno(self) -> int:
        if self.fd is not None:
            return self.fd
        assert self.sock is not None  # ctor: exactly one of fd/sock
        return self.sock.fileno()

    def read(self) -> bytes:
        """Return one Ethernet frame.

        Raises :class:`~pynet.wifi.role.ConnectionClosed` on socket EOF and
        ``BlockingIOError`` when nothing is pending (non-blocking fd).
        """
        if self.fd is not None:
            data = os.read(self.fd, _MAX_FRAME)
            if not data:
                raise ConnectionClosed("uplink TAP fd hit EOF")
            return data
        assert self.sock is not None  # fd is None here, so sock is set
        try:
            data = self.sock.recv(_MAX_FRAME)
        except OSError:
            raise  # BlockingIOError when drained; caller's select decides
        if not data:
            raise ConnectionClosed("uplink peer closed")
        return data

    def send(self, frame: bytes) -> None:
        """Write one Ethernet frame to the endpoint."""
        if self.fd is not None:
            os.write(self.fd, frame)
        else:
            assert self.sock is not None  # ctor: exactly one of fd/sock
            self.sock.send(frame)

    def close(self) -> None:
        if self.fd is not None:
            try:
                os.close(self.fd)
            except OSError:
                pass
            self.fd = None
        elif self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None
