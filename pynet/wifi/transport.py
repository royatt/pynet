"""Air-link transports for the mock AP/STA roles.

A :class:`Transport` is the seam that decides *how* the length-prefixed
802.11 frames of an :class:`~pynet.wifi.role.AirSocket` actually move
between the two roles.  The role logic (association, handshake, CCMP
data path) is transport-agnostic: it only ever sees ``AirSocket`` s.

Two roles exist and a given transport instance is used for one of them:

* **server** (the AP): :meth:`Transport.listen` binds, :attr:`listen_sock`
  yields the fd the selectors loop watches, :meth:`Transport.accept`
  returns each inbound :class:`AirSocket`;
* **client** (the STA): :meth:`Transport.connect` returns the one
  outbound :class:`AirSocket`.

Concrete transports:

* :class:`UnixPathTransport` — a UNIX-domain socket path (the historic
  ``socket_path=`` behaviour);
* :class:`TcpTransport` — a real kernel TCP connection (``AF_INET``), so
  the air link rides the kernel TCP stack (congestion control, buffering,
  the works).  ``host``/``port`` are arbitrary, which makes the transport
  usable across network namespaces once the two ends share a link; the
  loopback default keeps CI rootless and dependency-free.
"""
import os
import socket
from typing import Optional

from .role import AirSocket

__all__ = ["Transport", "UnixPathTransport", "TcpTransport"]

_LISTEN_BACKLOG = 5
_CONNECT_TIMEOUT = 5.0


class Transport:
    """Base class: how one role moves 802.11 frames over one endpoint.

    Subclasses override the methods for their role; the defaults are
    deliberately no-ops / ``NotImplementedError`` so a client-only
    transport need not implement the server side (and vice versa).
    """

    def listen(self) -> None:
        """Server role: bind and start listening.  Default: no-op."""

    def accept(self) -> AirSocket:
        """Server role: one inbound air link.

        Raises :class:`BlockingIOError` when the listener would block and
        :class:`OSError` when it is closing, mirroring
        :meth:`socket.socket.accept`.
        """
        raise NotImplementedError

    def connect(self) -> AirSocket:
        """Client role: the one outbound air link."""
        raise NotImplementedError

    def close(self) -> None:
        """Release server-side resources (listening socket, path).

        Safe to call in client mode (no-op) and more than once.
        """

    @property
    def listen_sock(self) -> Optional[socket.socket]:
        """The bound listening socket, for selector registration.

        ``None`` until :meth:`listen` runs (server role) or for a
        client-only transport.
        """
        return None


class UnixPathTransport(Transport):
    """Air link over a UNIX-domain socket path (server binds, client connects)."""

    def __init__(self, path: str):
        self.path = path
        self._listen: Optional[socket.socket] = None

    def listen(self) -> None:
        if os.path.exists(self.path):
            try:
                os.unlink(self.path)
            except OSError:
                pass
        listen = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listen.bind(self.path)
        listen.listen(_LISTEN_BACKLOG)
        listen.setblocking(False)
        self._listen = listen

    def accept(self) -> AirSocket:
        assert self._listen is not None  # server role: listen() ran first
        conn, _ = self._listen.accept()
        conn.setblocking(False)
        return AirSocket(conn)

    def connect(self) -> AirSocket:
        return AirSocket.connect(self.path, timeout=_CONNECT_TIMEOUT)

    def close(self) -> None:
        if self._listen is not None:
            try:
                self._listen.close()
            except OSError:
                pass
            self._listen = None
        if os.path.exists(self.path):
            try:
                os.unlink(self.path)
            except OSError:
                pass

    @property
    def listen_sock(self) -> Optional[socket.socket]:
        return self._listen


class TcpTransport(Transport):
    """Air link over a real kernel TCP connection.

    The AP listens on ``(host, port)`` and the STA connects to the same
    address.  ``port=0`` binds an ephemeral port; :attr:`port` then
    reports the one the kernel picked so the peer can dial it.  Both
    endpoints set ``TCP_NODELAY`` so small management frames are not
    held by Nagle.
    """

    def __init__(self, host: str = "127.0.0.1", port: int = 0):
        self.host = host
        self._bound_port = port
        self._listen: Optional[socket.socket] = None

    @property
    def port(self) -> int:
        """The port in effect: the bound one after :meth:`listen`."""
        return self._bound_port

    def listen(self) -> None:
        listen = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listen.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listen.bind((self.host, self.port))
        listen.listen(_LISTEN_BACKLOG)
        listen.setblocking(False)
        self._listen = listen
        self._bound_port = listen.getsockname()[1]

    def accept(self) -> AirSocket:
        assert self._listen is not None  # server role: listen() ran first
        conn, _ = self._listen.accept()
        conn.setblocking(False)
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        return AirSocket(conn)

    def connect(self) -> AirSocket:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(_CONNECT_TIMEOUT)
        try:
            sock.connect((self.host, self.port))
        except OSError:
            sock.close()
            raise
        sock.setblocking(False)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        return AirSocket(sock)

    def close(self) -> None:
        if self._listen is not None:
            try:
                self._listen.close()
            except OSError:
                pass
            self._listen = None

    @property
    def listen_sock(self) -> Optional[socket.socket]:
        return self._listen
