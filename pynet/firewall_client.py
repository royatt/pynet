"""Minimal UNIX domain socket client for communicating with the firewall ELF."""
import os
import socket
from types import TracebackType
from typing import Optional, Tuple, Type

from .errors import ConfigError, TransportError


class FirewallClient:
    """
    Minimal UNIX socket client.
    Sends raw packet frames to the firewall and receives:
    [1-byte status (0x01 = valid, 0x00 = invalid)][echoed packet bytes].

    Framing is exact, never timing-dependent: the stream is written with
    sendall() and the reply is read to its known length (1 verdict byte +
    the echoed packet), so partial writes and short reads cannot corrupt
    the exchange.
    """
    def __init__(self, socket_path: str = "/tmp/firewall",
                 sock_type: int = socket.SOCK_STREAM, timeout: float = 2.0):
        self.socket_path = socket_path
        self.sock_type = sock_type
        self.timeout = timeout
        self.sock: Optional[socket.socket] = None
        self._local_dgram_path: Optional[str] = None

    def connect(self) -> None:
        if self.sock is not None:
            return

        try:
            if self.sock_type == socket.SOCK_STREAM:
                self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                self.sock.settimeout(self.timeout)
                self.sock.connect(self.socket_path)
            elif self.sock_type == socket.SOCK_DGRAM:
                self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
                self.sock.settimeout(self.timeout)
                # DGRAM client needs a temporary socket path to receive replies
                self._local_dgram_path = f"/tmp/pynet_cli_{os.getpid()}_{id(self)}.sock"
                if os.path.exists(self._local_dgram_path):
                    os.unlink(self._local_dgram_path)
                self.sock.bind(self._local_dgram_path)
                self.sock.connect(self.socket_path)
            else:
                raise ConfigError(f"Unsupported socket type: {self.sock_type}")
        except BaseException:
            # Never leave a half-connected socket behind: a later send_packet()
            # would otherwise silently reuse it.
            if self.sock is not None:
                self.sock.close()
                self.sock = None
            raise

    def send_packet(self, packet_bytes: bytes) -> Tuple[bool, bytes]:
        """
        Send a single packet frame to the firewall.
        Returns:
            (is_valid: bool, echoed_packet: bytes)
        """
        if self.sock is None:
            self.connect()
        sock = self.sock
        assert sock is not None  # connect() either sets it or raises

        expected = 1 + len(packet_bytes)
        try:
            if self.sock_type == socket.SOCK_STREAM:
                sock.sendall(packet_bytes)
                resp = self._recv_exact(expected)
            else:
                # DGRAM preserves message boundaries; one recv gets the whole reply.
                sock.send(packet_bytes)
                resp = sock.recv(65536)
        except socket.timeout as e:
            raise TimeoutError(
                f"firewall {self.socket_path} timed out after {self.timeout}s") from e
        except OSError as e:
            raise TransportError(
                f"firewall {self.socket_path} socket failure: {e}") from e

        if not resp:
            raise TransportError("Firewall closed connection or empty response")
        if len(resp) != expected:
            raise TransportError(
                f"short firewall response: got {len(resp)} bytes, expected {expected}")

        return resp[0] == 0x01, resp[1:]

    def _recv_exact(self, n: int) -> bytes:
        """Read exactly n bytes from the connected stream socket."""
        sock = self.sock
        assert sock is not None
        buf = bytearray()
        while len(buf) < n:
            chunk = sock.recv(n - len(buf))
            if not chunk:
                raise TransportError("Firewall closed connection mid-response")
            buf += chunk
        return bytes(buf)

    def close(self) -> None:
        if self.sock:
            try:
                self.sock.close()
            except Exception:
                pass
            self.sock = None
        if self._local_dgram_path and os.path.exists(self._local_dgram_path):
            try:
                os.unlink(self._local_dgram_path)
            except Exception:
                pass
            self._local_dgram_path = None

    def __enter__(self) -> "FirewallClient":
        self.connect()
        return self

    def __exit__(self, exc_type: Optional[Type[BaseException]],
                 exc_val: Optional[BaseException],
                 exc_tb: Optional[TracebackType]) -> None:
        self.close()
