"""Minimal UNIX domain socket client for communicating with the firewall ELF."""
import socket
import os
from typing import Tuple

class FirewallClient:
    """
    Minimal UNIX socket client.
    Sends raw packet frames to the firewall and receives:
    [1-byte status (0x01 = valid, 0x00 = invalid)][echoed packet bytes].
    """
    def __init__(self, socket_path: str = "/tmp/firewall", sock_type: int = socket.SOCK_STREAM, timeout: float = 2.0):
        self.socket_path = socket_path
        self.sock_type = sock_type
        self.timeout = timeout
        self.sock = None
        self._local_dgram_path = None

    def connect(self):
        if self.sock is not None:
            return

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
            raise ValueError(f"Unsupported socket type: {self.sock_type}")

    def send_packet(self, packet_bytes: bytes) -> Tuple[bool, bytes]:
        """
        Send a single packet frame to the firewall.
        Returns:
            (is_valid: bool, echoed_packet: bytes)
        """
        if self.sock is None:
            self.connect()

        # Send packet
        self.sock.send(packet_bytes)

        # Receive 1-byte verdict + echoed packet
        # In SOCK_DGRAM or SOCK_STREAM, we read up to buffer size (e.g. 65536)
        resp = self.sock.recv(65536)
        if not resp:
            raise ConnectionError("Firewall closed connection or empty response")

        verdict_byte = resp[0]
        echoed_pkt = resp[1:]
        is_valid = (verdict_byte == 0x01)
        return is_valid, echoed_pkt

    def close(self):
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

    def __enter__(self):
        self.connect()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()
