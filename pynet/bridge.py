"""Bi-directional packet bridge between TAP endpoints and the firewall UNIX
socket."""
import os
import select
import socket
import struct
import subprocess
import threading
from dataclasses import dataclass
from types import TracebackType
from typing import Optional, Tuple, Type

from .errors import StateError, TransportError
from .firewall_client import FirewallClient
from .headers.pipeline import HeaderPipeline
from .netns import child_stderr_tail, spawn_rootless_endpoint, terminate_child

# Generous bounds for events that are guaranteed to happen on a healthy setup;
# they only fire on real failures, so tests never depend on fixed sleeps.
_READY_TIMEOUT = 10.0
_JOIN_TIMEOUT = 3.0

_SocketPair = Tuple[socket.socket, socket.socket]

@dataclass
class BridgeStats:
    client_to_server_pkts: int = 0
    server_to_client_pkts: int = 0
    valid_packets: int = 0
    dropped_packets: int = 0

    @property
    def total_packets(self) -> int:
        return self.client_to_server_pkts + self.server_to_client_pkts

class FirewallBridge:
    """
    Orchestrates the two rootless network namespaces, the header encapsulation pipeline,
    and the firewall UNIX domain socket communication.
    """
    def __init__(self,
                 firewall_socket_path: str = "/tmp/firewall",
                 firewall_sock_type: int = socket.SOCK_STREAM,
                 client_ip: str = "10.0.0.1",
                 server_ip: str = "10.0.0.2",
                 client_mac: str = "02:00:00:00:00:01",
                 server_mac: str = "02:00:00:00:00:02",
                 pipeline: Optional[HeaderPipeline] = None):

        self.firewall_socket_path = firewall_socket_path
        self.firewall_sock_type = firewall_sock_type
        self.client_ip = client_ip
        self.server_ip = server_ip
        self.client_mac = client_mac
        self.server_mac = server_mac
        self.pipeline = pipeline or HeaderPipeline()
        self.stats = BridgeStats()

        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._fw_client: Optional[FirewallClient] = None
        self._fatal_error: Optional[BaseException] = None

        self._cli_proc: Optional[subprocess.Popen] = None
        self._cli_ctl: Optional[socket.socket] = None
        self._cli_data: Optional[socket.socket] = None
        self._cli_tap: Optional[int] = None

        self._srv_proc: Optional[subprocess.Popen] = None
        self._srv_ctl: Optional[socket.socket] = None
        self._srv_data: Optional[socket.socket] = None
        self._srv_tap: Optional[int] = None

    @property
    def error(self) -> Optional[BaseException]:
        """First fatal error seen by the bridge loop, if any."""
        return self._fatal_error

    def start(self) -> None:
        """Spawns client/server endpoints and connects to the firewall."""
        try:
            # 1. Connect to firewall socket
            self._fw_client = FirewallClient(
                socket_path=self.firewall_socket_path,
                sock_type=self.firewall_sock_type
            )
            self._fw_client.connect()

            # 2. Spawn server endpoint
            (self._srv_proc, self._srv_ctl,
             self._srv_data, self._srv_tap) = spawn_rootless_endpoint(
                name="tap_srv",
                ip=self.server_ip,
                mac=self.server_mac,
                peer_ip=self.client_ip,
                peer_mac=self.client_mac
            )

            # 3. Spawn client endpoint
            (self._cli_proc, self._cli_ctl,
             self._cli_data, self._cli_tap) = spawn_rootless_endpoint(
                name="tap_cli",
                ip=self.client_ip,
                mac=self.client_mac,
                peer_ip=self.server_ip,
                peer_mac=self.server_mac
            )

            # 4. Start bridge processing thread
            self._running = True
            self._thread = threading.Thread(target=self._bridge_loop, daemon=True)
            self._thread.start()
        except BaseException:
            # A half-started bridge must never leak: tear everything down
            # before re-raising (close() is idempotent and None-safe).
            self.close()
            raise

    def set_pipeline(self, pipeline: HeaderPipeline) -> None:
        """Update header encapsulation pipeline at runtime."""
        self.pipeline = pipeline

    def start_session(self, port: int = 8080,
                      timeout: float = _READY_TIMEOUT) -> _SocketPair:
        """
        Signals server and client to initialize a TCP session and waits until
        both endpoints confirm readiness (server listening, client connected).
        Returns:
            (client_stream, server_stream): standard Python stream sockets.
        """
        if self._srv_ctl is None or self._cli_ctl is None:
            raise StateError("bridge not started")

        # Signal server to listen
        port_bytes = struct.pack('!H', port)
        try:
            self._srv_ctl.sendall(b'S' + port_bytes)
        except OSError as e:
            raise TransportError(
                f"cannot signal server endpoint "
                f"({self._child_diag(self._srv_proc)}): {e}") from e
        self._wait_ready(self._srv_ctl, self._srv_proc, "server", timeout)

        # Signal client to connect
        try:
            self._cli_ctl.sendall(b'C' + port_bytes)
        except OSError as e:
            raise TransportError(
                f"cannot signal client endpoint "
                f"({self._child_diag(self._cli_proc)}): {e}") from e
        self._wait_ready(self._cli_ctl, self._cli_proc, "client", timeout)

        cli_data, srv_data = self._cli_data, self._srv_data
        assert cli_data is not None and srv_data is not None
        return cli_data, srv_data

    def _wait_ready(self, ctl: socket.socket,
                    proc: Optional[subprocess.Popen],
                    who: str, timeout: float) -> None:
        """Block until the child confirms readiness; fail loudly with diagnostics."""
        ctl.settimeout(timeout)
        try:
            resp = ctl.recv(1)
        except socket.timeout:
            raise TimeoutError(
                f"{who} endpoint not ready within {timeout}s "
                f"({self._child_diag(proc)})") from None
        except OSError as e:
            raise TransportError(
                f"{who} control socket failure ({self._child_diag(proc)}): {e}") from e
        finally:
            ctl.settimeout(None)

        if resp != b'R':
            detail = ("child exited during setup" if not resp
                      else f"unexpected byte {resp!r}")
            raise TransportError(
                f"{who} endpoint not ready: {detail} ({self._child_diag(proc)})")

    @staticmethod
    def _child_diag(proc: Optional[subprocess.Popen]) -> str:
        """Exit status plus whatever the child wrote to stderr (never blocks)."""
        if proc is None:
            return "no process"
        status = proc.poll()
        text = child_stderr_tail(proc)
        out = f"exit={status}"
        return out + (f" stderr: {text}" if text else "")

    def _process_packet(self, raw_pkt: bytes, src_tap: int, dst_tap: int,
                        is_cli_to_srv: bool) -> None:
        """Encapsulate, send to firewall, inspect verdict, and forward if valid."""
        fw = self._fw_client
        assert fw is not None  # start() wires the client before the loop runs
        # Update directional stats
        if is_cli_to_srv:
            self.stats.client_to_server_pkts += 1
        else:
            self.stats.server_to_client_pkts += 1

        # 1. Encapsulate with custom headers (VLAN / PPPoE / EtherIP / mutator)
        wire_pkt = self.pipeline.encapsulate(raw_pkt)

        # 2. Send through firewall UNIX socket and check verdict
        is_valid, echoed_pkt = fw.send_packet(wire_pkt)

        if is_valid:
            self.stats.valid_packets += 1
            # 3. Decapsulate to recover inner Ethernet frame for target TAP
            _, inner_frame = self.pipeline.decapsulate(echoed_pkt)
            os.write(dst_tap, inner_frame)
        else:
            self.stats.dropped_packets += 1
            # Dropped by firewall: do not forward to destination TAP

    def _bridge_loop(self) -> None:
        """Loop reading client/server TAPs, playing packets through firewall."""
        cli_tap, srv_tap = self._cli_tap, self._srv_tap
        assert cli_tap is not None and srv_tap is not None
        fds = [cli_tap, srv_tap]
        while self._running:
            try:
                r, _, _ = select.select(fds, [], [], 0.05)
                for fd in r:
                    if fd == cli_tap:
                        pkt = os.read(cli_tap, 65536)
                        if pkt:
                            self._process_packet(
                                pkt, cli_tap, srv_tap,
                                is_cli_to_srv=True)
                    elif fd == srv_tap:
                        pkt = os.read(srv_tap, 65536)
                        if pkt:
                            self._process_packet(
                                pkt, srv_tap, cli_tap,
                                is_cli_to_srv=False)
            except Exception as e:
                if not self._running:
                    break
                # A broken bridge must fail the session loudly instead of
                # spinning silently: record the error, kill the endpoints so
                # session reads hit EOF immediately, and stop the loop.
                self._fatal_error = e
                self._kill_endpoints()
                break

    def _kill_endpoints(self) -> None:
        for proc in (self._cli_proc, self._srv_proc):
            if proc is not None:
                terminate_child(proc)

    def inject_raw(self, wire_packet: bytes) -> Tuple[bool, bytes]:
        """Directly inject a raw packet frame into the firewall UNIX socket."""
        if self._fw_client is None:
            raise StateError("bridge not started")
        return self._fw_client.send_packet(wire_packet)

    def close(self) -> None:
        """Terminate processes, sockets, and TAP descriptors. Idempotent."""
        self._running = False
        if self._thread:
            # Every blocking point in the loop is bounded (~2s firewall
            # timeout), so the thread always exits within this window; after
            # it, closing fds underneath it is safe.
            self._thread.join(timeout=_JOIN_TIMEOUT)
            self._thread = None

        if self._fw_client:
            self._fw_client.close()
            self._fw_client = None

        for attr in ("_cli_proc", "_srv_proc"):
            proc = getattr(self, attr)
            if proc is not None:
                terminate_child(proc)
                setattr(self, attr, None)

        for attr in ("_cli_tap", "_srv_tap"):
            fd = getattr(self, attr)
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
                setattr(self, attr, None)

        for attr in ("_cli_ctl", "_cli_data", "_srv_ctl", "_srv_data"):
            sock = getattr(self, attr)
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
                setattr(self, attr, None)

    def __enter__(self) -> "FirewallBridge":
        self.start()
        return self

    def __exit__(self, exc_type: Optional[Type[BaseException]],
                 exc_val: Optional[BaseException],
                 exc_tb: Optional[TracebackType]) -> None:
        self.close()
