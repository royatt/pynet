"""Mock firewall daemon for testing against /tmp/firewall."""
import os
import socket
import struct
import threading
from types import TracebackType
from typing import Dict, Optional, Set, Tuple, Type

from .errors import ConfigError, FrameError
from .headers.ethertypes import (
    ETHERTYPE_ARP,
    ETHERTYPE_IPV4,
    ETHERTYPE_IPV6,
    ETHERTYPE_MAC_CONTROL,
    ETHERTYPE_PPPOE_SESSION,
    ETHERTYPE_QINQ,
    ETHERTYPE_RARP,
    ETHERTYPE_VLAN,
)
from .headers.mac_control import MAC_CONTROL_PAUSE

_ETHERTYPE_IPV4 = ETHERTYPE_IPV4
_ETHERTYPE_IPV6 = ETHERTYPE_IPV6
_ETHERTYPE_VLAN = ETHERTYPE_VLAN
_ETHERTYPE_QINQ = ETHERTYPE_QINQ
_ETHERTYPE_PPPOE_SESSION = ETHERTYPE_PPPOE_SESSION
_ETHERTYPE_ARP = ETHERTYPE_ARP
_ETHERTYPE_RARP = ETHERTYPE_RARP
_ETHERTYPE_MAC_CONTROL = ETHERTYPE_MAC_CONTROL

_TcpTuple = Tuple[str, int, str, int, bool, bool]


class MockFirewall:
    """
    Mock firewall server that mimics the C DPDK plugin over a UNIX domain socket.
    Validates TCP packets using basic conntrack:
    - Never-before-seen session MUST begin with SYN (and ACK=0).
    - Otherwise, returns 0x00 (invalid).
    - If conntracked, returns 0x01 (valid) + echoed packet content.

    In stream mode, frames are reassembled from the raw byte stream using the
    Ethernet/VLAN/IPv4/IPv6/PPPoE length fields they carry. recv() boundaries
    therefore never matter: coalesced, split, or partial writes all frame
    identically. The server socket is bound and listening synchronously in
    start(), so the path is live before start() returns -- no startup races.
    """
    def __init__(self, socket_path: str = "/tmp/firewall",
                 sock_type: int = socket.SOCK_STREAM):
        self.socket_path = socket_path
        self.sock_type = sock_type
        self.conntrack_table: Dict[Tuple, str] = {}
        self.running = False
        self.server_sock: Optional[socket.socket] = None
        self.thread: Optional[threading.Thread] = None
        self.received_count = 0
        self.valid_count = 0
        self.invalid_count = 0
        # First error seen by any handler thread, for diagnostics.
        self.error: Optional[BaseException] = None
        self._lock = threading.Lock()
        self._clients: Set[socket.socket] = set()

    def stats(self) -> Dict[str, int]:
        """Snapshot of the verdict counters as a plain dict copy."""
        with self._lock:
            return {"received_count": self.received_count,
                    "valid_count": self.valid_count,
                    "invalid_count": self.invalid_count}

    @staticmethod
    def _frame_length(data: bytes) -> int:
        """
        Total on-wire length of the first Ethernet frame encoded in `data`,
        or -1 if not enough bytes are buffered yet to decide.

        Understands exactly the encodings pynet produces: plain Ethernet,
        802.1Q/Q-in-Q VLAN tag chains, PPPoE sessions, IPv4, IPv6, ARP and
        RARP (RFC 826 / RFC 903), 802.3 length-framed (LLC/SNAP) frames, and
        802.3 MAC Control PAUSE.  Variable-length protocols (MPLS, Slow
        Protocols, CFM, LLDP, ...) carry no in-frame length and still raise
        FrameError.
        """
        if len(data) < 14:
            return -1
        off = 14
        ethertype = struct.unpack('!H', data[12:14])[0]
        while ethertype in (_ETHERTYPE_VLAN, _ETHERTYPE_QINQ):
            if len(data) < off + 4:
                return -1
            ethertype = struct.unpack('!H', data[off + 2:off + 4])[0]
            off += 4

        # 802.3 length-framed frame: a type/length field <= 1500 is the
        # LLC+payload length, not an EtherType (IEEE 802.3 / RFC 1042).
        # `off` already points past the length field, at the LLC header.
        if ethertype <= 0x05DC:
            return off + ethertype

        if ethertype in (_ETHERTYPE_ARP, _ETHERTYPE_RARP):
            # RFC 826 / RFC 903: 8-octet header, then hln + pln octets for
            # each of the sender and target address pairs.
            if len(data) < off + 6:
                return -1
            hln, pln = data[off + 4], data[off + 5]
            if hln > 32 or pln > 32:
                raise FrameError(
                    f"MockFirewall: bogus ARP/RARP address lengths {hln}/{pln}")
            return off + 8 + 2 * (hln + pln)

        if ethertype == _ETHERTYPE_MAC_CONTROL:
            if len(data) < off + 2:
                return -1
            opcode, = struct.unpack('!H', data[off:off + 2])
            if opcode != MAC_CONTROL_PAUSE:
                raise FrameError(
                    f"MockFirewall: cannot frame MAC Control opcode 0x{opcode:04x}")
            return off + 4  # opcode + 2-octet pause quantum

        if ethertype == _ETHERTYPE_IPV4:
            if len(data) < off + 4:
                return -1
            total_ip = struct.unpack('!H', data[off + 2:off + 4])[0]
            if total_ip < 20:
                raise FrameError(f"MockFirewall: bogus IPv4 total length {total_ip}")
            return off + total_ip

        if ethertype == _ETHERTYPE_IPV6:
            if len(data) < off + 6:
                return -1
            payload_len = struct.unpack('!H', data[off + 4:off + 6])[0]
            return off + 40 + payload_len

        if ethertype == _ETHERTYPE_PPPOE_SESSION:
            if len(data) < off + 6:
                return -1
            pppoe_len = struct.unpack('!H', data[off + 4:off + 6])[0]
            # The 6-byte PPPoE header is followed by its payload, whose length
            # (including the 2-byte PPP protocol field) is pppoe_len.
            return off + 6 + pppoe_len

        raise FrameError(f"MockFirewall: cannot frame ethertype 0x{ethertype:04x}")

    def _extract_tcp(self,
                     packet: bytes) -> Optional["_TcpTuple"]:
        """Extracts (src_ip, src_port, dst_ip, dst_port, syn, ack), unwrapping
        VLAN/PPPoE/EtherIP."""
        data = packet
        if len(data) < 14:
            return None

        # Check EtherIP (starts with outer IPv4 proto 97)
        if len(data) >= 36:
            outer_ethertype = struct.unpack('!H', data[12:14])[0]
            if outer_ethertype == _ETHERTYPE_IPV4 and data[23] == 97:
                # Strip outer L2(14) + IP(20) + EtherIP(2) = 36
                data = data[36:]

        if len(data) < 14:
            return None

        ethertype = struct.unpack('!H', data[12:14])[0]
        offset = 14

        # Strip VLAN tags
        while (ethertype in (_ETHERTYPE_VLAN, _ETHERTYPE_QINQ)
               and len(data) >= offset + 4):
            ethertype = struct.unpack('!H', data[offset + 2:offset + 4])[0]
            offset += 4

        # Strip PPPoE
        if ethertype == _ETHERTYPE_PPPOE_SESSION and len(data) >= offset + 8:
            ppp_proto = struct.unpack('!H', data[offset + 6:offset + 8])[0]
            offset += 8
            if ppp_proto == 0x0021:
                ethertype = _ETHERTYPE_IPV4

        # Check for IPv4
        if ethertype != _ETHERTYPE_IPV4 or len(data) < offset + 20:
            return None

        ip_hdr = data[offset:offset + 20]
        proto = ip_hdr[9]
        if proto != 6:  # TCP
            return None

        src_ip = socket.inet_ntoa(ip_hdr[12:16])
        dst_ip = socket.inet_ntoa(ip_hdr[16:20])
        ihl = (ip_hdr[0] & 0x0F) * 4
        tcp_offset = offset + ihl

        if len(data) < tcp_offset + 20:
            return None

        tcp_hdr = data[tcp_offset:tcp_offset + 20]
        src_port, dst_port = struct.unpack('!HH', tcp_hdr[:4])
        flags = tcp_hdr[13]
        syn = bool(flags & 0x02)
        ack = bool(flags & 0x10)
        return src_ip, src_port, dst_ip, dst_port, syn, ack

    def validate_packet(self, packet: bytes) -> bool:
        """Validate packet with TCP conntracker. Thread-safe."""
        tcp_info = self._extract_tcp(packet)
        with self._lock:
            self.received_count += 1
            if tcp_info is None:
                # Non-TCP or unparseable (ARP/ICMP/MLD/test traffic): default pass
                self.valid_count += 1
                return True

            src_ip, src_port, dst_ip, dst_port, syn, ack = tcp_info
            # Canonical flow key (bidirectional)
            flow_key = tuple(sorted([(src_ip, src_port), (dst_ip, dst_port)]))

            if flow_key not in self.conntrack_table:
                # New session MUST begin with SYN (and without ACK)
                if syn and not ack:
                    self.conntrack_table[flow_key] = 'SYN_SENT'
                    self.valid_count += 1
                    return True
                # Non-SYN packet in never-conntracked session: INVALID!
                self.invalid_count += 1
                return False

            # Session is tracked
            self.valid_count += 1
            return True

    def _record_error(self, exc: BaseException) -> None:
        with self._lock:
            if self.error is None:
                self.error = exc

    def _handle_stream_client(self, client_sock: socket.socket) -> None:
        buf = b""
        try:
            while self.running:
                # Reassemble exactly one frame from the byte stream; how the
                # sender chunked its writes carries no meaning here.  The
                # length may be decidable from the header alone, so wait for
                # the full frame_len bytes -- slicing a partial buffer would
                # frame garbage and misparse the remainder.
                while True:
                    frame_len = self._frame_length(buf)
                    if frame_len >= 0 and len(buf) >= frame_len:
                        break
                    chunk = client_sock.recv(65536)
                    if not chunk:
                        return  # client went away mid-frame
                    buf += chunk
                frame, buf = buf[:frame_len], buf[frame_len:]

                is_valid = self.validate_packet(frame)
                client_sock.sendall((b'\x01' if is_valid else b'\x00') + frame)
        except Exception as e:
            if self.running:
                self._record_error(e)  # shutdown-time OSErrors are expected, not errors
        finally:
            with self._lock:
                self._clients.discard(client_sock)
            try:
                client_sock.close()
            except OSError:
                pass

    def _run_server(self) -> None:
        server_sock = self.server_sock
        assert server_sock is not None  # start() binds before the thread runs
        try:
            if self.sock_type == socket.SOCK_STREAM:
                while self.running:
                    try:
                        conn, _ = server_sock.accept()
                    except socket.timeout:
                        continue
                    except OSError:
                        break  # server socket closed by stop()
                    with self._lock:
                        self._clients.add(conn)
                    t = threading.Thread(target=self._handle_stream_client,
                                         args=(conn,), daemon=True)
                    t.start()
            elif self.sock_type == socket.SOCK_DGRAM:
                while self.running:
                    try:
                        data, addr = server_sock.recvfrom(65536)
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    is_valid = self.validate_packet(data)
                    try:
                        server_sock.sendto(
                            (b'\x01' if is_valid else b'\x00') + data, addr)
                    except OSError:
                        break
            else:
                raise ConfigError(f"Unsupported socket type: {self.sock_type}")
        except Exception as e:
            if self.running:
                self._record_error(e)  # shutdown-time OSErrors are expected, not errors

    def start(self) -> None:
        # Bind/listen happens synchronously so the socket path is live and
        # connectable before start() returns -- callers never need to guess
        # with sleeps whether the server is up.
        try:
            if os.path.exists(self.socket_path):
                try:
                    os.unlink(self.socket_path)
                except OSError:
                    pass
            self.server_sock = socket.socket(socket.AF_UNIX, self.sock_type)
            self.server_sock.bind(self.socket_path)
            if self.sock_type == socket.SOCK_STREAM:
                self.server_sock.listen(5)
            self.server_sock.settimeout(0.2)
        except BaseException:
            if self.server_sock is not None:
                self.server_sock.close()
                self.server_sock = None
            raise

        self.running = True
        self.thread = threading.Thread(target=self._run_server, daemon=True)
        self.thread.start()

    def stop(self) -> None:
        self.running = False
        with self._lock:
            clients = list(self._clients)
            self._clients.clear()
        for conn in clients:
            try:
                conn.close()
            except OSError:
                pass
        if self.server_sock:
            try:
                self.server_sock.close()
            except OSError:
                pass
            self.server_sock = None
        if os.path.exists(self.socket_path):
            try:
                os.unlink(self.socket_path)
            except OSError:
                pass
        if self.thread:
            self.thread.join(timeout=2.0)
            self.thread = None

    def __enter__(self) -> "MockFirewall":
        self.start()
        return self

    def __exit__(self, exc_type: Optional[Type[BaseException]],
                 exc_val: Optional[BaseException],
                 exc_tb: Optional[TracebackType]) -> None:
        self.stop()
