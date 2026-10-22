"""Mock firewall daemon for testing against /tmp/firewall."""
import os
import socket
import struct
import threading
from typing import Dict, Tuple

class MockFirewall:
    """
    Mock firewall server that mimics the C DPDK plugin over a UNIX domain socket.
    Validates TCP packets using basic conntrack:
    - Never-before-seen session MUST begin with SYN (and ACK=0).
    - Otherwise, returns 0x00 (invalid).
    - If conntracked, returns 0x01 (valid) + echoed packet content.
    """
    def __init__(self, socket_path: str = "/tmp/firewall", sock_type: int = socket.SOCK_STREAM):
        self.socket_path = socket_path
        self.sock_type = sock_type
        self.conntrack_table: Dict[Tuple[str, int, str, int], str] = {}
        self.running = False
        self.server_sock = None
        self.thread = None
        self.received_count = 0
        self.valid_count = 0
        self.invalid_count = 0

    def _extract_tcp(self, packet: bytes):
        """Extracts (src_ip, src_port, dst_ip, dst_port, syn, ack) unwrapping VLAN/PPPoE/EtherIP."""
        data = packet
        if len(data) < 14:
            return None

        # Check EtherIP (starts with outer IPv4 proto 97)
        if len(data) >= 36:
            outer_ethertype = struct.unpack('!H', data[12:14])[0]
            if outer_ethertype == 0x0800 and data[23] == 97:
                # Strip outer L2(14) + IP(20) + EtherIP(2) = 36
                data = data[36:]

        if len(data) < 14:
            return None

        ethertype = struct.unpack('!H', data[12:14])[0]
        offset = 14

        # Strip VLAN tags
        while ethertype in (0x8100, 0x88A8) and len(data) >= offset + 4:
            ethertype = struct.unpack('!H', data[offset + 2:offset + 4])[0]
            offset += 4

        # Strip PPPoE
        if ethertype == 0x8864 and len(data) >= offset + 8:
            ppp_proto = struct.unpack('!H', data[offset + 6:offset + 8])[0]
            offset += 8
            if ppp_proto == 0x0021:
                ethertype = 0x0800

        # Check for IPv4
        if ethertype != 0x0800 or len(data) < offset + 20:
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
        """Validate packet with TCP conntracker."""
        self.received_count += 1
        tcp_info = self._extract_tcp(packet)
        if tcp_info is None:
            # Non-TCP or unparseable: default pass for ARP/ICMP or test traffic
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
            else:
                # Non-SYN packet in never-conntracked session: INVALID!
                self.invalid_count += 1
                return False
        else:
            # Session is tracked
            self.valid_count += 1
            return True

    def _handle_stream_client(self, client_sock):
        try:
            while self.running:
                data = client_sock.recv(65536)
                if not data:
                    break
                is_valid = self.validate_packet(data)
                verdict_byte = b'\x01' if is_valid else b'\x00'
                client_sock.sendall(verdict_byte + data)
        except Exception:
            pass
        finally:
            client_sock.close()

    def _run_server(self):
        if os.path.exists(self.socket_path):
            try:
                os.unlink(self.socket_path)
            except OSError:
                pass

        if self.sock_type == socket.SOCK_STREAM:
            self.server_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.server_sock.bind(self.socket_path)
            self.server_sock.listen(5)
            self.server_sock.settimeout(0.5)

            while self.running:
                try:
                    conn, _ = self.server_sock.accept()
                    t = threading.Thread(target=self._handle_stream_client, args=(conn,), daemon=True)
                    t.start()
                except socket.timeout:
                    continue
                except Exception:
                    break
        elif self.sock_type == socket.SOCK_DGRAM:
            self.server_sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
            self.server_sock.bind(self.socket_path)
            self.server_sock.settimeout(0.5)

            while self.running:
                try:
                    data, addr = self.server_sock.recvfrom(65536)
                    is_valid = self.validate_packet(data)
                    verdict = b'\x01' if is_valid else b'\x00'
                    self.server_sock.sendto(verdict + data, addr)
                except socket.timeout:
                    continue
                except Exception:
                    break

    def start(self):
        self.running = True
        self.thread = threading.Thread(target=self._run_server, daemon=True)
        self.thread.start()

    def stop(self):
        self.running = False
        if self.server_sock:
            try:
                self.server_sock.close()
            except Exception:
                pass
        if os.path.exists(self.socket_path):
            try:
                os.unlink(self.socket_path)
            except OSError:
                pass
        if self.thread:
            self.thread.join(timeout=1.0)

    def __enter__(self):
        self.start()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.stop()
