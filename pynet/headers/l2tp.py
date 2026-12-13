"""L2TP (RFC 2661) - Layer Two Tunneling Protocol v2 data channel over UDP.

Data-plane only: the whole inner Ethernet frame is wrapped in an L2TPv2
data message over UDP (EtherIP tunnel style). No discovery or control
plane (SCCRQ/ICQ etc.) is implemented.
"""
import socket
import struct
from typing import Optional, Tuple

from ..errors import FrameError
from .checksum import internet_checksum
from .ethernet import ETHERTYPE_IPV4, mac_to_bytes

IPPROTO_UDP = 17
L2TP_PORT = 1701
L2TP_VERSION_2 = 2

# Flag bits in the 16-bit flags/version word (RFC 2661 section 3.1).
L2TP_FLAG_T = 0x8000  # 1 = control message, 0 = data message
L2TP_FLAG_L = 0x4000  # Length field present
L2TP_FLAG_S = 0x0800  # Ns/Nr sequence numbers present
L2TP_FLAG_O = 0x0200  # Offset Size field present
L2TP_FLAG_P = 0x0100  # Priority
L2TP_VER_MASK = 0x000F  # Version field; must be 2 for L2TPv2

class L2TPHeader:
    """Represents an L2TPv2 data-channel tunnel over UDP port 1701."""
    def __init__(self,
                 src_ip: str = "192.168.100.1",
                 dst_ip: str = "192.168.100.2",
                 outer_src_mac: str = "02:00:00:00:01:00",
                 outer_dst_mac: str = "02:00:00:00:02:00",
                 tunnel_id: int = 1,
                 session_id: int = 1,
                 src_port: int = L2TP_PORT,
                 dst_port: int = L2TP_PORT,
                 priority: bool = False):
        if not (0 <= tunnel_id <= 0xFFFF):
            raise FrameError(f"L2TP tunnel ID must be 0-65535, got {tunnel_id}")
        if not (0 <= session_id <= 0xFFFF):
            raise FrameError(
                f"L2TP session ID must be 0-65535, got {session_id}")
        if not (1 <= src_port <= 0xFFFF):
            raise FrameError(
                f"L2TP source port must be 1-65535, got {src_port}")
        if not (1 <= dst_port <= 0xFFFF):
            raise FrameError(
                f"L2TP destination port must be 1-65535, got {dst_port}")
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.outer_src_mac = mac_to_bytes(outer_src_mac)
        self.outer_dst_mac = mac_to_bytes(outer_dst_mac)
        self.tunnel_id = tunnel_id
        self.session_id = session_id
        self.src_port = src_port
        self.dst_port = dst_port
        self.priority = bool(priority)

    def pack(self, inner_frame: bytes) -> bytes:
        """Build outer L2 + IPv4 + UDP + L2TP data header (checksums included).

        The Length field is emitted (L bit set) so the total message
        length can be validated on reception. Sequence numbers and offset
        padding are not sent (S = O = 0).
        """
        l2tp_len = 8 + len(inner_frame)  # flags+len+tid+sid + payload
        flags = L2TP_VERSION_2 | L2TP_FLAG_L
        if self.priority:
            flags |= L2TP_FLAG_P
        l2tp_hdr = struct.pack('!HHHH', flags, l2tp_len,
                               self.tunnel_id, self.session_id)

        # UDP over IPv4: checksum via pseudo-header (RFC 768).
        udp_len = 8 + l2tp_len
        src_b = socket.inet_aton(self.src_ip)
        dst_b = socket.inet_aton(self.dst_ip)
        pseudo = (src_b + dst_b + b'\x00'
                  + struct.pack('!BBH', 0, IPPROTO_UDP, udp_len))
        udp_no_csum = struct.pack('!HHHH', self.src_port, self.dst_port,
                                  udp_len, 0)
        csum = internet_checksum(pseudo + udp_no_csum + l2tp_hdr + inner_frame)
        if csum == 0:
            csum = 0xFFFF  # RFC 768: a zero checksum goes on the wire as ones
        udp_hdr = udp_no_csum[:6] + struct.pack('!H', csum)

        # Outer L2: dst_mac (6) + src_mac (6) + ethertype 0x0800 (2) = 14
        outer_l2 = (self.outer_dst_mac + self.outer_src_mac
                    + struct.pack('!H', ETHERTYPE_IPV4))

        # Outer IP: 20 bytes IPv4, total = 20 (IP) + UDP length
        total_ip_len = 20 + udp_len
        ip_ver_ihl = (4 << 4) | 5
        dscp_ecn = 0
        identification = 0x1234
        flags_frag = 0x4000  # Don't fragment
        ttl = 64
        protocol = IPPROTO_UDP

        header_no_csum = struct.pack(
            '!BBHHHBBH4s4s',
            ip_ver_ihl, dscp_ecn, total_ip_len, identification, flags_frag,
            ttl, protocol, 0, src_b, dst_b
        )
        ip_csum = internet_checksum(header_no_csum)
        ip_header = (header_no_csum[:10] + struct.pack('!H', ip_csum)
                     + header_no_csum[12:])

        return outer_l2 + ip_header + udp_hdr + l2tp_hdr

def encapsulate_l2tp(inner_frame: bytes, l2tp_header: L2TPHeader) -> bytes:
    """Encapsulates an entire Ethernet frame inside L2TPv2 data / UDP."""
    return l2tp_header.pack(inner_frame) + inner_frame

def decapsulate_l2tp(tunnel_frame: bytes) -> Tuple[L2TPHeader, bytes]:
    """Decapsulates an L2TP data frame and returns the inner Ethernet frame."""
    # Outer L2 (14) + Outer IP (20) + UDP (8) + minimal L2TP header (6)
    if len(tunnel_frame) < 48:
        raise FrameError(
            f"Packet too short for L2TP tunnel ({len(tunnel_frame)} < 48)")

    outer_dst_mac = tunnel_frame[0:6]
    outer_src_mac = tunnel_frame[6:12]
    outer_ethertype = struct.unpack('!H', tunnel_frame[12:14])[0]
    if outer_ethertype != ETHERTYPE_IPV4:
        raise FrameError(
            f"Outer EtherType must be IPv4 (0x0800), got 0x{outer_ethertype:04x}")

    # Parse IP header
    ihl = (tunnel_frame[14] & 0x0F) * 4
    if ihl != 20:
        raise FrameError(f"Outer IPv4 header must be 20 bytes (IHL=5), got {ihl}")
    total_len = struct.unpack('!H', tunnel_frame[16:18])[0]
    if total_len != len(tunnel_frame) - 14:
        raise FrameError(
            f"Outer IPv4 total length {total_len} disagrees with frame "
            f"({len(tunnel_frame) - 14})")

    ip_proto = tunnel_frame[23]
    if ip_proto != IPPROTO_UDP:
        raise FrameError(f"Expected IP protocol 17 (UDP), got {ip_proto}")

    src_ip = socket.inet_ntoa(tunnel_frame[26:30])
    dst_ip = socket.inet_ntoa(tunnel_frame[30:34])

    # UDP header (RFC 768): the length covers header + payload.
    src_port, dst_port, udp_len, _udp_csum = struct.unpack(
        '!HHHH', tunnel_frame[34:42])
    if udp_len != len(tunnel_frame) - 34:
        raise FrameError(
            f"UDP length {udp_len} disagrees with frame "
            f"({len(tunnel_frame) - 34})")
    if dst_port != L2TP_PORT:
        raise FrameError(
            f"Expected L2TP UDP destination port {L2TP_PORT}, got {dst_port}")

    # L2TP data header (RFC 2661 section 3.1).
    flags = struct.unpack('!H', tunnel_frame[42:44])[0]
    if flags & L2TP_FLAG_T:
        raise FrameError("L2TP control message (T bit set); data expected")
    version = flags & L2TP_VER_MASK
    if version != L2TP_VERSION_2:
        raise FrameError(f"Unsupported L2TP version {version}; expected 2")

    ptr = 44
    length: Optional[int] = None
    if flags & L2TP_FLAG_L:
        if len(tunnel_frame) < ptr + 2:
            raise FrameError("Packet too short for L2TP length field")
        length = struct.unpack('!H', tunnel_frame[ptr:ptr + 2])[0]
        ptr += 2

    if ptr + 4 > len(tunnel_frame):
        raise FrameError("Packet too short for L2TP tunnel/session IDs")
    tunnel_id, session_id = struct.unpack('!HH', tunnel_frame[ptr:ptr + 4])
    ptr += 4

    if flags & L2TP_FLAG_S:
        if ptr + 4 > len(tunnel_frame):
            raise FrameError("Packet too short for L2TP sequence numbers")
        ptr += 4  # Ns/Nr skipped; the wrapper is stateless

    if flags & L2TP_FLAG_O:
        if ptr + 2 > len(tunnel_frame):
            raise FrameError("Packet too short for L2TP offset size")
        offset_size = struct.unpack('!H', tunnel_frame[ptr:ptr + 2])[0]
        ptr += 2 + offset_size
        if ptr > len(tunnel_frame):
            raise FrameError("L2TP offset padding exceeds frame")

    # The Length field counts the whole L2TP message (header + payload),
    # which is everything after the 42-byte Ethernet/IPv4/UDP prefix.
    if length is not None and length != len(tunnel_frame) - 42:
        raise FrameError(
            f"L2TP length field {length} disagrees with frame "
            f"({len(tunnel_frame) - 42})")

    inner_frame = tunnel_frame[ptr:]

    hdr = L2TPHeader(src_ip=src_ip, dst_ip=dst_ip, tunnel_id=tunnel_id,
                     session_id=session_id, src_port=src_port,
                     dst_port=dst_port, priority=bool(flags & L2TP_FLAG_P))
    hdr.outer_dst_mac = outer_dst_mac
    hdr.outer_src_mac = outer_src_mac

    return hdr, inner_frame
