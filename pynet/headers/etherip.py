"""EtherIP (RFC 3378) - Ethernet-in-IPv4 Tunneling."""
import socket
import struct
from typing import Tuple

from ..errors import FrameError
from .ethernet import ETHERTYPE_IPV4, mac_to_bytes

IPPROTO_ETHERIP = 97
ETHERIP_VERSION_3 = 0x3000

def _ip_checksum(header: bytes) -> int:
    """Compute standard Internet Checksum (RFC 1071)."""
    if len(header) % 2 == 1:
        header += b'\x00'
    csum = sum(struct.unpack(f'!{len(header)//2}H', header))
    while (csum >> 16):
        csum = (csum & 0xFFFF) + (csum >> 16)
    return ~csum & 0xFFFF

class EtherIPHeader:
    """Represents EtherIP tunnel encapsulation over an outer IPv4 packet."""
    def __init__(self,
                 src_ip: str = "192.168.100.1",
                 dst_ip: str = "192.168.100.2",
                 outer_src_mac: str = "02:00:00:00:01:00",
                 outer_dst_mac: str = "02:00:00:00:02:00",
                 version: int = 3):
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.outer_src_mac = mac_to_bytes(outer_src_mac)
        self.outer_dst_mac = mac_to_bytes(outer_dst_mac)
        self.version = version

    def pack(self, inner_frame_len: int) -> bytes:
        # Outer L2: dst_mac (6) + src_mac (6) + ethertype 0x0800 (2) = 14 bytes
        outer_l2 = (self.outer_dst_mac + self.outer_src_mac
                    + struct.pack('!H', ETHERTYPE_IPV4))

        # Outer IP: 20 bytes IPv4
        # Total length = 20 (IP) + 2 (EtherIP) + inner_frame_len
        total_ip_len = 20 + 2 + inner_frame_len
        ip_ver_ihl = (4 << 4) | 5
        dscp_ecn = 0
        identification = 0x1234
        flags_frag = 0x4000  # Don't fragment
        ttl = 64
        protocol = IPPROTO_ETHERIP

        ip_src_b = socket.inet_aton(self.src_ip)
        ip_dst_b = socket.inet_aton(self.dst_ip)

        header_no_csum = struct.pack(
            '!BBHHHBBH4s4s',
            ip_ver_ihl, dscp_ecn, total_ip_len, identification, flags_frag,
            ttl, protocol, 0, ip_src_b, ip_dst_b
        )
        csum = _ip_checksum(header_no_csum)
        ip_header = header_no_csum[:10] + struct.pack('!H', csum) + header_no_csum[12:]

        # EtherIP header: 16-bit (version << 12 | reserved)
        etherip_hdr = struct.pack('!H', (self.version & 0xF) << 12)

        return outer_l2 + ip_header + etherip_hdr

def encapsulate_etherip(inner_frame: bytes, etherip_header: EtherIPHeader) -> bytes:
    """Encapsulates an entire Ethernet frame inside EtherIP / IPv4."""
    header_bytes = etherip_header.pack(len(inner_frame))
    return header_bytes + inner_frame

def decapsulate_etherip(tunnel_frame: bytes) -> Tuple[EtherIPHeader, bytes]:
    """Decapsulates an EtherIP frame and returns the inner Ethernet frame."""
    # Outer L2 (14) + Outer IP (20) + EtherIP (2) = 36 bytes min
    if len(tunnel_frame) < 36:
        raise FrameError(
            f"Packet too short for EtherIP tunnel ({len(tunnel_frame)} < 36)")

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
    if ip_proto != IPPROTO_ETHERIP:
        raise FrameError(f"Expected IP protocol 97 (EtherIP), got {ip_proto}")

    src_ip = socket.inet_ntoa(tunnel_frame[26:30])
    dst_ip = socket.inet_ntoa(tunnel_frame[30:34])

    etherip_val = struct.unpack('!H', tunnel_frame[34:36])[0]
    ver = etherip_val >> 12

    hdr = EtherIPHeader(src_ip=src_ip, dst_ip=dst_ip, version=ver)
    hdr.outer_dst_mac = outer_dst_mac
    hdr.outer_src_mac = outer_src_mac

    inner_frame = tunnel_frame[36:]
    return hdr, inner_frame
