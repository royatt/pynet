"""GRE (RFC 2784 / RFC 2890) - Ethernet-in-IPv4 Generic Routing Encapsulation."""
import socket
import struct
from typing import Optional, Tuple

from ..errors import FrameError
from .checksum import internet_checksum
from .ethernet import ETHERTYPE_IPV4, mac_to_bytes

IPPROTO_GRE = 47
GRE_PROTO_ETHBRIDGE = 0x6558  # IANA: Transparent Ethernet Bridging

# Flag bits in the 16-bit flags/version word (RFC 2890 section 2).
GRE_FLAG_CSUM = 0x8000  # Checksum and Reserved1 fields present
GRE_FLAG_KEY = 0x2000   # Key field present
GRE_FLAG_SEQ = 0x1000   # Sequence Number field present
GRE_VERSION_MASK = 0x0007  # Version field; must be 0 for RFC 2784 GRE
# Deprecated routing / strict-source-route / recursion bits plus the
# remaining reserved flags; RFC 2784 requires all of them to be zero.
GRE_RESERVED_MASK = 0x4000 | 0x0800 | 0x0700 | 0x00F8

class GREHeader:
    """Represents a GRE tunnel encapsulation over an outer IPv4 packet.

    Carries the whole inner Ethernet frame (Transparent Ethernet
    Bridging, protocol type 0x6558) inside Ethernet -> IPv4 (proto 47)
    -> GRE, with optional Key / Sequence Number / Checksum extensions.
    """
    def __init__(self,
                 src_ip: str = "192.168.100.1",
                 dst_ip: str = "192.168.100.2",
                 outer_src_mac: str = "02:00:00:00:01:00",
                 outer_dst_mac: str = "02:00:00:00:02:00",
                 protocol: int = GRE_PROTO_ETHBRIDGE,
                 key: Optional[int] = None,
                 seq: Optional[int] = None,
                 checksum: bool = False):
        if key is not None and not (0 <= key <= 0xFFFFFFFF):
            raise FrameError(f"GRE key must be 0-4294967295, got {key}")
        if seq is not None and not (0 <= seq <= 0xFFFFFFFF):
            raise FrameError(
                f"GRE sequence number must be 0-4294967295, got {seq}")
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.outer_src_mac = mac_to_bytes(outer_src_mac)
        self.outer_dst_mac = mac_to_bytes(outer_dst_mac)
        self.protocol = protocol
        self.key = key
        self.seq = seq
        self.checksum = checksum

    def pack(self, inner_frame: bytes) -> bytes:
        """Build the GRE header; the payload is needed for the checksum."""
        flags = 0
        if self.checksum:
            flags |= GRE_FLAG_CSUM
        if self.key is not None:
            flags |= GRE_FLAG_KEY
        if self.seq is not None:
            flags |= GRE_FLAG_SEQ

        hdr = struct.pack('!HH', flags, self.protocol)
        if self.checksum:
            # Checksum placeholder (filled in below) + Reserved1. RFC 2890
            # optional-field order: Checksum/Reserved1 -> Key -> Sequence.
            hdr += struct.pack('!HH', 0, 0)
        if self.key is not None:
            hdr += struct.pack('!I', self.key)
        if self.seq is not None:
            hdr += struct.pack('!I', self.seq)

        if self.checksum:
            csum = internet_checksum(hdr + inner_frame)
            hdr = hdr[:4] + struct.pack('!H', csum) + hdr[6:]
        return hdr

def encapsulate_gre(inner_frame: bytes, gre_header: GREHeader) -> bytes:
    """Encapsulates an entire Ethernet frame inside GRE / IPv4."""
    gre_hdr = gre_header.pack(inner_frame)

    # Outer L2: dst_mac (6) + src_mac (6) + ethertype 0x0800 (2) = 14 bytes
    outer_l2 = (gre_header.outer_dst_mac + gre_header.outer_src_mac
                + struct.pack('!H', ETHERTYPE_IPV4))

    # Outer IP: 20 bytes IPv4
    # Total length = 20 (IP) + GRE header + inner frame length
    total_ip_len = 20 + len(gre_hdr) + len(inner_frame)
    ip_ver_ihl = (4 << 4) | 5
    dscp_ecn = 0
    identification = 0x1234
    flags_frag = 0x4000  # Don't fragment
    ttl = 64
    protocol = IPPROTO_GRE

    ip_src_b = socket.inet_aton(gre_header.src_ip)
    ip_dst_b = socket.inet_aton(gre_header.dst_ip)

    header_no_csum = struct.pack(
        '!BBHHHBBH4s4s',
        ip_ver_ihl, dscp_ecn, total_ip_len, identification, flags_frag,
        ttl, protocol, 0, ip_src_b, ip_dst_b
    )
    csum = internet_checksum(header_no_csum)
    ip_header = header_no_csum[:10] + struct.pack('!H', csum) + header_no_csum[12:]

    return outer_l2 + ip_header + gre_hdr + inner_frame

def decapsulate_gre(tunnel_frame: bytes) -> Tuple[GREHeader, bytes]:
    """Decapsulates a GRE frame and returns the inner Ethernet frame."""
    # Outer L2 (14) + Outer IP (20) + GRE base header (4) = 38 bytes min
    if len(tunnel_frame) < 38:
        raise FrameError(
            f"Packet too short for GRE tunnel ({len(tunnel_frame)} < 38)")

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
    if ip_proto != IPPROTO_GRE:
        raise FrameError(f"Expected IP protocol 47 (GRE), got {ip_proto}")

    src_ip = socket.inet_ntoa(tunnel_frame[26:30])
    dst_ip = socket.inet_ntoa(tunnel_frame[30:34])

    flags, protocol = struct.unpack('!HH', tunnel_frame[34:38])
    version = flags & GRE_VERSION_MASK
    if version != 0:
        raise FrameError(f"GRE version must be 0, got {version}")
    reserved = flags & GRE_RESERVED_MASK
    if reserved:
        raise FrameError(
            f"GRE reserved flag bits must be zero, got 0x{reserved:04x}")
    if protocol != GRE_PROTO_ETHBRIDGE:
        raise FrameError(
            f"Unsupported GRE protocol type 0x{protocol:04x}; expected "
            f"0x{GRE_PROTO_ETHBRIDGE:04x} (Transparent Ethernet Bridging)")

    offset = 38
    csum_field: Optional[int] = None
    if flags & GRE_FLAG_CSUM:
        if len(tunnel_frame) < offset + 4:
            raise FrameError("Packet too short for GRE checksum fields")
        csum_field = struct.unpack('!H', tunnel_frame[offset:offset + 2])[0]
        offset += 4  # Checksum + Reserved1

    key: Optional[int] = None
    if flags & GRE_FLAG_KEY:
        if len(tunnel_frame) < offset + 4:
            raise FrameError("Packet too short for GRE key")
        key = struct.unpack('!I', tunnel_frame[offset:offset + 4])[0]
        offset += 4

    seq: Optional[int] = None
    if flags & GRE_FLAG_SEQ:
        if len(tunnel_frame) < offset + 4:
            raise FrameError("Packet too short for GRE sequence number")
        seq = struct.unpack('!I', tunnel_frame[offset:offset + 4])[0]
        offset += 4

    inner_frame = tunnel_frame[offset:]

    if csum_field is not None:
        # The checksum covers the GRE header (with the checksum field
        # itself zeroed) plus the payload -- RFC 2890, no pseudo-header.
        hdr_for_csum = tunnel_frame[34:offset]
        hdr_for_csum = hdr_for_csum[:4] + b'\x00\x00' + hdr_for_csum[6:]
        expected = internet_checksum(hdr_for_csum + inner_frame)
        if expected != csum_field:
            raise FrameError(
                f"GRE checksum mismatch (computed 0x{expected:04x}, "
                f"got 0x{csum_field:04x})")

    hdr = GREHeader(src_ip=src_ip, dst_ip=dst_ip, protocol=protocol,
                    key=key, seq=seq, checksum=csum_field is not None)
    hdr.outer_dst_mac = outer_dst_mac
    hdr.outer_src_mac = outer_src_mac

    return hdr, inner_frame
