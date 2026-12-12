"""Ethernet II frame parsing and building utilities."""
import struct
from typing import Tuple

from ..errors import FrameError

ETHERTYPE_IPV4 = 0x0800
ETHERTYPE_ARP = 0x0806
ETHERTYPE_VLAN = 0x8100
ETHERTYPE_QINQ = 0x88A8
ETHERTYPE_PPPOE_SESSION = 0x8864
ETHERTYPE_PPPOE_DISCOVERY = 0x8863
ETHERTYPE_IPV6 = 0x86DD

def mac_to_bytes(mac_str: str) -> bytes:
    """Convert '02:00:00:00:00:01' to 6 bytes."""
    parts = mac_str.replace('-', ':').split(':')
    if len(parts) != 6:
        raise FrameError(f"Invalid MAC address format: {mac_str}")
    return bytes(int(p, 16) for p in parts)

def bytes_to_mac(mac_bytes: bytes) -> str:
    """Convert 6 bytes to '02:00:00:00:00:01' string."""
    return ':'.join(f'{b:02x}' for b in mac_bytes[:6])

class EthernetFrame:
    """Represents a standard Ethernet II Frame."""
    def __init__(self, dst_mac: bytes = b'\xff\xff\xff\xff\xff\xff',
                 src_mac: bytes = b'\x00\x00\x00\x00\x00\x00',
                 ethertype: int = ETHERTYPE_IPV4,
                 payload: bytes = b''):
        self.dst_mac = dst_mac
        self.src_mac = src_mac
        self.ethertype = ethertype
        self.payload = payload

    def pack(self) -> bytes:
        return self.dst_mac + self.src_mac + struct.pack('!H', self.ethertype) + self.payload

    @classmethod
    def unpack(cls, data: bytes) -> 'EthernetFrame':
        if len(data) < 14:
            raise FrameError(f"Packet too short for Ethernet header ({len(data)} < 14)")
        dst_mac = data[0:6]
        src_mac = data[6:12]
        ethertype = struct.unpack('!H', data[12:14])[0]
        payload = data[14:]
        return cls(dst_mac, src_mac, ethertype, payload)
