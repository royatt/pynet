"""IEEE 802.3ad / 802.1AX Link Aggregation Control Protocol (LACP).

LACP travels inside the Slow Protocols group (EtherType 0x8809, subtype
0x01).  The wire layout below was verified against three independent
sources: the Linux bonding driver (include/net/bond_3ad.h, which transmits
sizeof(lacpdu_header) = 14 + 110 octets), DPDK's rte_eth_bond_8023ad.h,
and Wireshark's packet-lacp.c dissector offsets.

The LACPDU is 110 octets:

    subtype (1) | version (1)
    actor TLV:     type 0x01, length 0x14 (20 = 2 header + 18 value octets)
    partner TLV:   type 0x02, length 0x14
    collector TLV: type 0x03, length 0x10 (16 = 2 header + 14 value octets)
    terminator TLV: type 0x00, length 0x00
    reserved: 50 octets of zeroes

Note the TLV length counts the whole TLV including its 2-octet header
(Wireshark walks extra v2 TLVs with ``offset += tlv_length - 2``).  The
Marker PDU (subtype 0x02) is a different layout and is not modelled here.
"""
import struct
from typing import Tuple

from ..errors import FrameError
from .ethernet import bytes_to_mac

LACP_SUBTYPE = 0x01
MARKER_SUBTYPE = 0x02
LACP_VERSION = 1

LACPTLV_TERMINATOR = 0x00
LACPTLV_ACTOR = 0x01
LACPTLV_PARTNER = 0x02
LACPTLV_COLLECTOR = 0x03

# Actor/partner state flags (802.1AX Table 43-6; Wireshark LACPDU_FLAGS_*).
LACP_STATE_ACTIVE = 0x01
LACP_STATE_TIMEOUT = 0x02
LACP_STATE_AGGREGATION = 0x04
LACP_STATE_SYNCHRONIZATION = 0x08
LACP_STATE_COLLECTING = 0x10
LACP_STATE_DISTRIBUTING = 0x20
LACP_STATE_DEFAULTED = 0x40
LACP_STATE_EXPIRED = 0x80

LACPDULEN = 110

# Default values seen in live captures (networklessons LACP capture).
_DEFAULT_STATE = (LACP_STATE_ACTIVE | LACP_STATE_AGGREGATION
                  | LACP_STATE_SYNCHRONIZATION | LACP_STATE_COLLECTING
                  | LACP_STATE_DISTRIBUTING)

class LacpEntityInfo:
    """Actor or partner information TLV body (18 value octets)."""
    def __init__(self, system_priority: int = 0x8000,
                 system: bytes = b'\x00\x00\x00\x00\x00\x00',
                 key: int = 1, port_priority: int = 0x8000,
                 port: int = 1, state: int = _DEFAULT_STATE):
        if not 0 <= system_priority <= 0xFFFF:
            raise FrameError(
                f"LACP system priority must be 16 bits, got {system_priority}")
        if len(system) != 6:
            raise FrameError(f"LACP system ID must be 6 bytes, got {len(system)}")
        if not 0 <= key <= 0xFFFF:
            raise FrameError(f"LACP key must be 16 bits, got {key}")
        if not 0 <= port_priority <= 0xFFFF:
            raise FrameError(f"LACP port priority must be 16 bits, got {port_priority}")
        if not 0 <= port <= 0xFFFF:
            raise FrameError(f"LACP port number must be 16 bits, got {port}")
        if not 0 <= state <= 0xFF:
            raise FrameError(f"LACP state must be 8 bits, got {state}")
        self.system_priority = system_priority
        self.system = system
        self.key = key
        self.port_priority = port_priority
        self.port = port
        self.state = state

    @property
    def system_mac(self) -> str:
        return bytes_to_mac(self.system)

    def pack(self) -> bytes:
        return (struct.pack('!H', self.system_priority) + self.system
                + struct.pack('!HHH', self.key, self.port_priority, self.port)
                + bytes([self.state]) + b'\x00' * 3)

    @classmethod
    def unpack(cls, data: bytes) -> 'LacpEntityInfo':
        if len(data) < 18:
            raise FrameError(f"LACP entity info too short ({len(data)} < 18)")
        system_priority, = struct.unpack('!H', data[0:2])
        key, port_priority, port = struct.unpack('!HHH', data[8:14])
        return cls(system_priority=system_priority, system=data[2:8],
                   key=key, port_priority=port_priority, port=port,
                   state=data[14])

class LacpDU:
    """A complete LACPDU: actor + partner + collector + terminator."""
    def __init__(self, actor: LacpEntityInfo, partner: LacpEntityInfo,
                 collector_max_delay: int = 0x8000):
        if not 0 <= collector_max_delay <= 0xFFFF:
            raise FrameError(
                f"Collector max delay must be 16 bits, got {collector_max_delay}")
        self.actor = actor
        self.partner = partner
        self.collector_max_delay = collector_max_delay

    def pack(self) -> bytes:
        out = bytes([LACP_SUBTYPE, LACP_VERSION])
        out += bytes([LACPTLV_ACTOR, 20]) + self.actor.pack()
        out += bytes([LACPTLV_PARTNER, 20]) + self.partner.pack()
        out += bytes([LACPTLV_COLLECTOR, 16])
        out += struct.pack('!H', self.collector_max_delay) + b'\x00' * 12
        out += bytes([LACPTLV_TERMINATOR, 0])
        out += b'\x00' * 50
        assert len(out) == LACPDULEN
        return out

    @classmethod
    def unpack(cls, data: bytes) -> Tuple['LacpDU', bytes]:
        """Parse the fixed LACPDU layout; returns (LacpDU, rest).  ``rest``
        holds everything after the terminator TLV (the 50 reserved octets,
        or any LACP version-2 TLVs that follow)."""
        if len(data) < 60:
            raise FrameError(f"Data too short for LACPDU ({len(data)} < 60)")
        if data[0] != LACP_SUBTYPE:
            raise FrameError(
                f"LACPDU subtype must be 0x01 (LACP), got 0x{data[0]:02x}")
        if data[1] != LACP_VERSION:
            raise FrameError(
                f"LACPDU version must be {LACP_VERSION}, got {data[1]}")
        if data[2:4] != bytes([LACPTLV_ACTOR, 20]):
            raise FrameError(
                f"Expected actor information TLV (01 14), got "
                f"{data[2]:02x} {data[3]:02x}")
        if data[22:24] != bytes([LACPTLV_PARTNER, 20]):
            raise FrameError(
                f"Expected partner information TLV (02 14), got "
                f"{data[22]:02x} {data[23]:02x}")
        if data[42:44] != bytes([LACPTLV_COLLECTOR, 16]):
            raise FrameError(
                f"Expected collector information TLV (03 10), got "
                f"{data[42]:02x} {data[43]:02x}")
        if data[58:60] != bytes([LACPTLV_TERMINATOR, 0]):
            raise FrameError(
                f"Expected terminator TLV (00 00), got "
                f"{data[58]:02x} {data[59]:02x}")
        actor = LacpEntityInfo.unpack(data[4:22])
        partner = LacpEntityInfo.unpack(data[24:42])
        collector_max_delay, = struct.unpack('!H', data[44:46])
        return cls(actor=actor, partner=partner,
                   collector_max_delay=collector_max_delay), data[60:]
