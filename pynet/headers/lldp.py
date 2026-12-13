"""IEEE 802.1AB Link Layer Discovery Protocol (EtherType 0x88CC).

An LLDPDU is an ordered sequence of TLVs terminated by End of LLDPDU
(type 0).  The 16-bit TLV header is big-endian with an unusual split: the
top 7 bits are the TLV type and the bottom 9 bits the information-string
length (max 511 octets) -- verified against Wireshark's packet-lldp.c
(TLV_TYPE_MASK 0xFE00 >> 9, TLV_INFO_LEN_MASK 0x01FF).
"""
import struct
from typing import List, Tuple

from ..errors import FrameError

# TLV types (Wireshark tlv_types[]).
LLDP_END_OF_LLDPDU = 0x00
LLDP_CHASSIS_ID = 0x01          # mandatory
LLDP_PORT_ID = 0x02             # mandatory
LLDP_TTL = 0x03                 # mandatory
LLDP_PORT_DESCRIPTION = 0x04
LLDP_SYSTEM_NAME = 0x05
LLDP_SYSTEM_DESCRIPTION = 0x06
LLDP_SYSTEM_CAPABILITIES = 0x07
LLDP_MANAGEMENT_ADDRESS = 0x08
LLDP_ORGANIZATIONALLY_SPECIFIC = 0x7F

# Chassis ID subtypes (Wireshark chassis_id_subtypes[]).
LLDP_CHASSIS_CHASSIS_COMPONENT = 1
LLDP_CHASSIS_INTERFACE_ALIAS = 2
LLDP_CHASSIS_PORT_COMPONENT = 3
LLDP_CHASSIS_MAC_ADDRESS = 4
LLDP_CHASSIS_NETWORK_ADDRESS = 5
LLDP_CHASSIS_INTERFACE_NAME = 6
LLDP_CHASSIS_LOCALLY_ASSIGNED = 7

# Port ID subtypes (Wireshark port_id_subtypes[]).
LLDP_PORT_INTERFACE_ALIAS = 1
LLDP_PORT_PORT_COMPONENT = 2
LLDP_PORT_MAC_ADDRESS = 3
LLDP_PORT_NETWORK_ADDRESS = 4
LLDP_PORT_INTERFACE_NAME = 5
LLDP_PORT_AGENT_CIRCUIT_ID = 6
LLDP_PORT_LOCALLY_ASSIGNED = 7

_MAX_INFO_LEN = 0x1FF  # 9-bit length field

class LldpTlv:
    """One LLDP TLV: 7-bit type, 9-bit info length, info string."""
    def __init__(self, tlv_type: int, info: bytes = b''):
        if not 0 <= tlv_type <= 0x7F:
            raise FrameError(f"LLDP TLV type must be 0-127, got {tlv_type}")
        if len(info) > _MAX_INFO_LEN:
            raise FrameError(
                f"LLDP TLV info string exceeds the 9-bit length field "
                f"({len(info)} > {_MAX_INFO_LEN})")
        self.tlv_type = tlv_type
        self.info = info

    def pack(self) -> bytes:
        return struct.pack('!H', (self.tlv_type << 9) | len(self.info)) + self.info

    @classmethod
    def unpack(cls, data: bytes) -> Tuple['LldpTlv', bytes]:
        if len(data) < 2:
            raise FrameError(f"Data too short for LLDP TLV header ({len(data)} < 2)")
        header, = struct.unpack('!H', data[:2])
        tlv_type = header >> 9
        info_len = header & _MAX_INFO_LEN
        if len(data) < 2 + info_len:
            raise FrameError(
                f"Data too short for LLDP TLV info ({len(data)} < {2 + info_len})")
        return cls(tlv_type=tlv_type, info=data[2:2 + info_len]), data[2 + info_len:]

def build_lldpdu(tlvs: List[LldpTlv]) -> bytes:
    """Serialize TLVs, appending End of LLDPDU if the caller did not."""
    out = b''.join(tlv.pack() for tlv in tlvs)
    if not tlvs or tlvs[-1].tlv_type != LLDP_END_OF_LLDPDU:
        out += LldpTlv(LLDP_END_OF_LLDPDU).pack()
    return out

def parse_lldp_tlvs(data: bytes) -> List[LldpTlv]:
    """Parse TLVs up to and including End of LLDPDU (or end of data)."""
    tlvs: List[LldpTlv] = []
    while data:
        tlv, data = LldpTlv.unpack(data)
        tlvs.append(tlv)
        if tlv.tlv_type == LLDP_END_OF_LLDPDU:
            break
    return tlvs
