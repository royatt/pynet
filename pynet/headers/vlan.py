"""802.1Q and 802.1ad (Q-in-Q) VLAN encapsulation."""
import struct
from typing import List, Tuple

from ..errors import FrameError
from .ethernet import ETHERTYPE_QINQ, ETHERTYPE_VLAN


class VlanTag:
    """Represents an 802.1Q or 802.1ad VLAN tag."""
    def __init__(self, vid: int = 1, pcp: int = 0, dei: int = 0,
                 tpid: int = ETHERTYPE_VLAN):
        if not (0 <= vid <= 4095):
            raise FrameError(f"VLAN ID must be 0-4095, got {vid}")
        if not (0 <= pcp <= 7):
            raise FrameError(f"PCP must be 0-7, got {pcp}")
        if dei not in (0, 1):
            raise FrameError(f"DEI must be 0 or 1, got {dei}")
        self.vid = vid
        self.pcp = pcp
        self.dei = dei
        self.tpid = tpid

    @property
    def tci(self) -> int:
        return ((self.pcp & 0x7) << 13) | ((self.dei & 0x1) << 12) | (self.vid & 0x0FFF)

    def pack(self) -> bytes:
        return struct.pack('!HH', self.tpid, self.tci)

    @classmethod
    def unpack(cls, data: bytes) -> Tuple['VlanTag', bytes]:
        """Unpack 4-byte VLAN tag and return (VlanTag, remaining_bytes)."""
        if len(data) < 4:
            raise FrameError(f"Data too short for VLAN tag ({len(data)} < 4)")
        tpid, tci = struct.unpack('!HH', data[:4])
        pcp = (tci >> 13) & 0x7
        dei = (tci >> 12) & 0x1
        vid = tci & 0x0FFF
        return cls(vid=vid, pcp=pcp, dei=dei, tpid=tpid), data[4:]

def apply_vlan_tags(frame_bytes: bytes, tags: List[VlanTag]) -> bytes:
    """Insert one or more VLAN tags into a standard Ethernet frame."""
    if len(frame_bytes) < 14:
        raise FrameError("Invalid Ethernet frame length")
    if not tags:
        return frame_bytes

    dst_mac = frame_bytes[0:6]
    src_mac = frame_bytes[6:12]
    # Injected tag chain: outer tag to inner tag
    tag_bytes = b''.join(tag.pack() for tag in tags)
    rest = frame_bytes[12:]
    return dst_mac + src_mac + tag_bytes + rest

def strip_vlan_tags(frame_bytes: bytes) -> Tuple[List[VlanTag], bytes]:
    """Parse and strip all outer VLAN tags from an Ethernet frame."""
    if len(frame_bytes) < 14:
        raise FrameError("Invalid Ethernet frame length")

    dst_mac = frame_bytes[0:6]
    src_mac = frame_bytes[6:12]
    remaining = frame_bytes[12:]
    tags = []

    while len(remaining) >= 4:
        tpid = struct.unpack('!H', remaining[:2])[0]
        if tpid in (ETHERTYPE_VLAN, ETHERTYPE_QINQ):
            tag, remaining = VlanTag.unpack(remaining)
            tags.append(tag)
        else:
            break

    restored_frame = dst_mac + src_mac + remaining
    return tags, restored_frame
