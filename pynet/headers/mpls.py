"""MPLS label stack parsing and building (RFC 3032).

EtherTypes 0x8847 (downstream-assigned label) and 0x8848 (upstream-assigned
label) carry a stack of 4-octet label stack entries: Label (20 bits), Exp
(3 bits), Bottom of Stack S (1 bit), TTL (8 bits).  The entry with S=1 is
the bottom; the network-layer packet follows immediately after it.
"""
import struct
from typing import List, Tuple

from ..errors import FrameError

LABEL_BITS = 20
MAX_LABEL = (1 << LABEL_BITS) - 1

class MplsLabel:
    """One MPLS label stack entry (RFC 3032 figure 1)."""
    def __init__(self, label: int, exp: int = 0, bos: int = 0, ttl: int = 0):
        if not 0 <= label <= MAX_LABEL:
            raise FrameError(f"MPLS label must be 0-{MAX_LABEL}, got {label}")
        if not 0 <= exp <= 0x7:
            raise FrameError(f"MPLS Exp must be 0-7, got {exp}")
        if bos not in (0, 1):
            raise FrameError(f"MPLS bottom-of-stack bit must be 0 or 1, got {bos}")
        if not 0 <= ttl <= 0xFF:
            raise FrameError(f"MPLS TTL must be 0-255, got {ttl}")
        self.label = label
        self.exp = exp
        self.bos = bos
        self.ttl = ttl

    def pack(self) -> bytes:
        word = ((self.label << 12) | (self.exp << 9) | (self.bos << 8)
                | self.ttl)
        return struct.pack('!I', word)

    @classmethod
    def unpack(cls, data: bytes) -> Tuple['MplsLabel', bytes]:
        if len(data) < 4:
            raise FrameError(
                f"Data too short for MPLS label stack entry ({len(data)} < 4)")
        word = struct.unpack('!I', data[:4])[0]
        label = word >> 12
        exp = (word >> 9) & 0x7
        bos = (word >> 8) & 0x1
        ttl = word & 0xFF
        return cls(label=label, exp=exp, bos=bos, ttl=ttl), data[4:]

def build_mpls_stack(labels: List[MplsLabel]) -> bytes:
    """Serialize a label stack; the bottom entry must have S=1."""
    if not labels:
        raise FrameError("MPLS label stack must have at least one label")
    if not labels[-1].bos:
        raise FrameError("Bottom MPLS label must have the S (bottom) bit set")
    return b''.join(lbl.pack() for lbl in labels)

def parse_mpls_stack(data: bytes) -> Tuple[List[MplsLabel], bytes]:
    """Parse label stack entries until S=1; returns (labels, remaining)."""
    labels: List[MplsLabel] = []
    while True:
        lbl, data = MplsLabel.unpack(data)
        labels.append(lbl)
        if lbl.bos:
            return labels, data
