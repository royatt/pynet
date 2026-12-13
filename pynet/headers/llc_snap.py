"""IEEE 802.2 LLC and RFC 1042 SNAP encapsulation for 802.3 frames.

An Ethernet frame whose type/length field is <= 1500 (0x05DC) is an IEEE
802.3 frame: the field is a length and the payload starts with an 802.2 LLC
header.  The RFC 1042 SNAP extension (DSAP=SSAP=0xAA, control=0x03, OUI
00-00-00) carries an EtherType after the LLC header -- that is how LLC-only
protocols appear on Ethernet, and the same wrapping 802.11 data frames use
for EAPOL (see wifi.frames.LLC_SNAP_EAPOL).
"""
import struct
from typing import Optional, Tuple

from ..errors import FrameError
from .ethertypes import ETHERTYPE_IPV4

DSAP_SNAP = 0xAA
SSAP_SNAP = 0xAA
LLC_SNAP_CONTROL = 0x03
SNAP_OUI_ETHERNET = 0x000000  # RFC 1042: OUI 00-00-00 followed by EtherType

class LlcSnapHeader:
    """802.2 LLC header; with the SNAP extension when DSAP/SSAP/control are
    the SNAP values (AA AA 03).  Non-SNAP LLC headers carry no EtherType."""
    def __init__(self, dsap: int = DSAP_SNAP, ssap: int = SSAP_SNAP,
                 ctrl: int = LLC_SNAP_CONTROL,
                 oui: int = SNAP_OUI_ETHERNET, ethertype: int = ETHERTYPE_IPV4):
        for name, val in (('DSAP', dsap), ('SSAP', ssap), ('control', ctrl)):
            if not 0 <= val <= 0xFF:
                raise FrameError(f"LLC {name} must be 0-255, got {val}")
        self.dsap = dsap
        self.ssap = ssap
        self.ctrl = ctrl
        self.is_snap = (dsap == DSAP_SNAP and ssap == SSAP_SNAP
                        and ctrl == LLC_SNAP_CONTROL)
        if self.is_snap:
            if not 0 <= oui <= 0xFFFFFF:
                raise FrameError(f"SNAP OUI must be 24 bits, got {oui}")
            if oui != SNAP_OUI_ETHERNET:
                raise FrameError(
                    f"Only the RFC 1042 Ethernet OUI 00-00-00 is supported, "
                    f"got {oui:06x}")
            if not 0 <= ethertype <= 0xFFFF:
                raise FrameError(f"EtherType must be 16 bits, got {ethertype}")
        self.oui = oui if self.is_snap else None
        self.ethertype: Optional[int] = ethertype if self.is_snap else None

    @property
    def length(self) -> int:
        """Header size on the wire: 3 octets LLC, 8 with SNAP."""
        return 8 if self.is_snap else 3

    def pack(self) -> bytes:
        out = bytes([self.dsap, self.ssap, self.ctrl])
        if self.is_snap:
            assert self.oui is not None
            assert self.ethertype is not None
            out += self.oui.to_bytes(3, 'big') + struct.pack('!H', self.ethertype)
        return out

    @classmethod
    def unpack(cls, data: bytes) -> Tuple['LlcSnapHeader', bytes]:
        """Unpack an LLC (optionally SNAP) header; returns (header, rest)."""
        if len(data) < 3:
            raise FrameError(f"Data too short for LLC header ({len(data)} < 3)")
        dsap, ssap, ctrl = data[0], data[1], data[2]
        if (dsap, ssap, ctrl) == (DSAP_SNAP, SSAP_SNAP, LLC_SNAP_CONTROL):
            if len(data) < 8:
                raise FrameError(
                    f"Data too short for SNAP header ({len(data)} < 8)")
            oui = int.from_bytes(data[3:6], 'big')
            ethertype = struct.unpack('!H', data[6:8])[0]
            return cls(dsap=dsap, ssap=ssap, ctrl=ctrl, oui=oui,
                       ethertype=ethertype), data[8:]
        return cls(dsap=dsap, ssap=ssap, ctrl=ctrl), data[3:]

def build_llc_snap(ethertype: int, payload: bytes) -> bytes:
    """Wrap a payload in the RFC 1042 SNAP header for the given EtherType."""
    return LlcSnapHeader(ethertype=ethertype).pack() + payload

def parse_llc_snap(data: bytes) -> Tuple[LlcSnapHeader, bytes]:
    """Parse an LLC/SNAP header; raises FrameError if it is not SNAP."""
    hdr, rest = LlcSnapHeader.unpack(data)
    if not hdr.is_snap:
        raise FrameError(
            f"Payload is not LLC/SNAP (DSAP/SSAP/control are "
            f"{hdr.dsap:02x}/{hdr.ssap:02x}/{hdr.ctrl:02x}, expected aa/aa/03)")
    return hdr, rest
