"""IEEE 802.3 MAC Control frames (EtherType 0x8808, Clause 31).

A MAC Control frame carries a 16-bit opcode followed by opcode-specific
parameters.  The only opcode pynet builds and parses structurally is PAUSE
(0x0001): a 16-bit pause quantum in units of bit times, sent to the
reserved multicast address 01-80-C2-00-00-01 (IEEE 802.3 Annex 31B).
Other opcodes (e.g. the 802.3x RS ones) travel as opaque payload.
"""
import struct

from ..errors import FrameError
from .ethertypes import ETHERTYPE_MAC_CONTROL

MAC_CONTROL_PAUSE = 0x0001
PAUSE_MULTICAST_MAC = bytes.fromhex('0180c2000001')

class MacControlFrame:
    """MAC Control payload: opcode + parameters."""
    def __init__(self, opcode: int = MAC_CONTROL_PAUSE, data: bytes = b''):
        if not 0 <= opcode <= 0xFFFF:
            raise FrameError(f"MAC Control opcode must be 16 bits, got {opcode}")
        if opcode == MAC_CONTROL_PAUSE and len(data) != 2:
            raise FrameError(
                f"PAUSE opcode requires a 2-octet pause quantum, got {len(data)}")
        self.opcode = opcode
        self.data = data

    @property
    def is_pause(self) -> bool:
        return self.opcode == MAC_CONTROL_PAUSE

    @property
    def pause_quantum(self) -> int:
        if not self.is_pause:
            raise FrameError("Not a PAUSE frame")
        return struct.unpack('!H', self.data)[0]

    def pack(self) -> bytes:
        return struct.pack('!H', self.opcode) + self.data

    @classmethod
    def unpack(cls, data: bytes) -> 'MacControlFrame':
        if len(data) < 2:
            raise FrameError(
                f"Data too short for MAC Control opcode ({len(data)} < 2)")
        opcode, = struct.unpack('!H', data[:2])
        return cls(opcode=opcode, data=data[2:])

def build_pause_frame(pause_quantum: int,
                      src_mac: bytes = b'\x00\x00\x00\x00\x00\x00') -> bytes:
    """Build a complete PAUSE Ethernet frame (destination is the reserved
    01-80-C2-00-00-01 multicast address)."""
    if not 0 <= pause_quantum <= 0xFFFF:
        raise FrameError(
            f"Pause quantum must be 16 bits, got {pause_quantum}")
    payload = MacControlFrame(MAC_CONTROL_PAUSE,
                              struct.pack('!H', pause_quantum)).pack()
    return (PAUSE_MULTICAST_MAC + src_mac
            + struct.pack('!H', ETHERTYPE_MAC_CONTROL) + payload)
