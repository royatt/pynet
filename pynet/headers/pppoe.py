"""PPPoE (RFC 2516) and PPP (RFC 1661) encapsulation."""
import struct
from typing import Tuple

from ..errors import FrameError
from .ethernet import ETHERTYPE_IPV4, ETHERTYPE_IPV6, ETHERTYPE_PPPOE_SESSION

PPP_PROTO_IPV4 = 0x0021
PPP_PROTO_IPV6 = 0x0057

class PPPoEHeader:
    """Represents a PPPoE Session header with PPP protocol ID."""
    def __init__(self, session_id: int = 1, code: int = 0x00,
                 ppp_protocol: int = PPP_PROTO_IPV4):
        self.version = 1
        self.type = 1
        self.code = code
        self.session_id = session_id
        self.ppp_protocol = ppp_protocol

    def pack(self, payload_len: int) -> bytes:
        # PPPoE length is PPP protocol (2 bytes) + IP payload length
        pppoe_payload_len = payload_len + 2
        ver_type = (self.version << 4) | (self.type & 0x0F)
        header = struct.pack('!BBHHH', ver_type, self.code, self.session_id,
                             pppoe_payload_len, self.ppp_protocol)
        return header

def encapsulate_pppoe(frame_bytes: bytes, session_id: int = 1,
                      code: int = 0x00) -> bytes:
    """
    Wrap an Ethernet IP frame in PPPoE Session (0x8864) and PPP protocol.
    Expects Ethernet II frame: [dst_mac 6B][src_mac 6B][ethertype 2B][IP
    payload].
    Replaces ethertype with 0x8864, prepends PPPoE + PPP header before IP payload.
    """
    if len(frame_bytes) < 14:
        raise FrameError("Invalid Ethernet frame length")

    dst_mac = frame_bytes[0:6]
    src_mac = frame_bytes[6:12]
    ethertype = struct.unpack('!H', frame_bytes[12:14])[0]
    ip_payload = frame_bytes[14:]

    if ethertype == ETHERTYPE_IPV4:
        ppp_proto = PPP_PROTO_IPV4
    elif ethertype == ETHERTYPE_IPV6:
        ppp_proto = PPP_PROTO_IPV6
    else:
        ppp_proto = ethertype  # fallback

    pppoe = PPPoEHeader(session_id=session_id, code=code, ppp_protocol=ppp_proto)
    pppoe_bytes = pppoe.pack(len(ip_payload))
    ethertype_pppoe = struct.pack('!H', ETHERTYPE_PPPOE_SESSION)

    return dst_mac + src_mac + ethertype_pppoe + pppoe_bytes + ip_payload

def decapsulate_pppoe(frame_bytes: bytes) -> Tuple[PPPoEHeader, bytes]:
    """
    Decapsulate PPPoE from an Ethernet frame, restoring standard Ethernet II IP frame.
    """
    if len(frame_bytes) < 14 + 8:
        raise FrameError("Frame too short for PPPoE encapsulation")

    dst_mac = frame_bytes[0:6]
    src_mac = frame_bytes[6:12]
    ethertype = struct.unpack('!H', frame_bytes[12:14])[0]

    if ethertype != ETHERTYPE_PPPOE_SESSION:
        raise FrameError(f"Expected PPPoE EtherType 0x8864, got 0x{ethertype:04x}")

    (ver_type, code, session_id, pppoe_len,
     ppp_proto) = struct.unpack('!BBHHH', frame_bytes[14:22])
    ip_payload = frame_bytes[22:]

    # RFC 2516: the length field covers the PPP protocol field + payload.
    # A mismatch means a truncated, extended, or corrupted frame.
    if pppoe_len != len(ip_payload) + 2:
        raise FrameError(
            f"PPPoE length field {pppoe_len} disagrees with frame payload "
            f"({len(ip_payload) + 2})")

    if ppp_proto == PPP_PROTO_IPV4:
        restored_ethertype = ETHERTYPE_IPV4
    elif ppp_proto == PPP_PROTO_IPV6:
        restored_ethertype = ETHERTYPE_IPV6
    else:
        restored_ethertype = ppp_proto

    header = PPPoEHeader(session_id=session_id, code=code, ppp_protocol=ppp_proto)
    restored_frame = (dst_mac + src_mac
                      + struct.pack('!H', restored_ethertype) + ip_payload)
    return header, restored_frame
