"""IEEE 802.11 frame, IE, EAPOL and air-interface framing primitives.

This module is pure codec work: constants, builders and parsers for the
management frames a mock AP/STA exchanges, the EAPOL-Key body used by the
4-way handshake, and the length-prefixed air framing used over the UNIX
socket shared with the guest's mocked Wi-Fi driver.

All multi-octet fields follow the 802.11 on-wire order: frame control,
duration, sequence control and IE lengths are little-endian; EAPOL body
lengths, key_info, key_length and PN-related fields are big-endian.
"""
import struct
from typing import Any, Dict, List, Optional, Tuple

from ..errors import FrameError
from ..headers.ethernet import bytes_to_mac, mac_to_bytes

# ---------------------------------------------------------------------------
# Frame control (FC) bits — values as on the wire (IEEE 802.11 / Linux)
# ---------------------------------------------------------------------------

FCTL_PROTO_MASK = 0x0003
FCTL_TYPE_MASK = 0x000C
FCTL_SUBTYPE_MASK = 0x00F0

FCTL_TODS = 0x0100
FCTL_FROMDS = 0x0200
FCTL_MOREFRAGS = 0x0400
FCTL_RETRY = 0x0800
FCTL_PM = 0x1000
FCTL_MOREDATA = 0x2000
FCTL_PROTECTED = 0x4000
FCTL_ORDER = 0x8000

FTYPE_MGMT = 0x0000
FTYPE_CTL = 0x0004
FTYPE_DATA = 0x0008
FTYPE_EXT = 0x000C

# Subtype values are FC bits (i.e. already shifted into the 0x00f0 field).
STYPE_ASSOC_REQ = 0x0000
STYPE_ASSOC_RESP = 0x0010
STYPE_REASSOC_REQ = 0x0020
STYPE_REASSOC_RESP = 0x0030
STYPE_PROBE_REQ = 0x0040
STYPE_PROBE_RESP = 0x0050
STYPE_BEACON = 0x0080
STYPE_DISASSOC = 0x00A0
STYPE_AUTH = 0x00B0
STYPE_DEAUTH = 0x00C0
STYPE_ACTION = 0x00D0

STYPE_DATA = 0x0000
STYPE_QOS_DATA = 0x0080  # data subtype 8 (QoS Data), in the 0x00f0 field

# Derived helpers (mirroring ieee80211_is_* in the Linux kernel).
MGMT_FCS = (FTYPE_MGMT, 0x00F0)


def is_mgmt(frame_control: int) -> bool:
    return frame_control & FCTL_TYPE_MASK == FTYPE_MGMT


def is_data_qos(frame_control: int) -> bool:
    # QoS data is the only data subtype with FC bit 7 (0x0080) set, so
    # masking type|bit7 is enough (mirrors the kernel's ieee80211_is_data_qos).
    return (frame_control & 0x008C) == 0x0088


def has_a4(frame_control: int) -> bool:
    # A4 exists only for WDS-style traffic: ToDS AND FromDS both set.
    return bool(frame_control & FCTL_TODS) and bool(frame_control & FCTL_FROMDS)


SCTL_FRAG_MASK = 0x000F
SCTL_SEQ_SHIFT = 4

# QoS control field
QOS_CTL_LEN = 2
QOS_TID_MASK = 0x000F
QOS_EOSP = 0x0010
QOS_ACK_POLICY_MASK = 0x0060

# ---------------------------------------------------------------------------
# Information element IDs and 802.11 selectors
# ---------------------------------------------------------------------------

EID_SSID = 0
EID_SUPP_RATES = 1
EID_DS_PARAMS = 3
EID_ERP_INFO = 42
EID_RSN = 48
EID_VENDOR_SPECIFIC = 221

# RSN selectors are big-endian 32-bit values ("00-0f-ac:xx" / "00-50-f2:xx")
RSN_SELECTOR_LEN = 4
CIPHER_NONE = bytes.fromhex("000fac00")
CIPHER_WPA_TKIP = bytes.fromhex("0050f202")  # legacy WPA (00-50-f2:2)
CIPHER_TKIP = bytes.fromhex("000fac02")      # RSN TKIP (00-0f-ac:2)
CIPHER_WRAP = bytes.fromhex("000fac03")      # AES-128-CMAC (00-0f-ac:3)
CIPHER_CCMP = bytes.fromhex("000fac04")      # CCMP (00-0f-ac:4)
AKM_UNSPEC_8021X = bytes.fromhex("000fac01")
AKM_PSK = bytes.fromhex("000fac02")
AKM_FT_PSK = bytes.fromhex("000fac04")

# Vendor-specific (EID 221) key-data selectors
KEYDATA_GROUP_KEY = bytes.fromhex("000fac01")
KEYDATA_STA_KEY = bytes.fromhex("000fac02")
KEYDATA_PMKID = bytes.fromhex("000fac04")
KEYDATA_KEY_ID = bytes.fromhex("000fac0a")

# ---------------------------------------------------------------------------
# EAPOL (IEEE 802.1X / hostap eapol_common.h)
# ---------------------------------------------------------------------------

# The EAPOL version octet on the wire is fixed at 1 by IEEE 802.1X: real
# clients (hostap/wpa) always send 1, and hostap only rejects < 1.  The key
# descriptor version carried in key_info's low bits is a separate field —
# RSN uses WPA_KEY_INFO_TYPE_HMAC_SHA1_AES (2).
EAPOL_VERSION = 1
EAPOL_TYPE_EAP_PACKET = 0
EAPOL_TYPE_START = 1
EAPOL_TYPE_LOGOFF = 2
EAPOL_TYPE_KEY = 3

EAPOL_KEY_TYPE_RC4 = 1
EAPOL_KEY_TYPE_RSN = 2

# EAPOL key_info flags (hostap wpa_common.h)
WPA_KEY_INFO_TYPE_MASK = 0x0007
WPA_KEY_INFO_TYPE_AKM_DEFINED = 0
WPA_KEY_INFO_TYPE_HMAC_MD5_RC4 = 1
WPA_KEY_INFO_TYPE_HMAC_SHA1_AES = 2
WPA_KEY_INFO_TYPE_AES_128_CMAC = 3

WPA_KEY_INFO_KEY_TYPE = 0x0008     # bit 3: 1 = pairwise, 0 = group
WPA_KEY_INFO_KEY_INDEX_MASK = 0x0030
WPA_KEY_INFO_KEY_INDEX_SHIFT = 4
WPA_KEY_INFO_INSTALL = 0x0040      # bit 6
WPA_KEY_INFO_ACK = 0x0080          # bit 7
WPA_KEY_INFO_MIC = 0x0100          # bit 8
WPA_KEY_INFO_SECURE = 0x0200       # bit 9
WPA_KEY_INFO_ERROR = 0x0400
WPA_KEY_INFO_REQUEST = 0x0800
WPA_KEY_INFO_ENCR_KEY_DATA = 0x1000  # bit 12

# LLC/SNAP prefix that precedes EAPOL payloads in 802.11 data frames
# (LLC: AA AA 03; SNAP: OUI 00-00-00 + EAPOL ethertype 88-8E)
LLC_SNAP_EAPOL = bytes.fromhex("aaaa03000000888e")

# LLC/SNAP header (IEEE 802.2 / RFC 1042) that every Ethernet payload must
# carry inside an infrastructure-BSS 802.11 data frame: DSAP/SSAP/SAP (AA AA
# 03) + SNAP OUI (00-00-00); the two bytes that follow are the EtherType.
# The MAC addresses do NOT travel in the payload -- they live in the 802.11
# header (ToDS: DA=A3, SA=A2; FromDS: DA=A1, SA=A3), and a receiver that
# finds no SNAP header cannot derive the EtherType and drops the frame
# (Linux: ieee80211_get_8023_tunnel_proto).
LLC_SNAP_PREFIX = bytes.fromhex("aaaa03000000")


def llc_snap_wrap(eth: bytes) -> bytes:
    """Prepend the LLC/SNAP header an 802.11 data frame requires.

    ``eth`` is a full Ethernet frame (at least 14 bytes); the SNAP header
    carries its EtherType (``eth[12:14]``) followed by the frame body
    (``eth[14:]``).
    """
    if len(eth) < 14:
        raise FrameError("Ethernet frame too short")
    return LLC_SNAP_PREFIX + eth[12:14] + eth[14:]


def llc_snap_unwrap(payload: bytes, da: bytes, sa: bytes) -> bytes:
    """Rebuild the Ethernet frame from an SNAP-encapsulated payload.

    The air payload is ``LLC_SNAP_PREFIX + EtherType + body``; the MAC
    addresses come from the 802.11 header (``da``/``sa``).  Lenient, like
    the Linux kernel: a payload without the SNAP prefix is a bare Ethernet
    frame and is returned unchanged.
    """
    if len(payload) >= 8 and payload[:6] == LLC_SNAP_PREFIX:
        return da + sa + payload[6:]
    return payload

# Minimum sizes (802.11 header alone is 24..36 bytes depending on addressing)
MIN_80211_FRAME_LEN = 24
MAX_AIR_FRAME_LEN = 4095


def mac_to_bytes_public(mac_str: str) -> bytes:
    """Convert '02:00:00:00:00:01' to 6 bytes (re-exported for convenience)."""
    return mac_to_bytes(mac_str)


# ---------------------------------------------------------------------------
# 802.11 header
# ---------------------------------------------------------------------------

class Dot11Header:
    """Packed/unpacked 802.11 MAC header (3- or 4-address).

    ``frame_control`` is the raw little-endian FC value as it appears on
    the wire.  Address slots are raw 6-byte strings; helpers such as
    :func:`build_data_frame` fill them in the conventional order for
    to-DS / from-DS traffic.
    """

    __slots__ = ("frame_control", "duration", "addr1", "addr2", "addr3",
                 "seq_ctrl", "addr4", "qos_ctl")

    def __init__(self, frame_control: int, duration: int,
                 addr1: bytes, addr2: bytes, addr3: bytes,
                 seq_ctrl: int, addr4: Optional[bytes] = None,
                 qos_ctl: Optional[int] = None):
        if len(addr1) != 6 or len(addr2) != 6 or len(addr3) != 6:
            raise FrameError("MAC addresses must be 6 bytes each")
        if addr4 is not None and len(addr4) != 6:
            raise FrameError("addr4 must be 6 bytes")
        self.frame_control = frame_control & 0xFFFF
        self.duration = duration & 0xFFFF
        self.addr1 = addr1
        self.addr2 = addr2
        self.addr3 = addr3
        self.seq_ctrl = seq_ctrl & 0xFFFF
        self.addr4 = addr4
        self.qos_ctl = qos_ctl

    @property
    def a4_present(self) -> bool:
        return has_a4(self.frame_control)

    @property
    def qos(self) -> bool:
        return is_data_qos(self.frame_control)

    @property
    def seq(self) -> int:
        return (self.seq_ctrl >> SCTL_SEQ_SHIFT) & 0xFFF

    @property
    def frag(self) -> int:
        return self.seq_ctrl & SCTL_FRAG_MASK

    @property
    def hdrlen(self) -> int:
        n = 24  # fc + duration + 3 addresses + seq ctrl
        if self.a4_present:
            n += 6
        if self.qos:
            n += QOS_CTL_LEN
        return n

    def pack(self) -> bytes:
        out = struct.pack("<HH6s6s6sH", self.frame_control, self.duration,
                          self.addr1, self.addr2, self.addr3, self.seq_ctrl)
        if self.a4_present and self.addr4 is not None:
            out += self.addr4
        if self.qos:
            if self.qos_ctl is None:
                raise FrameError("QoS data frame requires a qos_ctl value")
            out += struct.pack("<H", self.qos_ctl & 0xFFFF)
        return out

    @classmethod
    def parse(cls, buf: bytes, offset: int = 0) -> "Dot11Header":
        if len(buf) - offset < 24:
            raise FrameError("frame too short for 802.11 header")
        fc, duration, a1, a2, a3, seq = struct.unpack_from("<HH6s6s6sH", buf,
                                                           offset)
        off = offset + 24
        a4 = None
        if has_a4(fc):
            if len(buf) - off < 6:
                raise FrameError("frame too short for addr4")
            a4 = buf[off:off + 6]
            off += 6
        qos = None
        if is_data_qos(fc):
            if len(buf) - off < 2:
                raise FrameError("frame too short for QoS control")
            qos = struct.unpack_from("<H", buf, off)[0]
            off += 2
        return cls(fc, duration, a1, a2, a3, seq, a4, qos)

    @property
    def body_offset(self) -> int:
        """Byte offset of the frame body (first byte after the header)."""
        return self.hdrlen

    def __repr__(self) -> str:
        return (f"Dot11Header(fc=0x{self.frame_control:04x}, "
                f"duration={self.duration}, "
                f"addr1={bytes_to_mac(self.addr1)}, "
                f"addr2={bytes_to_mac(self.addr2)}, "
                f"addr3={bytes_to_mac(self.addr3)}, "
                f"seq={self.seq}, frag={self.frag}, "
                f"addr4={'-' if self.addr4 is None else bytes_to_mac(self.addr4)}, "
                f"qos={'-' if self.qos_ctl is None else hex(self.qos_ctl)})")


def build_data_frame(addr1: bytes, addr2: bytes, addr3: bytes,
                     payload: bytes, seq: int = 0, duration: int = 0,
                     to_ds: bool = False, from_ds: bool = False,
                     qos_ctl: Optional[int] = None,
                     frag: int = 0) -> bytes:
    """Build a (possibly QoS) data frame with a raw payload.

    ``qos_ctl`` of ``None`` produces a plain data frame; an int produces a
    QoS data frame with the given 16-bit QoS control field (TID in bits 0-3).
    """
    if to_ds and from_ds:
        raise FrameError("to_ds and from_ds are mutually exclusive")
    fc = FTYPE_DATA
    if qos_ctl is not None:
        fc |= STYPE_QOS_DATA
    if to_ds:
        fc |= FCTL_TODS
    elif from_ds:
        fc |= FCTL_FROMDS
    seq_ctrl = ((seq & 0xFFF) << SCTL_SEQ_SHIFT) | (frag & SCTL_FRAG_MASK)
    return Dot11Header(fc, duration, addr1, addr2, addr3, seq_ctrl,
                       qos_ctl=qos_ctl).pack() + payload


# ---------------------------------------------------------------------------
# Information elements
# ---------------------------------------------------------------------------

def build_ie(eid: int, payload: bytes) -> bytes:
    if not 0 <= eid <= 255:
        raise FrameError("EID out of range")
    if len(payload) > 255:
        raise FrameError("IE payload longer than 255 octets")
    return bytes([eid, len(payload)]) + payload


def parse_ies(buf: bytes) -> List[Tuple[int, bytes]]:
    """Parse a run of IEs into ``[(eid, payload), ...]``.

    Trailing garbage shorter than a full TLV is ignored, matching the
    lenient Linux parser; malformed (zero-length-payload-with-no-room)
    elements are skipped.
    """
    ies: List[Tuple[int, bytes]] = []
    off = 0
    while off + 2 <= len(buf):
        eid, ln = buf[off], buf[off + 1]
        off += 2
        if off + ln > len(buf):
            break
        ies.append((eid, buf[off:off + ln]))
        off += ln
    return ies


def find_ie(ies: List[Tuple[int, bytes]], eid: int) -> Optional[bytes]:
    for candidate_eid, payload in ies:
        if candidate_eid == eid:
            return payload
    return None


# ---------------------------------------------------------------------------
# Management frame builders / parsers
# ---------------------------------------------------------------------------

def build_beacon(ap_addr: bytes, ssid: bytes, timestamp: int = 0,
                 beacon_int: int = 100, capability: int = 0x0011,
                 rates: Tuple[int, ...] = (0x82, 0x84, 0x8b, 0x96),
                 ds_params: Optional[int] = None,
                 extra_ies: Tuple[Tuple[int, bytes], ...] = ()) -> bytes:
    """Beacon frame body bytes (header added separately by the caller)."""
    body = struct.pack("<QHH", timestamp, beacon_int, capability)
    body += build_ie(EID_SSID, ssid)
    body += build_ie(EID_SUPP_RATES, bytes(rates))
    if ds_params is not None:
        body += build_ie(EID_DS_PARAMS, bytes([ds_params]))
    for eid, payload in extra_ies:
        body += build_ie(eid, payload)
    return body


def parse_beacon(body: bytes) -> Dict:
    ts, beacon_int, cap = struct.unpack_from("<QHH", body, 0)
    ies = parse_ies(body[12:])  # timestamp(8) + beacon_int(2) + cap(2)
    out: Dict = {"timestamp": ts, "beacon_interval": beacon_int,
                 "capability": cap, "ies": ies}
    ssid = find_ie(ies, EID_SSID)
    out["ssid"] = ssid if ssid is not None else b""
    rates = find_ie(ies, EID_SUPP_RATES)
    out["supported_rates"] = rates if rates is not None else b""
    return out


def build_probe_request(ssid: Optional[bytes] = None,
                        rates: Tuple[int, ...] = (0x82, 0x84, 0x8b, 0x96)) -> bytes:
    body = b""
    if ssid is not None:
        body += build_ie(EID_SSID, ssid)
    body += build_ie(EID_SUPP_RATES, bytes(rates))
    return body


def parse_probe_request(body: bytes) -> Dict:
    ies = parse_ies(body)
    ssid = find_ie(ies, EID_SSID)
    rates = find_ie(ies, EID_SUPP_RATES)
    return {"ssid": ssid if ssid is not None else b"",
            "supported_rates": rates if rates is not None else b"",
            "ies": ies}


def build_probe_response(ap_addr: bytes, ssid: bytes, timestamp: int = 0,
                         beacon_int: int = 100, capability: int = 0x0011,
                         rates: Tuple[int, ...] = (0x82, 0x84, 0x8b, 0x96),
                         extra_ies: Tuple[Tuple[int, bytes], ...] = ()) -> bytes:
    return build_beacon(ap_addr, ssid, timestamp, beacon_int, capability,
                        rates, None, extra_ies)


def build_association_request(capability: int = 0x0011, listen_interval: int = 0,
                              ssid: bytes = b"",
                              rates: Tuple[int, ...] = (0x82, 0x84, 0x8b, 0x96),
                              extra_ies: Tuple[Tuple[int, bytes], ...] = ()) -> bytes:
    body = struct.pack("<HH", capability, listen_interval)
    body += build_ie(EID_SSID, ssid)
    body += build_ie(EID_SUPP_RATES, bytes(rates))
    for eid, payload in extra_ies:
        body += build_ie(eid, payload)
    return body


def parse_association_request(body: bytes) -> Dict:
    cap, listen = struct.unpack_from("<HH", body, 0)
    ies = parse_ies(body[4:])
    ssid = find_ie(ies, EID_SSID)
    rates = find_ie(ies, EID_SUPP_RATES)
    return {"capability": cap, "listen_interval": listen,
            "ssid": ssid if ssid is not None else b"",
            "supported_rates": rates if rates is not None else b"",
            "ies": ies}


def build_reassociation_request(current_ap: bytes, capability: int = 0x0011,
                                listen_interval: int = 0, ssid: bytes = b"",
                                rates: Tuple[int, ...] = (0x82, 0x84, 0x8b, 0x96),
                                extra_ies: Tuple[Tuple[int, bytes], ...] = ()) -> bytes:
    body = struct.pack("<HH6s", capability, listen_interval, current_ap)
    body += build_ie(EID_SSID, ssid)
    body += build_ie(EID_SUPP_RATES, bytes(rates))
    for eid, payload in extra_ies:
        body += build_ie(eid, payload)
    return body


def build_association_response(capability: int = 0x0011, status: int = 0,
                               aid: int = 1,
                               rates: Tuple[int, ...] = (0x82, 0x84, 0x8b, 0x96),
                               extra_ies: Tuple[Tuple[int, bytes], ...] = ()) -> bytes:
    body = struct.pack("<HHH", capability, status, aid)
    body += build_ie(EID_SUPP_RATES, bytes(rates))
    for eid, payload in extra_ies:
        body += build_ie(eid, payload)
    return body


def build_reassociation_response(capability: int = 0x0011, status: int = 0,
                                 aid: int = 1,
                                 rates: Tuple[int, ...] = (0x82, 0x84, 0x8b, 0x96),
                                 extra_ies: Tuple[Tuple[int, bytes], ...] = (),
                                 ) -> bytes:
    return build_association_response(capability, status, aid, rates, extra_ies)


def build_authentication(auth_alg: int = 3, transaction: int = 0,
                         status: int = 0, sequence: Optional[int] = None,
                         seq_ctrl_extra: int = 0) -> bytes:
    """Authentication frame body.

    ``auth_alg`` 0 = open system, 3 = shared key (legacy), 2/4/5/6 = SAE etc.
    """
    return struct.pack("<HHH", auth_alg, transaction, status)


def parse_authentication(body: bytes) -> Dict:
    alg, txn, status = struct.unpack_from("<HHH", body, 0)
    return {"auth_alg": alg, "transaction": txn, "status_code": status}


def build_deauth(reason: int = 0) -> bytes:
    return struct.pack("<H", reason)


def build_disassoc(reason: int = 0) -> bytes:
    return struct.pack("<H", reason)


def parse_deauth(body: bytes) -> Dict:
    (reason,) = struct.unpack_from("<H", body, 0)
    return {"reason_code": reason}


# ---------------------------------------------------------------------------
# EAPOL framing
# ---------------------------------------------------------------------------

def build_eapol_header(version: int, pkt_type: int, body_len: int) -> bytes:
    if body_len > 0xFFFF:
        raise FrameError("EAPOL body too long")
    return struct.pack("<BB", version, pkt_type) + struct.pack(">H", body_len)


def parse_eapol_header(buf: bytes) -> Tuple[int, int, int]:
    """Return ``(version, type, body_len)`` for a full EAPOL frame."""
    if len(buf) < 4:
        raise FrameError("frame too short for EAPOL header")
    version, pkt_type = struct.unpack_from("<BB", buf, 0)
    (body_len,) = struct.unpack_from(">H", buf, 2)
    if len(buf) < 4 + body_len:
        raise FrameError("EAPOL body truncated")
    return version, pkt_type, body_len


def wrap_eapol_80211(eapol_frame: bytes) -> bytes:
    """LLC/SNAP-encapsulate an EAPOL frame for transport in a data frame."""
    return LLC_SNAP_EAPOL + eapol_frame


def unwrap_eapol_80211(payload: bytes) -> Optional[bytes]:
    """Strip the LLC/SNAP prefix; return None if the payload is not EAPOL."""
    if payload[:8] == LLC_SNAP_EAPOL:
        return payload[8:]
    return None


def eapol_data_frame(ap_addr: bytes, sta_addr: bytes, eapol_frame: bytes,
                     to_sta: bool, seq: int = 0, duration: int = 0,
                     qos_ctl: Optional[int] = None) -> bytes:
    """Wrap an EAPOL frame in a plain or QoS 802.11 data frame.

    ``to_sta=True`` selects the AP -> STA direction (FromDS=1, ToDS=0,
    A1=DA=STA); ``to_sta=False`` selects STA -> AP (ToDS=1, FromDS=0,
    A1=BSSID).  The DS bits always follow the direction, never the other
    way around.
    """
    addr1, addr2, addr3 = _eapol_addr_order(ap_addr, sta_addr, to_sta)
    return build_data_frame(addr1, addr2, addr3, wrap_eapol_80211(eapol_frame),
                            seq=seq, duration=duration, to_ds=not to_sta,
                            from_ds=to_sta, qos_ctl=qos_ctl)


def _eapol_addr_order(ap_addr: bytes, sta_addr: bytes,
                      to_sta: bool) -> Tuple[bytes, bytes, bytes]:
    if to_sta:
        # AP -> STA: A1 = DA (STA), A2 = BSSID (AP), A3 = BSSID
        return sta_addr, ap_addr, ap_addr
    # STA -> AP: A1 = BSSID, A2 = SA (STA), A3 = BSSID
    return ap_addr, sta_addr, ap_addr


# ---------------------------------------------------------------------------
# EAPOL-Key body (struct wpa_eapol_key, hostap wpa_common.h)
# ---------------------------------------------------------------------------

# Fixed body portion before the MIC (type .. key_id): 1+2+2+8+32+16+8+8 = 77
WPA_KEY_BODY_FIXED_LEN = 77
WPA_KEY_MIC_LEN = 16
# Fixed portion including the MIC and the 2-octet key data length field
WPA_KEY_HDRLEN_WITH_MIC = 77 + 16 + 2  # 95 (hostap ``keyhdrlen``)


def build_key_body(key_type: int, key_info: int, key_length: int,
                   replay_counter: bytes, nonce: bytes, key_iv: bytes = b"",
                   key_rsc: bytes = b"", key_id: bytes = b"",
                   key_mic: bytes = b"", key_data: bytes = b"") -> bytes:
    """Serialize the 77-octet fixed EAPOL-Key body plus MIC + key data.

    Missing optional fields are zero-filled, mirroring hostap's
    ``os_zalloc``-ed buffer.  ``replay_counter`` must be exactly 8 octets,
    ``nonce`` exactly 32 octets; ``key_iv``/``key_rsc``/``key_id`` are
    zero-padded or truncated to their on-wire widths.  ``key_data`` is
    copied verbatim (no length prefix — see :func:`build_eapol_key_frame`).
    """
    if len(replay_counter) != 8:
        raise FrameError("replay_counter must be 8 octets")
    if len(nonce) != 32:
        raise FrameError("key nonce must be 32 octets")
    if len(key_mic) > WPA_KEY_MIC_LEN:
        raise FrameError("key MIC longer than 16 octets")
    key_iv = (key_iv + b"\x00" * 16)[:16]
    key_rsc = (key_rsc + b"\x00" * 8)[:8]
    key_id = (key_id + b"\x00" * 8)[:8]
    key_mic = key_mic + b"\x00" * (WPA_KEY_MIC_LEN - len(key_mic))
    # type/key_info/key_length are positional; key_info and key_length are
    # big-endian on the wire (hostap WPA_PUT_BE16), the rest are raw octet
    # arrays copied verbatim.
    return (bytes([key_type & 0xFF])
            + struct.pack(">HH", key_info & 0xFFFF, key_length & 0xFFFF)
            + replay_counter + nonce + key_iv + key_rsc + key_id
            + key_mic + struct.pack(">H", len(key_data)) + key_data)


def parse_key_body(body: bytes) -> Dict[str, Any]:
    """Parse an EAPOL-Key frame body (everything after the 4-octet EAPOL hdr).

    Raises ValueError if the body is shorter than the fixed 77-octet portion.
    """
    if len(body) < WPA_KEY_BODY_FIXED_LEN:
        raise FrameError("EAPOL-Key body too short")
    key_type = body[0]
    key_info, key_length = struct.unpack_from(">HH", body, 1)
    replay, nonce, key_iv, key_rsc, key_id = struct.unpack_from(
        "<8s32s16s8s8s", body, 5)
    key_mic = body[77:77 + WPA_KEY_MIC_LEN]
    key_data: bytes = b""
    if len(body) >= WPA_KEY_HDRLEN_WITH_MIC:
        (kd_len,) = struct.unpack_from(">H", body, 77 + WPA_KEY_MIC_LEN)
        if len(body) >= WPA_KEY_HDRLEN_WITH_MIC + kd_len:
            key_data = body[WPA_KEY_HDRLEN_WITH_MIC:WPA_KEY_HDRLEN_WITH_MIC + kd_len]
    return {
        "type": key_type,
        "key_info": key_info,
        "key_length": key_length,
        "replay_counter": replay,
        "nonce": nonce,
        "key_iv": key_iv,
        "key_rsc": key_rsc,
        "key_id": key_id,
        "key_mic": key_mic,
        "key_data": key_data,
    }


def build_eapol_key_frame(key_type: int, key_info: int, key_length: int,
                          replay_counter: bytes, nonce: bytes,
                          key_iv: bytes = b"", key_rsc: bytes = b"",
                          key_id: bytes = b"", key_mic: bytes = b"",
                          key_data: bytes = b"", version: int = EAPOL_VERSION) -> bytes:
    """Full EAPOL-Key frame: 4-octet header + serialized key body."""
    body = build_key_body(key_type, key_info, key_length, replay_counter,
                          nonce, key_iv, key_rsc, key_id, key_mic, key_data)
    return build_eapol_header(version, EAPOL_TYPE_KEY, len(body)) + body


# ---------------------------------------------------------------------------
# Air-interface framing: [uint32 BE length] + frame
# ---------------------------------------------------------------------------

AIR_FRAME_PREFIX_LEN = 4


def pack_air_frame(frame: bytes) -> bytes:
    """Length-prefix one 802.11 frame for the air socket."""
    if len(frame) > MAX_AIR_FRAME_LEN:
        raise FrameError(f"frame of {len(frame)} octets exceeds air limit")
    return struct.pack(">I", len(frame)) + frame


class AirDecoder:
    """Streaming decoder for length-prefixed air frames.

    Feed arbitrary chunks of socket data; :meth:`feed` returns every frame
    that has fully arrived.  Mirrors the fixed-length/verdict-byte framing
    style of ``bridge.py`` but with a streaming length prefix (the socket
    is bidirectional and may carry mgmt and data frames back to back).
    """

    def __init__(self) -> None:
        self._buf = bytearray()

    def feed(self, data: bytes) -> List[bytes]:
        """Buffer ``data`` and return every air frame that completed."""
        self._buf.extend(data)
        frames: List[bytes] = []
        while len(self._buf) >= AIR_FRAME_PREFIX_LEN:
            (n,) = struct.unpack_from(">I", self._buf, 0)
            if n == 0 or n > MAX_AIR_FRAME_LEN:
                raise FrameError(f"invalid air frame length {n}")
            if len(self._buf) < AIR_FRAME_PREFIX_LEN + n:
                break
            frames.append(bytes(self._buf[AIR_FRAME_PREFIX_LEN:
                                          AIR_FRAME_PREFIX_LEN + n]))
            del self._buf[:AIR_FRAME_PREFIX_LEN + n]
        return frames

    @property
    def pending(self) -> int:
        return len(self._buf)

    def reset(self) -> None:
        self._buf.clear()
