"""802.11 frame/IE/EAPOL codec and air-framing tests."""
import struct

import pytest

from pynet.errors import FrameError
from pynet.wifi.frames import (
    EID_ERP_INFO,
    EID_RSN,
    EID_SSID,
    EID_SUPP_RATES,
    LLC_SNAP_EAPOL,
    LLC_SNAP_PREFIX,
    MAX_AIR_FRAME_LEN,
    STYPE_QOS_DATA,
    AirDecoder,
    Dot11Header,
    build_association_request,
    build_association_response,
    build_authentication,
    build_beacon,
    build_data_frame,
    build_deauth,
    build_disassoc,
    build_eapol_header,
    build_eapol_key_frame,
    build_ie,
    build_key_body,
    build_probe_request,
    build_probe_response,
    build_reassociation_request,
    eapol_data_frame,
    find_ie,
    is_data_qos,
    llc_snap_unwrap,
    llc_snap_wrap,
    pack_air_frame,
    parse_association_request,
    parse_authentication,
    parse_beacon,
    parse_deauth,
    parse_eapol_header,
    parse_ies,
    parse_key_body,
    parse_probe_request,
    unwrap_eapol_80211,
    wrap_eapol_80211,
)

AP = bytes.fromhex("0200000000aa")
STA = bytes.fromhex("0200000000bb")
OTHER = bytes.fromhex("0200000000cc")


# ---------------------------------------------------------------------------
# Dot11Header
# ---------------------------------------------------------------------------

def test_dot11_header_roundtrip_plain():
    tx = build_data_frame(STA, AP, AP, b"payload", seq=7, duration=0x1A)
    hdr = Dot11Header.parse(tx)
    assert hdr.addr1 == STA and hdr.addr2 == AP and hdr.addr3 == AP
    assert hdr.addr4 is None and hdr.qos_ctl is None
    assert hdr.seq == 7 and hdr.frag == 0
    assert hdr.duration == 0x1A
    assert hdr.hdrlen == 24 and hdr.body_offset == 24
    assert tx[hdr.body_offset:] == b"payload"


def test_dot11_header_roundtrip_qos():
    tx = build_data_frame(STA, AP, AP, b"payload", seq=3, qos_ctl=5)
    hdr = Dot11Header.parse(tx)
    assert hdr.qos is True and hdr.qos_ctl == 5
    assert hdr.hdrlen == 26
    assert tx[hdr.body_offset:] == b"payload"


def test_dot11_header_roundtrip_wds():
    fc = 0x0008 | 0x0100 | 0x0200  # data + ToDS + FromDS
    hdr = Dot11Header(fc, 0, STA, AP, AP, 5 << 4, addr4=OTHER)
    packed = hdr.pack()
    parsed = Dot11Header.parse(packed)
    assert parsed.a4_present and parsed.addr4 == OTHER
    assert parsed.hdrlen == 30


def test_dot11_header_roundtrip_wds_qos():
    fc = 0x0008 | 0x0100 | 0x0200 | STYPE_QOS_DATA
    hdr = Dot11Header(fc, 0, STA, AP, AP, 1 << 4, addr4=OTHER, qos_ctl=9)
    parsed = Dot11Header.parse(hdr.pack())
    assert parsed.a4_present and parsed.qos and parsed.qos_ctl == 9
    assert parsed.hdrlen == 32


def test_dot11_header_qos_requires_ctl():
    fc = 0x0008 | STYPE_QOS_DATA
    hdr = Dot11Header(fc, 0, STA, AP, AP, 0, qos_ctl=None)
    with pytest.raises(ValueError):
        hdr.pack()


def test_dot11_header_address_guards():
    with pytest.raises(ValueError):
        Dot11Header(0x0008, 0, b"\x00" * 5, AP, AP, 0)
    with pytest.raises(ValueError):
        Dot11Header(0x0308, 0, STA, AP, AP, 0, addr4=b"\x00" * 5)


def test_dot11_header_parse_truncated():
    with pytest.raises(ValueError):
        Dot11Header.parse(b"\x00" * 10)
    # 4-address frame without addr4 bytes
    fc = 0x0008 | 0x0100 | 0x0200
    with pytest.raises(ValueError):
        Dot11Header.parse(struct.pack("<HH6s6s6sH", fc, 0, STA, AP, AP, 0))


def test_dot11_header_repr_contains_addresses():
    tx = build_data_frame(STA, AP, AP, b"x")
    r = repr(Dot11Header.parse(tx))
    assert "02:00:00:00:00:bb" in r and "02:00:00:00:00:aa" in r


def test_build_data_frame_ds_exclusive():
    with pytest.raises(ValueError):
        build_data_frame(STA, AP, AP, b"x", to_ds=True, from_ds=True)


def test_build_data_frame_fc_bits():
    fc = struct.unpack_from("<H", build_data_frame(STA, AP, AP, b"x",
                                                   to_ds=True))[0]
    assert fc & 0x0100 and not fc & 0x0200
    fc = struct.unpack_from("<H", build_data_frame(STA, AP, AP, b"x",
                                                   from_ds=True))[0]
    assert fc & 0x0200 and not fc & 0x0100
    fc = struct.unpack_from("<H", build_data_frame(STA, AP, AP, b"x",
                                                   qos_ctl=1))[0]
    assert fc & 0x0080


def test_qos_data_subtype_matches_kernel_encoding():
    # Per 802.11 (and the kernel's ieee80211.h): QoS Data is subtype 8
    # (FC bit 7 set, 0x0080) while the plain Null function is subtype 4
    # (0x0040).  is_data_qos() must only accept the former.
    tx = build_data_frame(STA, AP, AP, b"x", qos_ctl=0)
    fc = struct.unpack_from("<H", tx, 0)[0]
    assert fc & 0x00F0 == STYPE_QOS_DATA == 0x0080
    assert is_data_qos(fc)
    # Real-world kernel frames: ToDS/protected QoS data (0x4188) and its
    # FromDS sibling (0x4288) are QoS data ...
    assert is_data_qos(0x4188) and is_data_qos(0x4288)
    # ... plain data (0x4208) and the Null function (0x0248 / 0x4148) are not.
    assert not is_data_qos(0x4208)
    assert not is_data_qos(0x0248) and not is_data_qos(0x4148)


# ---------------------------------------------------------------------------
# Information elements
# ---------------------------------------------------------------------------

def test_build_ie_and_parse():
    ie = build_ie(EID_SSID, b"test")
    assert ie == bytes([0, 4]) + b"test"
    assert parse_ies(ie) == [(EID_SSID, b"test")]
    assert find_ie(parse_ies(ie), EID_SSID) == b"test"
    assert find_ie(parse_ies(ie), EID_RSN) is None


def test_build_ie_guards():
    with pytest.raises(ValueError):
        build_ie(256, b"x")
    with pytest.raises(ValueError):
        build_ie(0, b"\x00" * 256)


def test_parse_ies_ignores_trailing_garbage():
    ies = parse_ies(build_ie(EID_SSID, b"a") + b"\x01")
    assert ies == [(EID_SSID, b"a")]
    assert parse_ies(b"") == []


# ---------------------------------------------------------------------------
# Management frames
# ---------------------------------------------------------------------------

def test_beacon_roundtrip():
    body = build_beacon(AP, b"test-ssid", timestamp=0x1234567890,
                        beacon_int=100, capability=0x0011,
                        rates=(0x82, 0x84), ds_params=6,
                        extra_ies=((EID_ERP_INFO, b"\x00"),))
    parsed = parse_beacon(body)
    assert parsed["timestamp"] == 0x1234567890
    assert parsed["beacon_interval"] == 100
    assert parsed["capability"] == 0x0011
    assert parsed["ssid"] == b"test-ssid"
    assert parsed["supported_rates"] == bytes([0x82, 0x84])
    eids = [eid for eid, _ in parsed["ies"]]
    assert EID_SSID in eids and EID_SUPP_RATES in eids
    assert EID_ERP_INFO in eids
    ds = find_ie(parsed["ies"], 3)
    assert ds == b"\x06"


def test_probe_request_roundtrip():
    body = build_probe_request(ssid=b"test-ssid", rates=(0x82,))
    parsed = parse_probe_request(body)
    assert parsed["ssid"] == b"test-ssid"
    assert parsed["supported_rates"] == b"\x82"


def test_probe_response_matches_beacon_layout():
    body = build_probe_response(AP, b"test-ssid", timestamp=42)
    parsed = parse_beacon(body)
    assert parsed["ssid"] == b"test-ssid" and parsed["timestamp"] == 42


def test_association_request_roundtrip():
    body = build_association_request(capability=0x0011, listen_interval=10,
                                     ssid=b"test-ssid", rates=(0x82,))
    parsed = parse_association_request(body)
    assert parsed["capability"] == 0x0011
    assert parsed["listen_interval"] == 10
    assert parsed["ssid"] == b"test-ssid"


def test_association_response_bytes():
    body = build_association_response(capability=0x0011, status=0, aid=1,
                                      rates=(0x82,))
    cap, status, aid = struct.unpack_from("<HHH", body, 0)
    assert (cap, status, aid) == (0x0011, 0, 1)
    assert find_ie(parse_ies(body[6:]), EID_SUPP_RATES) == b"\x82"


def test_reassociation_request_current_ap():
    body = build_reassociation_request(OTHER, ssid=b"test-ssid")
    assert body[4:10] == OTHER
    assert find_ie(parse_ies(body[10:]), EID_SSID) == b"test-ssid"


def test_authentication_roundtrip():
    body = build_authentication(auth_alg=3, transaction=0, status=0)
    parsed = parse_authentication(body)
    assert parsed == {"auth_alg": 3, "transaction": 0, "status_code": 0}


def test_deauth_and_disassoc():
    assert build_deauth(2) == struct.pack("<H", 2)
    assert build_disassoc(3) == struct.pack("<H", 3)
    assert parse_deauth(build_deauth(2)) == {"reason_code": 2}


# ---------------------------------------------------------------------------
# EAPOL framing
# ---------------------------------------------------------------------------

def test_eapol_header_big_endian_length():
    hdr = build_eapol_header(2, 3, 95)
    assert hdr == bytes.fromhex("0203005f")
    assert parse_eapol_header(hdr + bytes(95)) == (2, 3, 95)


def test_eapol_header_guards():
    with pytest.raises(ValueError):
        build_eapol_header(2, 3, 0x10000)
    with pytest.raises(ValueError):
        parse_eapol_header(b"\x02\x03")


def test_eapol_header_truncated_body():
    with pytest.raises(ValueError):
        parse_eapol_header(b"\x02\x03\x00\x5f" + b"\x00" * 10)


def test_key_body_roundtrip():
    body = build_key_body(
        2, 0x010A, 0, b"\x00" * 7 + b"\x01", b"\xbb" * 32,
        key_iv=b"\x01" * 16, key_rsc=b"\x02" * 8, key_id=b"\x03" * 8,
        key_mic=b"\x04" * 16, key_data=b"rsn-data")
    parsed = parse_key_body(body)
    assert parsed["type"] == 2
    assert parsed["key_info"] == 0x010A
    assert parsed["key_length"] == 0
    assert parsed["replay_counter"] == b"\x00" * 7 + b"\x01"
    assert parsed["nonce"] == b"\xbb" * 32
    assert parsed["key_iv"] == b"\x01" * 16
    assert parsed["key_rsc"] == b"\x02" * 8
    assert parsed["key_id"] == b"\x03" * 8
    assert parsed["key_mic"] == b"\x04" * 16
    assert parsed["key_data"] == b"rsn-data"


def test_key_body_zero_fills_optionals():
    body = build_key_body(2, 0, 0, b"\x00" * 8, b"\x00" * 32)
    parsed = parse_key_body(body)
    assert parsed["key_iv"] == b"\x00" * 16
    assert parsed["key_rsc"] == b"\x00" * 8
    assert parsed["key_id"] == b"\x00" * 8
    assert parsed["key_mic"] == b"\x00" * 16
    assert parsed["key_data"] == b""
    assert len(body) == 77 + 16 + 2


def test_key_body_layout_offsets():
    body = build_key_body(2, 0x010A, 0x0010, b"R" * 8, b"N" * 32,
                          key_data=b"K")
    assert body[0] == 2
    assert struct.unpack_from(">H", body, 1)[0] == 0x010A
    assert struct.unpack_from(">H", body, 3)[0] == 0x0010
    assert body[5:13] == b"R" * 8
    assert body[13:45] == b"N" * 32
    assert body[77:93] == b"\x00" * 16  # zeroed MIC
    assert struct.unpack_from(">H", body, 93)[0] == 1
    assert body[95:] == b"K"


def test_key_body_guards():
    with pytest.raises(ValueError):
        build_key_body(2, 0, 0, b"\x00" * 7, b"\x00" * 32)   # replay
    with pytest.raises(ValueError):
        build_key_body(2, 0, 0, b"\x00" * 8, b"\x00" * 31)   # nonce
    with pytest.raises(ValueError):
        build_key_body(2, 0, 0, b"\x00" * 8, b"\x00" * 32,
                       key_mic=b"\x00" * 17)
    with pytest.raises(ValueError):
        parse_key_body(b"\x00" * 76)  # shorter than the fixed body


def test_eapol_key_frame_assembly():
    frame = build_eapol_key_frame(2, 0x008A, 16, b"\x00" * 8, b"\x11" * 32,
                                  key_data=b"abc")
    assert len(frame) == 4 + 95 + 3
    assert parse_eapol_header(frame) == (2, 3, 98)


def test_llc_snap_wrap_unwrap():
    eapol = b"\x02\x03\x00\x5f" + bytes(95)
    wrapped = wrap_eapol_80211(eapol)
    assert wrapped[:8] == LLC_SNAP_EAPOL
    assert unwrap_eapol_80211(wrapped) == eapol
    assert unwrap_eapol_80211(b"not-eapol-payload") is None


def test_llc_snap_data_wrap_unwrap():
    eth = STA + AP + b"\x08\x00" + b"payload"
    wrapped = llc_snap_wrap(eth)
    assert wrapped == b"\xaa\xaa\x03\x00\x00\x00\x08\x00" + b"payload"
    assert llc_snap_unwrap(wrapped, STA, AP) == eth
    # Lenient like the kernel: raw Ethernet without SNAP passes through.
    assert llc_snap_unwrap(eth, STA, AP) == eth
    # The generic SNAP prefix is the EAPOL one minus the EtherType.
    assert LLC_SNAP_EAPOL[:6] == LLC_SNAP_PREFIX


def test_llc_snap_wrap_rejects_short_frame():
    with pytest.raises(FrameError):
        llc_snap_wrap(b"too-short")


def test_eapol_data_frame_addr_order_to_sta():
    eapol = b"\x02\x03\x00\x5f" + bytes(95)
    frame = eapol_data_frame(AP, STA, eapol, to_sta=True, seq=4)
    fc = struct.unpack_from("<H", frame, 0)[0]
    # AP -> STA leaves the DS: FromDS set, ToDS clear
    assert fc & 0x0200 and not fc & 0x0100
    hdr = Dot11Header.parse(frame)
    assert hdr.addr1 == STA and hdr.addr2 == AP and hdr.addr3 == AP
    assert hdr.seq == 4
    assert unwrap_eapol_80211(frame[hdr.body_offset:]) == eapol


def test_eapol_data_frame_addr_order_to_ap():
    eapol = b"\x02\x03\x00\x5f" + bytes(95)
    frame = eapol_data_frame(AP, STA, eapol, to_sta=False, seq=5)
    fc = struct.unpack_from("<H", frame, 0)[0]
    # STA -> AP enters the DS: ToDS set, FromDS clear
    assert fc & 0x0100 and not fc & 0x0200
    hdr = Dot11Header.parse(frame)
    assert hdr.addr1 == AP and hdr.addr2 == STA and hdr.addr3 == AP
    assert unwrap_eapol_80211(frame[hdr.body_offset:]) == eapol


# ---------------------------------------------------------------------------
# Air framing
# ---------------------------------------------------------------------------

def test_pack_air_frame():
    assert pack_air_frame(b"\x01\x02") == b"\x00\x00\x00\x02\x01\x02"
    with pytest.raises(ValueError):
        pack_air_frame(b"\x00" * (MAX_AIR_FRAME_LEN + 1))


def test_air_decoder_single_feed():
    dec = AirDecoder()
    stream = pack_air_frame(b"\x01") + pack_air_frame(b"\x02\x03")
    assert list(dec.feed(stream)) == [b"\x01", b"\x02\x03"]
    assert dec.pending == 0


def test_air_decoder_split_feed():
    dec = AirDecoder()
    stream = pack_air_frame(b"abcdef")
    got = []
    for i in range(len(stream)):
        got.extend(dec.feed(stream[i:i + 1]))
    assert got == [b"abcdef"]
    assert dec.pending == 0


def test_air_decoder_partial_buffering():
    dec = AirDecoder()
    frame = pack_air_frame(b"xy")
    assert list(dec.feed(frame[:3])) == []   # prefix only
    assert dec.pending == 3
    assert list(dec.feed(frame[3:])) == [b"xy"]


def test_air_decoder_rejects_invalid_lengths():
    dec = AirDecoder()
    with pytest.raises(ValueError):
        list(dec.feed(struct.pack(">I", 0)))
    dec.reset()
    with pytest.raises(ValueError):
        list(dec.feed(struct.pack(">I", MAX_AIR_FRAME_LEN + 1)))


def test_air_decoder_reset():
    dec = AirDecoder()
    dec.feed(b"\x00\x00")
    assert dec.pending == 2
    dec.reset()
    assert dec.pending == 0
