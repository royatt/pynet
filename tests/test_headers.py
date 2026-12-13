import pytest

from pynet.errors import FrameError
from pynet.headers import (
    EtherIPHeader,
    EthernetFrame,
    GREHeader,
    HeaderPipeline,
    L2TPHeader,
    LacpDU,
    LacpEntityInfo,
    LlcSnapHeader,
    LldpTlv,
    MacControlFrame,
    MplsLabel,
    PPPoEHeader,
    VlanTag,
    apply_vlan_tags,
    build_llc_snap,
    build_lldpdu,
    build_mpls_stack,
    build_pause_frame,
    build_wol_magic_packet,
    decapsulate_etherip,
    decapsulate_gre,
    decapsulate_l2tp,
    decapsulate_pppoe,
    encapsulate_etherip,
    encapsulate_gre,
    encapsulate_l2tp,
    encapsulate_pppoe,
    ethertype_name,
    is_802_3_length,
    parse_llc_snap,
    parse_lldp_tlvs,
    parse_mpls_stack,
    strip_vlan_tags,
)
from pynet.headers.ethertypes import (
    ETHERTYPE_LLDP,
    ETHERTYPE_MAC_CONTROL,
    ETHERTYPE_MPLS,
    ETHERTYPE_SLOW_PROTOCOLS,
)
from pynet.headers.lacp import (
    LACP_STATE_ACTIVE,
    LACP_STATE_AGGREGATION,
    LACP_STATE_COLLECTING,
    LACP_STATE_DISTRIBUTING,
    LACP_STATE_SYNCHRONIZATION,
    LACPDULEN,
)


@pytest.fixture
def base_frame():
    ip_payload = (
        b"\x45\x00\x00\x28\x12\x34\x40\x00\x40\x06\xb5\x12\x0a\x00\x00\x01\x0a\x00\x00\x02"
        + b"TESTPAYLOAD"
    )
    return EthernetFrame(
        dst_mac=b"\x02\x00\x00\x00\x00\x02",
        src_mac=b"\x02\x00\x00\x00\x00\x01",
        ethertype=0x0800,
        payload=ip_payload,
    ).pack()

def test_vlan_tagging(base_frame):
    tag = VlanTag(vid=100, pcp=3, dei=0)
    tagged = apply_vlan_tags(base_frame, [tag])
    assert len(tagged) == len(base_frame) + 4

    tags, restored = strip_vlan_tags(tagged)
    assert len(tags) == 1
    assert tags[0].vid == 100
    assert tags[0].pcp == 3
    assert restored == base_frame

def test_qinq_tagging(base_frame):
    s_tag = VlanTag(vid=200, pcp=5, tpid=0x88A8)
    c_tag = VlanTag(vid=100, pcp=2, tpid=0x8100)
    tagged = apply_vlan_tags(base_frame, [s_tag, c_tag])
    assert len(tagged) == len(base_frame) + 8

    tags, restored = strip_vlan_tags(tagged)
    assert len(tags) == 2
    assert tags[0].vid == 200
    assert tags[0].tpid == 0x88A8
    assert tags[1].vid == 100
    assert tags[1].tpid == 0x8100
    assert restored == base_frame

def test_pppoe_encapsulation(base_frame):
    encap = encapsulate_pppoe(base_frame, session_id=0x1234)
    assert len(encap) == len(base_frame) + 8

    hdr, restored = decapsulate_pppoe(encap)
    assert hdr.session_id == 0x1234
    assert restored == base_frame

def test_etherip_encapsulation(base_frame):
    hdr = EtherIPHeader(src_ip="192.168.1.1", dst_ip="192.168.1.2")
    encap = encapsulate_etherip(base_frame, hdr)
    assert len(encap) == len(base_frame) + 36

    parsed_hdr, restored = decapsulate_etherip(encap)
    assert parsed_hdr.src_ip == "192.168.1.1"
    assert parsed_hdr.dst_ip == "192.168.1.2"
    assert restored == base_frame

def test_pppoe_decapsulation_rejects_inconsistent_length(base_frame):
    """RFC 2516: the length field must equal PPP protocol field + payload."""
    encap = encapsulate_pppoe(base_frame, session_id=0x1234)

    # Corrupt the 16-bit length field: on-wire header starts at offset 14,
    # layout !BBHHH, so the length lives at 18:20.
    corrupted = encap[:18] + b"\xff\xff" + encap[20:]
    with pytest.raises(ValueError, match="length field"):
        decapsulate_pppoe(corrupted)

    # A truncated frame must be caught by the same validation.
    with pytest.raises(ValueError, match="length field"):
        decapsulate_pppoe(encap[:-5])

def test_etherip_decapsulation_rejects_inconsistent_outer_ip(base_frame):
    """The outer IPv4 header must describe exactly the frame it travels in."""
    encap = encapsulate_etherip(base_frame, EtherIPHeader())

    # Outer Ethernet is 14 bytes; the IPv4 total length field sits at 16:18.
    corrupted_len = encap[:16] + b"\x00\x01" + encap[18:]
    with pytest.raises(ValueError, match="total length"):
        decapsulate_etherip(corrupted_len)

    # The outer header must be a plain 20-byte IPv4 header (IHL=5, offset 14).
    corrupted_ihl = encap[:14] + b"\x46" + encap[15:]
    with pytest.raises(ValueError, match="IHL"):
        decapsulate_etherip(corrupted_ihl)

def test_full_pipeline_multi_encap(base_frame):
    pipeline = HeaderPipeline(
        vlan_tags=[VlanTag(vid=100)],
        pppoe=PPPoEHeader(session_id=0x5555),
        etherip=EtherIPHeader(),
    )
    wire_bytes = pipeline.encapsulate(base_frame)
    meta, restored = pipeline.decapsulate(wire_bytes)

    assert meta['vlan_tags'][0].vid == 100
    assert meta['pppoe'].session_id == 0x5555
    assert meta['etherip'].src_ip == "192.168.100.1"
    assert restored == base_frame

def test_gre_encapsulation(base_frame):
    hdr = GREHeader(src_ip="192.168.1.1", dst_ip="192.168.1.2")
    encap = encapsulate_gre(base_frame, hdr)
    # Outer L2 (14) + IPv4 (20) + GRE base header (4)
    assert len(encap) == len(base_frame) + 38

    parsed_hdr, restored = decapsulate_gre(encap)
    assert parsed_hdr.src_ip == "192.168.1.1"
    assert parsed_hdr.dst_ip == "192.168.1.2"
    assert parsed_hdr.protocol == 0x6558  # Transparent Ethernet Bridging
    assert restored == base_frame

def test_gre_key_seq_checksum_roundtrip(base_frame):
    hdr = GREHeader(key=0x1234, seq=7, checksum=True)
    encap = encapsulate_gre(base_frame, hdr)
    # base 38 + checksum/reserved1 (4) + key (4) + sequence (4)
    assert len(encap) == len(base_frame) + 50

    parsed_hdr, restored = decapsulate_gre(encap)
    assert parsed_hdr.key == 0x1234
    assert parsed_hdr.seq == 7
    assert parsed_hdr.checksum is True
    assert restored == base_frame

def test_gre_decapsulation_rejects_bad_flags_and_payloads(base_frame):
    encap = encapsulate_gre(base_frame, GREHeader())
    # GRE starts at offset 34: flags (2 bytes) then protocol type.
    # Version lives in the low 3 bits of the flags word; must be 0.
    bad_version = encap[:34] + b"\x00\x01" + encap[36:]
    with pytest.raises(ValueError, match="version"):
        decapsulate_gre(bad_version)

    # The payload type must be Ethernet bridging (0x6558), not e.g. IPv4.
    bad_proto = encap[:36] + b"\x08\x00" + encap[38:]
    with pytest.raises(ValueError, match="protocol type"):
        decapsulate_gre(bad_proto)

def test_gre_checksum_mismatch_detected(base_frame):
    encap = encapsulate_gre(base_frame, GREHeader(checksum=True))
    # Flip a payload bit; the GRE checksum covers header + payload.
    corrupted = encap[:40] + bytes([encap[40] ^ 0xFF]) + encap[41:]
    with pytest.raises(ValueError, match="checksum"):
        decapsulate_gre(corrupted)

def test_l2tp_encapsulation(base_frame):
    hdr = L2TPHeader(tunnel_id=42, session_id=0xABCD)
    encap = encapsulate_l2tp(base_frame, hdr)
    # Outer L2 (14) + IPv4 (20) + UDP (8) + L2TP data header (8)
    assert len(encap) == len(base_frame) + 50

    parsed_hdr, restored = decapsulate_l2tp(encap)
    assert parsed_hdr.tunnel_id == 42
    assert parsed_hdr.session_id == 0xABCD
    assert restored == base_frame

def test_l2tp_decapsulation_rejects_bad_messages(base_frame):
    encap = encapsulate_l2tp(base_frame, L2TPHeader())
    # L2TP header starts at offset 42 (after Ethernet/IPv4/UDP).
    # Set the T bit: that is a control message, not data.
    control = encap[:42] + b"\x80\x02" + encap[44:]
    with pytest.raises(ValueError, match="control"):
        decapsulate_l2tp(control)

    # A version other than 2 must be rejected (low nibble of flags).
    bad_version = encap[:42] + b"\x00\x03" + encap[44:]
    with pytest.raises(ValueError, match="version"):
        decapsulate_l2tp(bad_version)

    # The UDP destination port must be 1701 (offset 36:38).
    bad_port = encap[:36] + b"\x06\x00" + encap[38:]
    with pytest.raises(ValueError, match="destination port"):
        decapsulate_l2tp(bad_port)

    # The L2TP Length field counts the whole message after UDP (44:46).
    bad_len = encap[:44] + b"\x00\x01" + encap[46:]
    with pytest.raises(ValueError, match="length field"):
        decapsulate_l2tp(bad_len)

def test_tunnel_header_field_validation():
    with pytest.raises(ValueError, match="GRE key"):
        GREHeader(key=-1)
    with pytest.raises(ValueError, match="sequence number"):
        GREHeader(seq=0x100000000)
    with pytest.raises(ValueError, match="tunnel ID"):
        L2TPHeader(tunnel_id=0x10000)
    with pytest.raises(ValueError, match="session ID"):
        L2TPHeader(session_id=-1)

def test_full_pipeline_gre_l2tp(base_frame):
    pipeline = HeaderPipeline(
        vlan_tags=[VlanTag(vid=100)],
        pppoe=PPPoEHeader(session_id=0x5555),
        etherip=EtherIPHeader(),
        gre=GREHeader(key=99),
        l2tp=L2TPHeader(tunnel_id=1, session_id=2),
    )
    wire_bytes = pipeline.encapsulate(base_frame)
    meta, restored = pipeline.decapsulate(wire_bytes)

    assert meta['vlan_tags'][0].vid == 100
    assert meta['pppoe'].session_id == 0x5555
    assert meta['etherip'].src_ip == "192.168.100.1"
    assert meta['gre'].key == 99
    assert meta['l2tp'].session_id == 2
    assert restored == base_frame

# --- Obscure EtherType support ---------------------------------------------

def test_ethertype_naming_and_802_3_length_rule():
    assert ethertype_name(ETHERTYPE_SLOW_PROTOCOLS) == \
        'Slow Protocols (LACP, Marker, OAM)'
    assert 'LLDP' in ethertype_name(ETHERTYPE_LLDP)
    assert 'MPLS' in ethertype_name(ETHERTYPE_MPLS)
    assert ethertype_name(0x0800) == 'IPv4'
    # Values <= 1500 are 802.3 length fields, not EtherTypes.
    assert is_802_3_length(1500) and not is_802_3_length(1501)
    assert is_802_3_length(0) and not is_802_3_length(ETHERTYPE_MPLS)
    assert 'length field' in ethertype_name(42)
    assert 'proprietary' in ethertype_name(0x1234)

def test_wol_magic_packet():
    mac = b'\x02\x00\x00\x00\x00\x01'
    pkt = build_wol_magic_packet(mac)
    assert len(pkt) == 102
    assert pkt[:6] == b'\xff' * 6
    assert pkt[6:] == mac * 16
    with pytest.raises(FrameError, match="6-byte MAC"):
        build_wol_magic_packet(b'\x01\x02')

def test_llc_snap_roundtrip():
    payload = b'LLC-SNAP-PAYLOAD'
    framed = build_llc_snap(ETHERTYPE_LLDP, payload)
    hdr, rest = parse_llc_snap(framed)
    assert hdr.is_snap
    assert hdr.ethertype == ETHERTYPE_LLDP
    assert hdr.length == 8
    assert rest == payload
    # Packed header bytes: AA AA 03 | OUI 00-00-00 | ethertype.
    assert hdr.pack() == b'\xaa\xaa\x03\x00\x00\x00' + ETHERTYPE_LLDP.to_bytes(2, 'big')

def test_llc_snap_non_snap_and_truncated():
    # Plain LLC (no SNAP): DSAP/SSAP are not the SNAP values.
    hdr, rest = LlcSnapHeader.unpack(b'\x42\x42\x03abc')
    assert not hdr.is_snap
    assert hdr.ethertype is None
    assert rest == b'abc'
    # SNAP header truncated mid-OUI must be rejected.
    with pytest.raises(FrameError, match="SNAP header"):
        LlcSnapHeader.unpack(b'\xaa\xaa\x03\x00\x00')
    # parse_llc_snap refuses non-SNAP payloads.
    with pytest.raises(FrameError, match="not LLC/SNAP"):
        parse_llc_snap(b'\x42\x42\x03abc')

def test_mpls_stack_roundtrip():
    labels = [MplsLabel(label=100, exp=0, bos=0, ttl=5),
              MplsLabel(label=200, exp=1, bos=1, ttl=64)]
    wire = build_mpls_stack(labels)
    assert len(wire) == 8
    parsed, rest = parse_mpls_stack(wire)
    assert [(l.label, l.exp, l.bos, l.ttl) for l in parsed] == \
        [(100, 0, 0, 5), (200, 1, 1, 64)]
    assert rest == b''
    # Bottom-of-stack must be set on the last label.
    with pytest.raises(FrameError, match="bottom"):
        build_mpls_stack([MplsLabel(label=1, bos=0)])
    # Truncated entry is rejected.
    with pytest.raises(FrameError, match="too short"):
        parse_mpls_stack(b'\x00\x01')

def test_lacp_roundtrip():
    actor = LacpEntityInfo(system_priority=0x8000,
                           system=b'\x02\x00\x00\x00\x00\x01',
                           key=1, port_priority=0x8000, port=1,
                           state=LACP_STATE_ACTIVE | LACP_STATE_AGGREGATION
                           | LACP_STATE_SYNCHRONIZATION
                           | LACP_STATE_COLLECTING | LACP_STATE_DISTRIBUTING)
    partner = LacpEntityInfo(system_priority=0x8000,
                             system=b'\x02\x00\x00\x00\x00\x02',
                             key=2, port=7)
    du = LacpDU(actor=actor, partner=partner, collector_max_delay=0x8000)
    wire = du.pack()
    assert len(wire) == LACPDULEN == 110
    parsed, rest = LacpDU.unpack(wire)
    assert parsed.actor.system_mac == '02:00:00:00:00:01'
    assert parsed.actor.port == 1
    assert parsed.partner.port == 7
    assert parsed.collector_max_delay == 0x8000
    # Everything after the terminator TLV is the 50 reserved octets.
    assert rest == b'\x00' * 50
    # Wrong actor TLV type is rejected.
    with pytest.raises(FrameError, match="actor information TLV"):
        LacpDU.unpack(b'\x01\x01\x02\x14' + wire[4:])

def test_lldp_tlv_roundtrip():
    tlvs = [
        LldpTlv(0x01, b'\x04' + b'\x02\x00\x00\x00\x00\x01'),  # chassis, MAC subtype
        LldpTlv(0x02, b'\x05' + b'eth0'),                      # port, interface name
        LldpTlv(0x03, (120).to_bytes(2, 'big')),               # TTL
        LldpTlv(0x00),                                         # end of LLDPDU
    ]
    wire = build_lldpdu(tlvs)
    parsed = parse_lldp_tlvs(wire)
    assert [t.tlv_type for t in parsed] == [0x01, 0x02, 0x03, 0x00]
    assert parsed[0].info == b'\x04\x02\x00\x00\x00\x00\x01'
    assert parsed[1].info == b'\x05eth0'
    # build_lldpdu appends End of LLDPDU when the caller omits it.
    wire2 = build_lldpdu(tlvs[:3])
    assert parse_lldp_tlvs(wire2)[-1].tlv_type == 0x00
    # Info string longer than the 9-bit length field is rejected.
    with pytest.raises(FrameError, match="9-bit"):
        LldpTlv(0x05, b'x' * 512)

def test_mac_control_pause():
    frame = MacControlFrame(opcode=0x0001, data=b'\x00\x50')
    assert frame.is_pause
    assert frame.pause_quantum == 0x0050
    assert frame.pack() == b'\x00\x01\x00\x50'
    parsed = MacControlFrame.unpack(frame.pack())
    assert parsed.opcode == 0x0001 and parsed.data == b'\x00\x50'
    # Full Ethernet frame: reserved multicast dst, MAC Control ethertype.
    full = build_pause_frame(0x0050, src_mac=b'\x02\x00\x00\x00\x00\x01')
    assert full[:6] == bytes.fromhex('0180c2000001')
    assert full[12:14] == ETHERTYPE_MAC_CONTROL.to_bytes(2, 'big')
    # PAUSE requires exactly a 2-octet quantum.
    with pytest.raises(FrameError, match="2-octet pause quantum"):
        MacControlFrame(opcode=0x0001, data=b'\x00')
    with pytest.raises(FrameError, match="16 bits"):
        build_pause_frame(0x10000)
