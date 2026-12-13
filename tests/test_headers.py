import pytest

from pynet.headers import (
    EtherIPHeader,
    EthernetFrame,
    GREHeader,
    HeaderPipeline,
    L2TPHeader,
    PPPoEHeader,
    VlanTag,
    apply_vlan_tags,
    decapsulate_etherip,
    decapsulate_gre,
    decapsulate_l2tp,
    decapsulate_pppoe,
    encapsulate_etherip,
    encapsulate_gre,
    encapsulate_l2tp,
    encapsulate_pppoe,
    strip_vlan_tags,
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
