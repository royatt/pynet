import pytest

from pynet.headers import (
    EtherIPHeader,
    EthernetFrame,
    HeaderPipeline,
    PPPoEHeader,
    VlanTag,
    apply_vlan_tags,
    decapsulate_etherip,
    decapsulate_pppoe,
    encapsulate_etherip,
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
