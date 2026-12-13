import os
import socket
import uuid

import pytest

from pynet.errors import FrameError
from pynet.firewall_client import FirewallClient
from pynet.headers import EthernetFrame, VlanTag, apply_vlan_tags
from pynet.mock_firewall import MockFirewall


@pytest.fixture
def socket_path():
    path = f"/tmp/fw_mock_{os.getpid()}_{uuid.uuid4().hex[:8]}.sock"
    yield path
    if os.path.exists(path):
        try:
            os.unlink(path)
        except OSError:
            pass

def _ip_frame(src_ip: bytes, dst_ip: bytes, sport: int, dport: int,
              flags: int) -> bytes:
    """Build a minimal Ethernet/IPv4/TCP frame (20-byte TCP header)."""
    ip_hdr = (b"\x45\x00\x00\x28\x00\x01\x00\x00\x40\x06\x00\x00"
              + src_ip + dst_ip)
    tcp = (sport.to_bytes(2, 'big') + dport.to_bytes(2, 'big')
           + b"\x00\x00\x00\x01"                      # seq
           + b"\x00\x00\x00\x01"                      # ack
           + bytes([0x50, flags, 0x20, 0x00])         # data offset, flags, window
           + b"\x00\x00\x00\x00")                     # checksum, urgent
    return EthernetFrame(ethertype=0x0800, payload=ip_hdr + tcp).pack()

_IP_A = b"\x0a\x00\x00\x01"
_IP_B = b"\x0a\x00\x00\x02"

def test_syn_valid_and_nonsyn_invalid(socket_path):
    with MockFirewall(socket_path=socket_path) as fw:
        # No startup sleep needed: the mock binds and listens synchronously.
        with FirewallClient(socket_path=socket_path) as cli:
            # 1. Non-SYN packet first in session (e.g. ACK flag = 0x10)
            frame_ack = _ip_frame(_IP_A, _IP_B, 0x1388, 0x0050, 0x10)
            valid, echoed = cli.send_packet(frame_ack)
            assert not valid, "Non-SYN packet in new session should be invalid (0x00)"
            assert echoed == frame_ack

            # 2. SYN packet (flags = 0x02) for a new session (src port 6000)
            frame_syn = _ip_frame(_IP_A, _IP_B, 0x1770, 0x0050, 0x02)
            valid, echoed = cli.send_packet(frame_syn)
            assert valid, "SYN packet in new session should be valid (0x01)"
            assert echoed == frame_syn

            # 3. Subsequent packet in tracked session (reverse:
            #    10.0.0.2:80 -> 10.0.0.1:6000)
            frame_syn_ack = _ip_frame(_IP_B, _IP_A, 0x0050, 0x1770, 0x12)
            valid, echoed = cli.send_packet(frame_syn_ack)
            assert valid, "Established session packet should be valid (0x01)"

        assert fw.error is None

def test_vlan_tagged_packet_in_mock_firewall(socket_path):
    with MockFirewall(socket_path=socket_path) as fw:
        with FirewallClient(socket_path=socket_path) as cli:
            frame = _ip_frame(_IP_A, _IP_B, 0x2000, 0x0050, 0x02)
            vlan_frame = apply_vlan_tags(frame, [VlanTag(vid=100)])

            valid, echoed = cli.send_packet(vlan_frame)
            assert valid, "VLAN-tagged SYN packet should be parsed and valid"
            assert echoed == vlan_frame

        assert fw.error is None

def test_stream_framing_coalesced_and_split_writes(socket_path):
    """
    The mock must reassemble frames from the byte stream using in-frame length
    fields: a coalesced write carrying two frames, and a frame split across
    writes, must both frame identically to a single whole write.
    """
    frame_syn = _ip_frame(_IP_A, _IP_B, 0x3000, 0x0050, 0x02)   # new session, valid
    frame_ack = _ip_frame(_IP_A, _IP_B, 0x4000, 0x0050, 0x10)   # new session, invalid
    assert len(frame_syn) == len(frame_ack)

    with MockFirewall(socket_path=socket_path) as fw:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as raw:
            raw.connect(socket_path)
            raw.settimeout(10.0)  # a mock bug must fail the test, never hang it

            # Case 1: two frames coalesced into one stream write.
            raw.sendall(frame_syn + frame_ack)

            # Case 2: one frame split across two writes (arbitrary boundary).
            split = len(frame_ack) // 2
            raw.sendall(frame_ack[:split])
            raw.sendall(frame_ack[split:])

            expected = (b'\x01' + frame_syn
                        + b'\x00' + frame_ack
                        + b'\x00' + frame_ack)
            resp = b""
            while len(resp) < len(expected):
                chunk = raw.recv(65536)
                assert chunk, "mock closed the connection early"
                resp += chunk
            assert resp == expected

        assert fw.error is None
        assert fw.received_count == 3
        assert fw.valid_count == 1
        assert fw.invalid_count == 2

def test_stream_split_frame_waits_for_complete_frame(socket_path):
    """
    Regression: the reassembly loop must not frame a split write from its
    partial header alone.  The length is decidable from the first half, but
    the mock has to wait for the remaining bytes -- otherwise it answers
    with garbage and misparses the rest of the stream (FrameError -> EOF).
    """
    frame = _ip_frame(_IP_A, _IP_B, 0x7000, 0x0050, 0x02)
    with MockFirewall(socket_path=socket_path) as fw:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as raw:
            raw.connect(socket_path)
            raw.settimeout(0.3)
            split = len(frame) // 2
            raw.sendall(frame[:split])
            # Incomplete frame buffered: the mock must stay silent.
            with pytest.raises(socket.timeout):
                raw.recv(65536)
            raw.sendall(frame[split:])
            raw.settimeout(10.0)
            resp = b""
            while len(resp) < 1 + len(frame):
                chunk = raw.recv(65536)
                assert chunk, "mock closed the connection early"
                resp += chunk
            assert resp == b'\x01' + frame

        assert fw.error is None
        assert fw.received_count == 1
        assert fw.valid_count == 1

def test_dgram_mode_verdicts_and_echo(socket_path):
    with MockFirewall(socket_path=socket_path, sock_type=socket.SOCK_DGRAM) as fw:
        with FirewallClient(socket_path=socket_path,
                            sock_type=socket.SOCK_DGRAM) as cli:
            frame_syn = _ip_frame(_IP_A, _IP_B, 0x5000, 0x0050, 0x02)
            valid, echoed = cli.send_packet(frame_syn)
            assert valid, "SYN packet in new session should be valid (0x01)"
            assert echoed == frame_syn

            # Same session, reverse direction: tracked, valid.
            frame_data = _ip_frame(_IP_B, _IP_A, 0x0050, 0x5000, 0x18)
            valid, echoed = cli.send_packet(frame_data)
            assert valid, "Established session packet should be valid (0x01)"
            assert echoed == frame_data

            # Fresh session, non-SYN: invalid.
            frame_ack = _ip_frame(_IP_A, _IP_B, 0x6000, 0x0050, 0x10)
            valid, echoed = cli.send_packet(frame_ack)
            assert not valid, "Non-SYN packet in new session should be invalid (0x00)"
            assert echoed == frame_ack

        assert fw.error is None

# --- _frame_length unit tests (obscure EtherType framing) -------------------

def _arp_frame() -> bytes:
    """RFC 826 ARP request over Ethernet: 8-octet header + 2x(hln+pln)."""
    arp = (b"\x00\x01\x08\x00\x06\x04\x00\x01"          # hrd, pro, hln, pln, op
           + b"\x02\x00\x00\x00\x00\x01" + b"\x0a\x00\x00\x01"   # sha, spa
           + b"\x00\x00\x00\x00\x00\x00" + b"\x0a\x00\x00\x02")  # tha, tpa
    return EthernetFrame(ethertype=0x0806, payload=arp).pack()

def test_frame_length_arp_and_rarp():
    frame = _arp_frame()
    assert len(frame) == 42  # 14 + 8 + 2*(6+4)
    assert MockFirewall._frame_length(frame) == len(frame)
    # RARP shares the ARP layout (RFC 903).
    rarp = EthernetFrame(ethertype=0x8035, payload=frame[14:]).pack()
    assert MockFirewall._frame_length(rarp) == len(rarp)

def test_frame_length_vlan_plus_arp():
    frame = apply_vlan_tags(_arp_frame(), [VlanTag(vid=100)])
    assert MockFirewall._frame_length(frame) == len(frame)

def test_frame_length_llc_snap_length_field():
    """802.3 frame: the type/length field (<= 1500) is the LLC+payload
    length, so the frame end is decidable without knowing the protocol."""
    from pynet.headers import build_llc_snap
    snap = build_llc_snap(0x8809, b"L" * 10)  # 8 SNAP + 10 payload = 18
    frame = EthernetFrame(ethertype=18, payload=snap).pack()
    assert len(frame) == 32
    assert MockFirewall._frame_length(frame) == len(frame)

def test_frame_length_mac_control_pause():
    from pynet.headers import build_pause_frame
    frame = build_pause_frame(0x0050)
    assert len(frame) == 18  # 14 + 2 opcode + 2 quantum
    assert MockFirewall._frame_length(frame) == len(frame)

def test_frame_length_unframeable_ethertype():
    """Variable-length protocols (MPLS here) carry no in-frame length."""
    frame = EthernetFrame(ethertype=0x8847, payload=b"\x00" * 8).pack()
    with pytest.raises(FrameError, match="cannot frame ethertype"):
        MockFirewall._frame_length(frame)
