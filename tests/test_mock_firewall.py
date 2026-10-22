import os
import time
import uuid
import pytest
from pynet.mock_firewall import MockFirewall
from pynet.firewall_client import FirewallClient
from pynet.headers import EthernetFrame, VlanTag, apply_vlan_tags

@pytest.fixture
def socket_path():
    path = f"/tmp/fw_mock_{os.getpid()}_{uuid.uuid4().hex[:8]}.sock"
    yield path
    if os.path.exists(path):
        try:
            os.unlink(path)
        except OSError:
            pass

def test_syn_valid_and_nonsyn_invalid(socket_path):
    with MockFirewall(socket_path=socket_path):
        time.sleep(0.05)
        with FirewallClient(socket_path=socket_path) as cli:
            # 1. Non-SYN packet first in session (e.g. ACK flag = 0x10)
            ip_hdr = b"\x45\x00\x00\x28\x00\x01\x00\x00\x40\x06\x00\x00\x0a\x00\x00\x01\x0a\x00\x00\x02"
            tcp_ack = b"\x13\x88\x00\x50\x00\x00\x00\x01\x00\x00\x00\x01\x50\x10\x20\x00\x00\x00\x00\x00"
            frame_ack = EthernetFrame(ethertype=0x0800, payload=ip_hdr + tcp_ack).pack()

            valid, echoed = cli.send_packet(frame_ack)
            assert not valid, "Non-SYN packet in new session should be invalid (0x00)"
            assert echoed == frame_ack

            # 2. SYN packet (flags = 0x02) for a new session (src port 6000)
            tcp_syn = b"\x17\x70\x00\x50\x00\x00\x00\x01\x00\x00\x00\x00\x50\x02\x20\x00\x00\x00\x00\x00"
            frame_syn = EthernetFrame(ethertype=0x0800, payload=ip_hdr + tcp_syn).pack()

            valid, echoed = cli.send_packet(frame_syn)
            assert valid, "SYN packet in new session should be valid (0x01)"
            assert echoed == frame_syn

            # 3. Subsequent packet in tracked session (reverse: 10.0.0.2:80 -> 10.0.0.1:6000)
            ip_hdr_rev = b"\x45\x00\x00\x28\x00\x01\x00\x00\x40\x06\x00\x00\x0a\x00\x00\x02\x0a\x00\x00\x01"
            tcp_syn_ack = b"\x00\x50\x17\x70\x00\x00\x00\x02\x00\x00\x00\x02\x50\x12\x20\x00\x00\x00\x00\x00"
            frame_syn_ack = EthernetFrame(ethertype=0x0800, payload=ip_hdr_rev + tcp_syn_ack).pack()
            valid, echoed = cli.send_packet(frame_syn_ack)
            assert valid, "Established session packet should be valid (0x01)"

def test_vlan_tagged_packet_in_mock_firewall(socket_path):
    with MockFirewall(socket_path=socket_path):
        time.sleep(0.05)
        with FirewallClient(socket_path=socket_path) as cli:
            ip_hdr = b"\x45\x00\x00\x28\x00\x01\x00\x00\x40\x06\x00\x00\x0a\x00\x00\x01\x0a\x00\x00\x02"
            tcp_syn = b"\x20\x00\x00\x50\x00\x00\x00\x01\x00\x00\x00\x00\x50\x02\x20\x00\x00\x00\x00\x00"
            frame = EthernetFrame(ethertype=0x0800, payload=ip_hdr + tcp_syn).pack()
            vlan_frame = apply_vlan_tags(frame, [VlanTag(vid=100)])

            valid, echoed = cli.send_packet(vlan_frame)
            assert valid, "VLAN-tagged SYN packet should be parsed and valid"
            assert echoed == vlan_frame
