import os
import time
import uuid
import pytest
from pynet import (
    MockFirewall,
    FirewallBridge,
    HeaderPipeline,
    VlanTag,
    PPPoEHeader,
    EtherIPHeader,
)

@pytest.fixture
def socket_path():
    path = f"/tmp/fw_session_{os.getpid()}_{uuid.uuid4().hex[:8]}.sock"
    yield path
    if os.path.exists(path):
        try:
            os.unlink(path)
        except OSError:
            pass

def test_plain_tcp_session_hundreds_of_packets(socket_path):
    """Test streaming a full bulk TCP session with >100 packets."""
    with MockFirewall(socket_path=socket_path):
        time.sleep(0.05)
        with FirewallBridge(firewall_socket_path=socket_path) as bridge:
            time.sleep(0.1)
            cli, srv = bridge.start_session(port=9001)

            # Send 128 KB of data from client to server (generates ~90 TCP segments)
            payload = b"X" * (128 * 1024)
            cli.sendall(payload)

            received = b""
            while len(received) < len(payload):
                chunk = srv.recv(65536)
                if not chunk:
                    break
                received += chunk

            assert len(received) == len(payload)
            assert received == payload

            # Send bidirectional response (128 KB from server to client)
            resp_payload = b"Y" * (128 * 1024)
            srv.sendall(resp_payload)

            resp_received = b""
            while len(resp_received) < len(resp_payload):
                chunk = cli.recv(65536)
                if not chunk:
                    break
                resp_received += chunk

            assert len(resp_received) == len(resp_payload)
            assert resp_received == resp_payload

            # Verify packet stats: over 100 real TCP packets flowed through /tmp/firewall
            assert bridge.stats.total_packets > 100
            assert bridge.stats.valid_packets > 100
            assert bridge.stats.dropped_packets == 0

def test_vlan_tagged_tcp_session(socket_path):
    """Test streaming a full TCP session encapsulated in 802.1Q VLAN tag."""
    with MockFirewall(socket_path=socket_path):
        time.sleep(0.05)
        pipeline = HeaderPipeline(vlan_tags=[VlanTag(vid=200, pcp=3)])
        with FirewallBridge(firewall_socket_path=socket_path, pipeline=pipeline) as bridge:
            time.sleep(0.1)
            cli, srv = bridge.start_session(port=9002)

            payload = b"VLAN_PAYLOAD_TEST_" * 2000  # ~36 KB
            cli.sendall(payload)

            received = b""
            while len(received) < len(payload):
                chunk = srv.recv(4096)
                if not chunk:
                    break
                received += chunk

            assert received == payload

            # Reverse response
            srv.sendall(b"VLAN_ACK_RESPONSE")
            ack = cli.recv(1024)
            assert ack == b"VLAN_ACK_RESPONSE"

            assert bridge.stats.total_packets > 25
            assert bridge.stats.dropped_packets == 0

def test_pppoe_tagged_tcp_session(socket_path):
    """Test streaming a full TCP session encapsulated in PPPoE + PPP."""
    with MockFirewall(socket_path=socket_path):
        time.sleep(0.05)
        pipeline = HeaderPipeline(pppoe=PPPoEHeader(session_id=0x4321))
        with FirewallBridge(firewall_socket_path=socket_path, pipeline=pipeline) as bridge:
            time.sleep(0.1)
            cli, srv = bridge.start_session(port=9003)

            payload = b"PPPOE_DATA_STREAM_" * 1500
            cli.sendall(payload)

            received = b""
            while len(received) < len(payload):
                chunk = srv.recv(4096)
                if not chunk:
                    break
                received += chunk

            assert received == payload
            srv.sendall(b"PPPOE_ACK")
            assert cli.recv(1024) == b"PPPOE_ACK"

            assert bridge.stats.total_packets > 20
            assert bridge.stats.dropped_packets == 0

def test_etherip_tunneled_tcp_session(socket_path):
    """Test streaming a full TCP session encapsulated in EtherIP (RFC 3378)."""
    with MockFirewall(socket_path=socket_path):
        time.sleep(0.05)
        pipeline = HeaderPipeline(etherip=EtherIPHeader(src_ip="192.168.1.1", dst_ip="192.168.1.2"))
        with FirewallBridge(firewall_socket_path=socket_path, pipeline=pipeline) as bridge:
            time.sleep(0.1)
            cli, srv = bridge.start_session(port=9004)

            payload = b"ETHERIP_TUNNEL_DATA_" * 1500
            cli.sendall(payload)

            received = b""
            while len(received) < len(payload):
                chunk = srv.recv(4096)
                if not chunk:
                    break
                received += chunk

            assert received == payload
            srv.sendall(b"ETHERIP_ACK")
            assert cli.recv(1024) == b"ETHERIP_ACK"

            assert bridge.stats.total_packets > 20
            assert bridge.stats.dropped_packets == 0
