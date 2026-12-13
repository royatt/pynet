import os
import socket
import time
import uuid

import pytest

from pynet import (
    EtherIPHeader,
    FirewallBridge,
    HeaderPipeline,
    MockFirewall,
    PPPoEHeader,
    VlanTag,
)
from pynet.netns import userns_setup_available

# These sessions need the rootless endpoint children (user+net namespaces,
# TAP); skip the module whole on hosts where that setup is impossible
# instead of failing it.
pytestmark = pytest.mark.skipif(
    not userns_setup_available(),
    reason="rootless user+net namespace setup unavailable")

# Generous bound for events that are guaranteed to happen (the kernel itself
# delivers the data). Every wait below is conditioned on the data actually
# arriving -- there are no fixed sleeps to race against -- and fails loudly
# with bridge diagnostics instead of hanging.
_SESSION_TIMEOUT = 15.0


@pytest.fixture
def socket_path():
    path = f"/tmp/fw_session_{os.getpid()}_{uuid.uuid4().hex[:8]}.sock"
    yield path
    if os.path.exists(path):
        try:
            os.unlink(path)
        except OSError:
            pass


def _recv_n(bridge, sock, n, timeout=_SESSION_TIMEOUT):
    """
    Block until exactly n bytes have been received from an endpoint stream.

    Each recv waits on the socket itself, so the test completes the moment the
    data arrives; a real timeout, a dead endpoint, or a failed bridge all raise
    immediately with diagnostics.
    """
    buf = bytearray()
    deadline = time.monotonic() + timeout
    while len(buf) < n:
        if bridge.error is not None:
            raise RuntimeError(
                f"bridge failed during session: {bridge.error!r}"
            ) from bridge.error
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError(f"session timed out after {len(buf)}/{n} bytes")
        sock.settimeout(remaining)
        try:
            chunk = sock.recv(65536)
        except socket.timeout:
            raise TimeoutError(
                f"session timed out after {len(buf)}/{n} bytes") from None
        except OSError as e:
            raise RuntimeError(
                f"endpoint stream failed after {len(buf)}/{n} bytes "
                f"(bridge error: {bridge.error!r})") from e
        if not chunk:
            raise RuntimeError(
                f"endpoint stream closed after {len(buf)}/{n} bytes "
                f"(bridge error: {bridge.error!r})")
        buf += chunk
    sock.settimeout(None)
    return bytes(buf)


def test_plain_tcp_session_hundreds_of_packets(socket_path):
    """Test streaming a full bulk TCP session with >100 packets."""
    with MockFirewall(socket_path=socket_path):
        with FirewallBridge(firewall_socket_path=socket_path) as bridge:
            cli, srv = bridge.start_session(port=9001)

            # Send 128 KB of data from client to server (generates ~90 TCP segments)
            payload = b"X" * (128 * 1024)
            cli.sendall(payload)

            received = _recv_n(bridge, srv, len(payload))
            assert received == payload

            # Send bidirectional response (128 KB from server to client)
            resp_payload = b"Y" * (128 * 1024)
            srv.sendall(resp_payload)

            resp_received = _recv_n(bridge, cli, len(resp_payload))
            assert resp_received == resp_payload

            # Verify packet stats: over 100 real TCP packets flowed through the firewall
            assert bridge.stats.total_packets > 100
            assert bridge.stats.valid_packets > 100
            assert bridge.stats.dropped_packets == 0


def test_vlan_tagged_tcp_session(socket_path):
    """Test streaming a full TCP session encapsulated in 802.1Q VLAN tag."""
    with MockFirewall(socket_path=socket_path):
        pipeline = HeaderPipeline(vlan_tags=[VlanTag(vid=200, pcp=3)])
        with FirewallBridge(firewall_socket_path=socket_path,
                            pipeline=pipeline) as bridge:
            cli, srv = bridge.start_session(port=9002)

            payload = b"VLAN_PAYLOAD_TEST_" * 2000  # ~36 KB
            cli.sendall(payload)

            received = _recv_n(bridge, srv, len(payload))
            assert received == payload

            # Reverse response
            srv.sendall(b"VLAN_ACK_RESPONSE")
            assert (_recv_n(bridge, cli, len(b"VLAN_ACK_RESPONSE"))
                    == b"VLAN_ACK_RESPONSE")

            assert bridge.stats.total_packets > 25
            assert bridge.stats.dropped_packets == 0


def test_pppoe_tagged_tcp_session(socket_path):
    """Test streaming a full TCP session encapsulated in PPPoE + PPP."""
    with MockFirewall(socket_path=socket_path):
        pipeline = HeaderPipeline(pppoe=PPPoEHeader(session_id=0x4321))
        with FirewallBridge(firewall_socket_path=socket_path,
                            pipeline=pipeline) as bridge:
            cli, srv = bridge.start_session(port=9003)

            payload = b"PPPOE_DATA_STREAM_" * 1500
            cli.sendall(payload)

            received = _recv_n(bridge, srv, len(payload))
            assert received == payload
            srv.sendall(b"PPPOE_ACK")
            assert _recv_n(bridge, cli, len(b"PPPOE_ACK")) == b"PPPOE_ACK"

            assert bridge.stats.total_packets > 20
            assert bridge.stats.dropped_packets == 0


def test_etherip_tunneled_tcp_session(socket_path):
    """Test streaming a full TCP session encapsulated in EtherIP (RFC 3378)."""
    with MockFirewall(socket_path=socket_path):
        pipeline = HeaderPipeline(
            etherip=EtherIPHeader(src_ip="192.168.1.1", dst_ip="192.168.1.2"))
        with FirewallBridge(firewall_socket_path=socket_path,
                            pipeline=pipeline) as bridge:
            cli, srv = bridge.start_session(port=9004)

            payload = b"ETHERIP_TUNNEL_DATA_" * 1500
            cli.sendall(payload)

            received = _recv_n(bridge, srv, len(payload))
            assert received == payload
            srv.sendall(b"ETHERIP_ACK")
            assert _recv_n(bridge, cli, len(b"ETHERIP_ACK")) == b"ETHERIP_ACK"

            assert bridge.stats.total_packets > 20
            assert bridge.stats.dropped_packets == 0
