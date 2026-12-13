"""Failure-path tests: a broken dependency must fail loudly and fast, never hang.

These lock in the robustness guarantees of the harness:
- a missing firewall socket fails start() immediately;
- a firewall that dies is noticed on the bridge's next operation, recorded
  in bridge.error, and torn down so session streams EOF instead of hanging;
- unframeable wire traffic is rejected by the mock with a recorded error;
- a mutator that raises takes the session down with diagnostics.

The fake firewall below stages deaths deterministically: the test decides
exactly when the firewall goes away relative to its own actions, so no
traffic-timing race can make these tests flaky.
"""
import os
import socket
import threading
import time
import uuid

import pytest

from pynet import FirewallBridge, HeaderPipeline, MockFirewall
from pynet.headers import EthernetFrame
from pynet.netns import userns_setup_available

# These sessions need the rootless endpoint children (user+net namespaces,
# TAP); skip the module whole on hosts where that setup is impossible
# instead of failing it.
pytestmark = pytest.mark.skipif(
    not userns_setup_available(),
    reason="rootless user+net namespace setup unavailable")

# Generous bound for events that must happen on a healthy failure path;
# actual failures land in ~0.2s. A regression that hangs is caught by the
# deadlines instead of blocking CI forever.
_FAIL_TIMEOUT = 10.0


@pytest.fixture
def socket_path():
    path = f"/tmp/fw_fail_{os.getpid()}_{uuid.uuid4().hex[:8]}.sock"
    yield path
    if os.path.exists(path):
        try:
            os.unlink(path)
        except OSError:
            pass


def _make_listener(socket_path):
    """Bind/listen synchronously so the path is live before the thread starts."""
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(socket_path)
    listener.listen(1)
    listener.settimeout(10.0)
    return listener


def _serve_firewall(listener, max_frames=None, die=None):
    """
    Minimal synchronous echo firewall used to stage failures.

    Answers frames valid+echo (reusing the mock's own framer) until either
    `max_frames` frames have been answered or `die` is set, then closes the
    connection. The bridge must treat that death as fatal on its next
    firewall operation.
    """
    conn = None
    buf = b""
    answered = 0
    try:
        conn, _ = listener.accept()
        conn.settimeout(0.1)
        while True:
            if die is not None and die.is_set():
                break
            if max_frames is not None and answered >= max_frames:
                break
            flen = MockFirewall._frame_length(buf)
            if flen >= 0:
                frame, buf = buf[:flen], buf[flen:]
                answered += 1
                conn.sendall(b"\x01" + frame)
            else:
                try:
                    chunk = conn.recv(65536)
                except socket.timeout:
                    continue
                if not chunk:
                    break
                buf += chunk
    except OSError:
        pass
    finally:
        if conn is not None:
            try:
                conn.close()
            except OSError:
                pass
        try:
            listener.close()
        except OSError:
            pass


def test_missing_firewall_fails_immediately():
    absent = f"/tmp/fw_fail_absent_{os.getpid()}_{uuid.uuid4().hex[:8]}.sock"
    start = time.monotonic()
    with pytest.raises(FileNotFoundError):
        with FirewallBridge(firewall_socket_path=absent):
            pytest.fail("bridge started against a missing firewall socket")
    assert time.monotonic() - start < 5.0


def test_firewall_death_during_handshake_fails_start_session(socket_path):
    """Firewall dies after one verdict: the session must never come up."""
    listener = _make_listener(socket_path)
    server = threading.Thread(
        target=_serve_firewall, args=(listener, 1, None), daemon=True)
    server.start()
    try:
        with FirewallBridge(firewall_socket_path=socket_path) as bridge:
            with pytest.raises(ConnectionError) as excinfo:
                bridge.start_session(port=9101)
            # Whichever kill path wins (EOF or ECONNRESET on the control
            # socket), the diagnostics must carry the child's exit status.
            assert "exit=" in str(excinfo.value)
            assert bridge.error is not None
    finally:
        server.join(timeout=_FAIL_TIMEOUT)


def test_firewall_death_mid_session_eofs_streams(socket_path):
    """Firewall dies while the session is live: streams must EOF, fast."""
    die = threading.Event()
    listener = _make_listener(socket_path)
    server = threading.Thread(
        target=_serve_firewall, args=(listener, None, die), daemon=True)
    server.start()
    try:
        with FirewallBridge(firewall_socket_path=socket_path) as bridge:
            cli, srv = bridge.start_session(port=9102)
            # The handshake is fully echoed and both streams are idle now,
            # so no firewall traffic can race the teardown staged below.
            die.set()
            server.join(timeout=5.0)
            try:
                cli.sendall(b"hello")
            except OSError:
                # The bridge may already have torn the endpoints down on
                # its own next operation -- same guarantee either way.
                pass
            srv.settimeout(_FAIL_TIMEOUT)
            try:
                got = srv.recv(4096)
            except socket.timeout:
                pytest.fail("session stream did not EOF after firewall death")
            except ConnectionError:
                got = b""
            assert got == b"", f"expected EOF after firewall death, got {got!r}"
            assert bridge.error is not None
    finally:
        die.set()
        server.join(timeout=_FAIL_TIMEOUT)


def test_unframeable_ethertype_is_rejected(socket_path):
    """Traffic the mock cannot frame must produce a recorded error, not a verdict."""
    with MockFirewall(socket_path=socket_path) as fw:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as raw:
            raw.settimeout(5.0)
            raw.connect(socket_path)
            frame = EthernetFrame(ethertype=0x9999, payload=b"\x00" * 20).pack()
            raw.sendall(frame)
            try:
                resp = raw.recv(4096)
            except socket.timeout:
                pytest.fail("mock kept the connection open after an unframeable frame")
            except ConnectionError:
                resp = b""
            assert resp == b"", f"expected connection close, got verdict {resp!r}"
    assert isinstance(fw.error, ValueError)
    assert "0x9999" in str(fw.error)


def test_exploding_mutator_fails_start_session(socket_path):
    def boom(pkt):
        raise RuntimeError("mutator exploded")

    with MockFirewall(socket_path=socket_path):
        with FirewallBridge(firewall_socket_path=socket_path,
                            pipeline=HeaderPipeline(mutator=boom)) as bridge:
            with pytest.raises(ConnectionError) as excinfo:
                bridge.start_session(port=9103)
            # Whichever kill path wins (EOF or ECONNRESET on the control
            # socket), the diagnostics must carry the child's exit status.
            assert "exit=" in str(excinfo.value)
            assert isinstance(bridge.error, RuntimeError)
            assert "mutator exploded" in str(bridge.error)
