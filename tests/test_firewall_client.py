"""FirewallClient guarantees: exact writes, exact reads, loud failures.

A misbehaving firewall (truncated verdict, half echo, silence) must surface
as a specific exception -- the client may never return a short or partial
exchange as if it were valid.
"""
import os
import socket
import threading
import uuid

import pytest

from pynet.firewall_client import FirewallClient
from pynet.headers import EthernetFrame


@pytest.fixture
def socket_path():
    path = f"/tmp/fw_cli_{os.getpid()}_{uuid.uuid4().hex[:8]}.sock"
    yield path
    if os.path.exists(path):
        try:
            os.unlink(path)
        except OSError:
            pass


def _listen(path):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.bind(path)
    s.listen(1)
    return s


def _frame(payload_len):
    return EthernetFrame(ethertype=0x0800, payload=bytes(payload_len)).pack()


def _recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        assert chunk, "unexpected EOF on the test-side socket"
        buf += chunk
    return bytes(buf)


def _send_in_thread(cli, frame, box):
    """Run one send_packet() off-thread so the test can stage the reply."""
    try:
        box.append(cli.send_packet(frame))
    except BaseException as exc:
        box.append(exc)


def test_connect_failure_leaves_no_socket():
    cli = FirewallClient(socket_path="/tmp/pynet_absent_socket_for_test.sock",
                         timeout=0.5)
    with pytest.raises(FileNotFoundError):
        cli.connect()
    assert cli.sock is None, "failed connect must not leave a half-open socket"
    cli.close()  # closing a never-connected client must be safe


def test_short_response_is_loud(socket_path):
    """A bare verdict byte with no echoed packet must fail, never pass silently."""
    listener = _listen(socket_path)
    cli = FirewallClient(socket_path=socket_path, timeout=2.0)
    frame = _frame(40)
    box = []
    try:
        cli.connect()
        t = threading.Thread(target=_send_in_thread, args=(cli, frame, box),
                             daemon=True)
        t.start()
        conn, _ = listener.accept()
        assert _recv_exact(conn, len(frame)) == frame  # request arrived intact
        conn.sendall(b"\x01")                          # verdict only, then EOF
        conn.close()
        t.join(timeout=5.0)
        assert len(box) == 1
        assert isinstance(box[0], ConnectionError)
        assert "mid-response" in str(box[0])
    finally:
        listener.close()
        cli.close()


def test_truncated_echo_then_close_is_loud(socket_path):
    """Half an echoed packet followed by EOF must fail, never return partial data."""
    listener = _listen(socket_path)
    cli = FirewallClient(socket_path=socket_path, timeout=2.0)
    frame = _frame(300)
    box = []
    try:
        cli.connect()
        t = threading.Thread(target=_send_in_thread, args=(cli, frame, box),
                             daemon=True)
        t.start()
        conn, _ = listener.accept()
        assert _recv_exact(conn, len(frame)) == frame
        conn.sendall(b"\x01" + b"E" * 50)  # verdict + half the echo, then EOF
        conn.close()
        t.join(timeout=5.0)
        assert len(box) == 1
        assert isinstance(box[0], ConnectionError)
        assert "mid-response" in str(box[0])
    finally:
        listener.close()
        cli.close()


def test_silent_firewall_times_out(socket_path):
    """A firewall that accepts and never answers must time out, loudly."""
    listener = _listen(socket_path)
    cli = FirewallClient(socket_path=socket_path, timeout=0.3)
    frame = _frame(40)
    box = []
    try:
        cli.connect()
        t = threading.Thread(target=_send_in_thread, args=(cli, frame, box),
                             daemon=True)
        t.start()
        conn, _ = listener.accept()
        assert _recv_exact(conn, len(frame)) == frame
        # No reply: the client's own timeout must fire and surface.
        t.join(timeout=5.0)
        assert len(box) == 1
        assert isinstance(box[0], TimeoutError)
        assert "timed out" in str(box[0])
        conn.close()
    finally:
        listener.close()
        cli.close()
