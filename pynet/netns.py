"""Rootless network namespace and TAP interface management."""
import os
import sys
import socket
import struct
import array
import subprocess
from typing import Tuple

_CHILD_SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), '_endpoint_child.py')

def _recv_fd(sock: socket.socket) -> int:
    """Receive an open file descriptor over a UNIX domain socket."""
    fds = array.array('i')
    msg, ancdata, flags, addr = sock.recvmsg(1, socket.CMSG_LEN(struct.calcsize('i')))
    for cmsg_level, cmsg_type, cmsg_data in ancdata:
        if cmsg_level == socket.SOL_SOCKET and cmsg_type == socket.SCM_RIGHTS:
            fds.frombytes(cmsg_data[:len(cmsg_data) - (len(cmsg_data) % struct.calcsize('i'))])
    if not fds:
        raise RuntimeError("Failed to receive file descriptor")
    return fds[0]

def spawn_rootless_endpoint(name: str,
                            ip: str,
                            mac: str,
                            peer_ip: str,
                            peer_mac: str) -> Tuple[subprocess.Popen, socket.socket, socket.socket, int]:
    """
    Spawns an unprivileged child process in its own user and network namespace.
    Configures a TAP interface with the given IP/MAC, static ARP entry for peer,
    and returns (process, control_socket, data_socket, tap_fd).

    The child is exec'd as a *fresh* single-threaded interpreter instead of
    being forked from this process: forking a multi-threaded process can
    deadlock the child on locks held by other threads at fork time, which is
    exactly what the DeprecationWarning emitted by os.fork() on Python
    >= 3.12 warns about. The control/data socketpair endpoints are inherited
    across the exec via subprocess pass_fds.
    """
    p_ctl, c_ctl = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    p_data, c_data = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)

    argv = [
        sys.executable, _CHILD_SCRIPT,
        name, ip, mac, peer_ip, peer_mac,
        str(c_ctl.fileno()), str(c_data.fileno()),
    ]
    try:
        proc = subprocess.Popen(argv, pass_fds=(c_ctl.fileno(), c_data.fileno()))
    except BaseException:
        for s in (p_ctl, c_ctl, p_data, c_data):
            s.close()
        raise

    # Parent keeps only its own ends of the socketpairs
    c_ctl.close()
    c_data.close()

    try:
        tap_fd = _recv_fd(p_ctl)
    except BaseException:
        # Child died during setup: reap it and don't leak anything.
        try:
            proc.kill()
        except Exception:
            pass
        try:
            proc.wait(timeout=5.0)
        except Exception:
            pass
        p_ctl.close()
        p_data.close()
        raise

    return proc, p_ctl, p_data, tap_fd