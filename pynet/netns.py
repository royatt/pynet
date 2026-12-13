"""Rootless network namespace and TAP interface management."""
import array
import os
import select
import socket
import struct
import subprocess
import sys
from typing import Optional, Sequence, Tuple

from .errors import StateError

_CHILD_SCRIPT = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), '_endpoint_child.py')

# Generous bound for namespace setup + ip-tool configuration. A healthy child
# finishes in well under a second, so this only fires on a genuinely stuck
# setup (e.g. a hung `ip` command) instead of hanging CI forever.
_SETUP_TIMEOUT = 15.0

# Replicates the pre-TAP half of _endpoint_child._run exactly: the uid/gid
# are read before unshare (after it they read as the overflow uid), then the
# setgroups/uid_map/gid_map writes and the /dev/net/tun open that `ip
# tuntap add` needs.
_USERNS_PROBE_SCRIPT = """
import ctypes, os, sys
uid, gid = os.getuid(), os.getgid()
libc = ctypes.CDLL(None)
if libc.unshare(0x10000000 | 0x40000000) != 0:
    sys.exit(1)
try:
    with open('/proc/self/setgroups', 'w') as f:
        f.write('deny')
    with open('/proc/self/uid_map', 'w') as f:
        f.write('0 %d 1' % uid)
    with open('/proc/self/gid_map', 'w') as f:
        f.write('0 %d 1' % gid)
    os.close(os.open('/dev/net/tun', os.O_RDWR))
except OSError:
    sys.exit(1)
sys.exit(0)
"""

_userns_probe_result: Optional[bool] = None


def userns_setup_available() -> bool:
    """
    True when this host can run the rootless endpoint child's setup.

    A bare unshare() success is not enough: some environments (e.g.
    GitHub's Ubuntu 24.04+ runners with the AppArmor unprivileged-userns
    policy) let unshare(CLONE_NEWUSER) succeed but reject the subsequent
    setgroups/uid_map/gid_map writes with EPERM. The probe exercises the
    real sequence in a throwaway interpreter and caches the result.
    """
    global _userns_probe_result
    if _userns_probe_result is None:
        proc = subprocess.run([sys.executable, '-c', _USERNS_PROBE_SCRIPT],
                              stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL)
        _userns_probe_result = proc.returncode == 0
    return _userns_probe_result


def _recv_fd(sock: socket.socket, timeout: float) -> int:
    """Receive an open file descriptor over a UNIX domain socket, bounded by timeout."""
    sock.settimeout(timeout)
    try:
        _msg, ancdata, _flags, _addr = sock.recvmsg(
            1, socket.CMSG_LEN(struct.calcsize('i')))
    except socket.timeout:
        raise TimeoutError(
            f"child did not hand over the TAP fd within {timeout}s") from None
    finally:
        sock.settimeout(None)

    for cmsg_level, cmsg_type, cmsg_data in ancdata:
        if cmsg_level == socket.SOL_SOCKET and cmsg_type == socket.SCM_RIGHTS:
            fds = array.array('i')
            fd_len = struct.calcsize('i')
            fds.frombytes(cmsg_data[:len(cmsg_data) - (len(cmsg_data) % fd_len)])
            if fds:
                return fds[0]
    raise StateError("child closed the control socket during setup")


def child_stderr_tail(proc: subprocess.Popen) -> str:
    """
    Best-effort, never-blocking read of whatever a child wrote to stderr.

    Safe whether the child exited or is still running: select() guards the
    read, so nothing here can block a hung or dead child.
    """
    if proc is None or proc.stderr is None:
        return ""
    try:
        if select.select([proc.stderr], [], [], 0.0)[0]:
            return os.read(proc.stderr.fileno(), 65536).decode(errors="replace").strip()
    except Exception:
        pass
    return ""


def terminate_child(proc: subprocess.Popen) -> None:
    """Kill a child, reap it, and close its captured stderr. Idempotent."""
    try:
        proc.kill()
    except Exception:
        pass
    try:
        proc.wait(timeout=5.0)
    except Exception:
        pass
    if proc.stderr is not None:
        try:
            proc.stderr.close()
        except Exception:
            pass


def child_exec(ctl: socket.socket, argv: Sequence[str]) -> None:
    """
    Tell a spawned child to replace its process image with ``argv``.

    The child interprets this after handing over the TAP fd: protocol
    byte ``X``, a 4-byte little-endian length, then a NUL-joined argv
    (see :mod:`pynet._endpoint_child`).  Use it to run an external
    binary inside the namespace -- the child's exit status then becomes
    that binary's.
    """
    if not argv:
        raise ValueError("argv must not be empty")
    for arg in argv:
        if "\0" in arg:
            raise ValueError("argv elements must not contain NUL")
    blob = b"\0".join(arg.encode() for arg in argv)
    ctl.sendall(b"X" + struct.pack("<I", len(blob)) + blob)


_Endpoint = Tuple[subprocess.Popen, socket.socket, socket.socket, int]


def spawn_rootless_endpoint(name: str,
                            ip: str,
                            mac: str,
                            peer_ip: str,
                            peer_mac: str,
                            timeout: float = _SETUP_TIMEOUT) -> _Endpoint:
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

    The child's stderr is captured on the Popen; read it via
    :func:`child_stderr_tail` for diagnostics, and release it with
    :func:`terminate_child`.
    """
    p_ctl, c_ctl = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    p_data, c_data = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)

    argv = [
        sys.executable, _CHILD_SCRIPT,
        name, ip, mac, peer_ip, peer_mac,
        str(c_ctl.fileno()), str(c_data.fileno()),
    ]
    try:
        proc = subprocess.Popen(argv, pass_fds=(c_ctl.fileno(), c_data.fileno()),
                                stderr=subprocess.PIPE)
    except BaseException:
        for s in (p_ctl, c_ctl, p_data, c_data):
            s.close()
        raise

    # Parent keeps only its own ends of the socketpairs
    c_ctl.close()
    c_data.close()

    try:
        tap_fd = _recv_fd(p_ctl, timeout)
    except BaseException:
        # Child died or hung during setup: capture any error it wrote, kill it,
        # and release everything we allocated.
        detail = child_stderr_tail(proc)
        terminate_child(proc)
        p_ctl.close()
        p_data.close()
        if detail:
            raise StateError(
                f"endpoint setup failed (child stderr): {detail}") from None
        raise

    return proc, p_ctl, p_data, tap_fd
