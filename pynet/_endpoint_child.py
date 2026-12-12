"""
Standalone endpoint child process.

Exec'd by :mod:`pynet.netns` as a *fresh* single-threaded interpreter (via
subprocess/exec, never via os.fork() from a possibly multi-threaded parent).
Forking a multi-threaded process can deadlock the child on locks held by
other threads at fork time -- which is exactly what the DeprecationWarning
emitted by os.fork() on Python >= 3.12 is about.

The child sets up an unprivileged user+network namespace with a TAP
interface, passes the TAP file descriptor back to the parent over the
control socket, then runs the client or server endpoint protocol.  Or,
on command ``X``, replaces its process image with an argv supplied by
the parent (netns.child_exec), e.g. to run iperf3 inside the namespace.

Usage (all arguments provided by the parent):
    python _endpoint_child.py <name> <ip> <mac> <peer_ip> <peer_mac> \
        <ctl_fd> <data_fd>

The two file descriptors are inherited socketpair endpoints (passed via
subprocess pass_fds) carrying, respectively, the control protocol
('S'/'C' commands and the TAP fd handoff) and the bulk packet data.

Stdlib-only on purpose: this script must run without the pynet package
being importable.
"""
import array
import ctypes
import fcntl
import os
import select
import socket
import struct
import subprocess
import sys
from typing import List

TUNSETIFF = 0x400454ca
IFF_TAP = 0x0002
IFF_NO_PI = 0x1000

CLONE_NEWUSER = 0x10000000
CLONE_NEWNET = 0x40000000


def _send_fd(sock: socket.socket, fd: int) -> None:
    """Send an open file descriptor over a UNIX domain socket."""
    sock.sendmsg([b'F'],
                 [(socket.SOL_SOCKET, socket.SCM_RIGHTS,
                   array.array('i', [fd]))])


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    """
    Read exactly n bytes from the control stream.

    A stream socket may split writes across recv() calls arbitrarily, so
    fixed-size reads must loop to their exact length or parsing breaks.
    """
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("control socket closed by parent")
        buf += chunk
    return bytes(buf)


def _run(name: str, ip: str, mac: str, peer_ip: str, peer_mac: str,
         ctl: socket.socket, data: socket.socket) -> None:
    """Namespace/TAP setup followed by the client/server endpoint protocol."""
    uid, gid = os.getuid(), os.getgid()

    libc = ctypes.CDLL(None)
    if libc.unshare(CLONE_NEWUSER | CLONE_NEWNET) != 0:
        raise RuntimeError("unshare(CLONE_NEWUSER | CLONE_NEWNET) failed")

    # Map UID/GID to 0 inside child user namespace
    with open('/proc/self/setgroups', 'w') as f:
        f.write('deny')
    with open('/proc/self/uid_map', 'w') as f:
        f.write(f'0 {uid} 1')
    with open('/proc/self/gid_map', 'w') as f:
        f.write(f'0 {gid} 1')

    # Bring up loopback
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True, capture_output=True)

    # Create and configure TAP interface
    subprocess.run(['ip', 'tuntap', 'add', 'mode', 'tap', name],
                   check=True, capture_output=True)
    subprocess.run(['ip', 'link', 'set', name, 'address', mac],
                   check=True, capture_output=True)
    subprocess.run(['ip', 'link', 'set', name, 'up'], check=True, capture_output=True)
    subprocess.run(['ip', 'addr', 'add', f'{ip}/24', 'dev', name],
                   check=True, capture_output=True)
    subprocess.run(['ip', 'neigh', 'add', peer_ip, 'lladdr', peer_mac,
                    'dev', name, 'nud', 'permanent'],
                   check=True, capture_output=True)

    # Open TAP device descriptor
    tun = os.open('/dev/net/tun', os.O_RDWR)
    ifr = struct.pack('16sH', name.encode(), IFF_TAP | IFF_NO_PI)
    fcntl.ioctl(tun, TUNSETIFF, ifr)

    # Pass TAP fd to parent
    _send_fd(ctl, tun)
    os.close(tun)

    # Wait for instruction from parent: 'S' (server), 'C' (client),
    # 'X' (exec argv), or anything else (exit).
    cmd = _recv_exact(ctl, 1)
    if cmd == b'S':
        # Run Server socket on ip:port
        port_bytes = _recv_exact(ctl, 2)
        port = struct.unpack('!H', port_bytes)[0]
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((ip, port))
        srv.listen(1)
        ctl.sendall(b'R')  # Ready: listening; the client may connect now

        conn, _ = srv.accept()
        # Bidirectional bridge between data channel and conn
        while True:
            r, _, _ = select.select([data, conn], [], [])
            if data in r:
                d = data.recv(65536)
                if not d:
                    break
                conn.sendall(d)
            if conn in r:
                d = conn.recv(65536)
                if not d:
                    break
                data.sendall(d)
        conn.close()
        srv.close()

    elif cmd == b'C':
        # Run Client socket connecting to peer_ip:port
        port_bytes = _recv_exact(ctl, 2)
        port = struct.unpack('!H', port_bytes)[0]
        cli = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        cli.connect((peer_ip, port))
        ctl.sendall(b'R')  # Ready: only signal once the session actually exists

        while True:
            r, _, _ = select.select([data, cli], [], [])
            if data in r:
                d = data.recv(65536)
                if not d:
                    break
                cli.sendall(d)
            if cli in r:
                d = cli.recv(65536)
                if not d:
                    break
                data.sendall(d)
        cli.close()

    elif cmd == b'X':
        # Exec mode: 4-byte little-endian length, then a NUL-joined
        # argv.  Replace this process image; the binary's exit status
        # becomes the child's.  Any inherited fds (the data channel,
        # stderr pipe) survive the exec and are ignored.
        (blob_len,) = struct.unpack('<I', _recv_exact(ctl, 4))
        blob = _recv_exact(ctl, blob_len)
        argv = [a.decode() for a in blob.split(b'\0') if a]
        os.execv(argv[0], argv)


def main(argv: List[str]) -> None:
    name, ip, mac, peer_ip, peer_mac = argv[1:6]
    ctl = socket.socket(fileno=int(argv[6]))
    data = socket.socket(fileno=int(argv[7]))

    status = 0
    try:
        _run(name, ip, mac, peer_ip, peer_mac, ctl, data)
    except Exception as e:
        sys.stderr.write(f"Endpoint child error: {e}\n")
        sys.stderr.flush()
        status = 1
    finally:
        ctl.close()
        data.close()
    os._exit(status)


if __name__ == '__main__':
    main(sys.argv)
