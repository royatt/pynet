"""Rootless network namespace and TAP interface management."""
import os
import sys
import socket
import struct
import fcntl
import ctypes
import array
import subprocess
from typing import Tuple

TUNSETIFF = 0x400454ca
IFF_TAP = 0x0002
IFF_NO_PI = 0x1000

CLONE_NEWUSER = 0x10000000
CLONE_NEWNET  = 0x40000000

def _send_fd(sock: socket.socket, fd: int):
    """Send an open file descriptor over a UNIX domain socket."""
    sock.sendmsg([b'F'], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array('i', [fd]))])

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
                            peer_mac: str) -> Tuple[int, socket.socket, socket.socket, int]:
    """
    Spawns an unprivileged child process in its own user and network namespace.
    Configures a TAP interface with the given IP/MAC, static ARP entry for peer,
    and returns (pid, control_socket, data_socket, tap_fd).
    """
    p_ctl, c_ctl = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    p_data, c_data = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)

    uid, gid = os.getuid(), os.getgid()
    pid = os.fork()

    if pid == 0:
        # Child process in unshared namespace
        p_ctl.close()
        p_data.close()

        try:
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
            subprocess.run(['ip', 'tuntap', 'add', 'mode', 'tap', name], check=True, capture_output=True)
            subprocess.run(['ip', 'link', 'set', name, 'address', mac], check=True, capture_output=True)
            subprocess.run(['ip', 'link', 'set', name, 'up'], check=True, capture_output=True)
            subprocess.run(['ip', 'addr', 'add', f'{ip}/24', 'dev', name], check=True, capture_output=True)
            subprocess.run(['ip', 'neigh', 'add', peer_ip, 'lladdr', peer_mac, 'dev', name, 'nud', 'permanent'],
                           check=True, capture_output=True)

            # Open TAP device descriptor
            tun = os.open('/dev/net/tun', os.O_RDWR)
            ifr = struct.pack('16sH', name.encode(), IFF_TAP | IFF_NO_PI)
            fcntl.ioctl(tun, TUNSETIFF, ifr)

            # Pass TAP fd to parent
            _send_fd(c_ctl, tun)
            os.close(tun)

            # Wait for instruction from parent: 'S' (server), 'C' (client), or 'E' (exit)
            import select
            cmd = c_ctl.recv(1)
            if cmd == b'S':
                # Run Server socket on ip:port
                port_bytes = c_ctl.recv(2)
                port = struct.unpack('!H', port_bytes)[0]
                srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                srv.bind((ip, port))
                srv.listen(1)
                c_ctl.sendall(b'R')  # Ready

                conn, _ = srv.accept()
                # Bidirectional bridge between c_data and conn
                while True:
                    r, _, _ = select.select([c_data, conn], [], [])
                    if c_data in r:
                        d = c_data.recv(65536)
                        if not d:
                            break
                        conn.sendall(d)
                    if conn in r:
                        d = conn.recv(65536)
                        if not d:
                            break
                        c_data.sendall(d)
                conn.close()
                srv.close()

            elif cmd == b'C':
                # Run Client socket connecting to peer_ip:port
                port_bytes = c_ctl.recv(2)
                port = struct.unpack('!H', port_bytes)[0]
                c_ctl.sendall(b'R')  # Ready
                cli = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                cli.connect((peer_ip, port))

                while True:
                    r, _, _ = select.select([c_data, cli], [], [])
                    if c_data in r:
                        d = c_data.recv(65536)
                        if not d:
                            break
                        cli.sendall(d)
                    if cli in r:
                        d = cli.recv(65536)
                        if not d:
                            break
                        c_data.sendall(d)
                cli.close()

        except Exception as e:
            sys.stderr.write(f"Endpoint child error: {e}\n")
        finally:
            c_ctl.close()
            c_data.close()
            os._exit(0)

    else:
        # Parent process
        c_ctl.close()
        c_data.close()
        tap_fd = _recv_fd(p_ctl)
        return pid, p_ctl, p_data, tap_fd
