"""iperf-in-netns child: pynet endpoint setup, then exec iperf3.

Variant of :mod:`pynet._endpoint_child`: identical unprivileged
user+net namespace / TAP setup and fd handoff to the parent, then
waits for a go byte (``b'I'``) on the control socket and execs iperf3
inside the namespace.  The role comes from the interface name: a
``srv*`` name runs the one-off server, anything else runs the client
against ``peer_ip``.

Stdlib-only on purpose, like the stock endpoint child: this script
must run without the pynet package being importable.  The iperf3
binary is resolved as ``$PYNET_IPERF3``, then ``$PATH``, then the
vendored static build next to this file (``tests/data/iperf3``).

Usage (all arguments provided by the parent, mirroring the stock child):
    python iperf_child.py <name> <ip> <mac> <peer_ip> <peer_mac> \
        <ctl_fd> <data_fd>
"""
import array
import ctypes
import fcntl
import os
import shutil
import socket
import struct
import subprocess
import sys

TUNSETIFF = 0x400454ca
IFF_TAP = 0x0002
IFF_NO_PI = 0x1000

CLONE_NEWUSER = 0x10000000
CLONE_NEWNET = 0x40000000


def _find_iperf3():
    """Resolve the iperf3 binary: env override, PATH, then vendored."""
    env = os.environ.get("PYNET_IPERF3")
    if env:
        return env
    path = shutil.which("iperf3")
    if path:
        return path
    vendored = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                            "data", "iperf3")
    if os.access(vendored, os.X_OK):
        return vendored
    raise SystemExit("no iperf3 binary found (set PYNET_IPERF3)")


def main():
    name, ip, mac, peer_ip, peer_mac = sys.argv[1:6]
    ctl = socket.socket(fileno=int(sys.argv[6]))
    # argv[7] is the unused data channel: pass_fds made it inheritable,
    # so it survives the exec below and iperf3 simply ignores it.

    uid, gid = os.getuid(), os.getgid()
    libc = ctypes.CDLL(None)
    if libc.unshare(CLONE_NEWUSER | CLONE_NEWNET) != 0:
        raise RuntimeError("unshare failed")
    with open('/proc/self/setgroups', 'w') as f:
        f.write('deny')
    with open('/proc/self/uid_map', 'w') as f:
        f.write(f'0 {uid} 1')
    with open('/proc/self/gid_map', 'w') as f:
        f.write(f'0 {gid} 1')

    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True,
                   capture_output=True)
    subprocess.run(['ip', 'tuntap', 'add', 'mode', 'tap', name], check=True,
                   capture_output=True)
    subprocess.run(['ip', 'link', 'set', name, 'address', mac], check=True,
                   capture_output=True)
    subprocess.run(['ip', 'link', 'set', name, 'up'], check=True,
                   capture_output=True)
    subprocess.run(['ip', 'addr', 'add', f'{ip}/24', 'dev', name], check=True,
                   capture_output=True)
    subprocess.run(['ip', 'neigh', 'add', peer_ip, 'lladdr', peer_mac,
                    'dev', name, 'nud', 'permanent'], check=True,
                   capture_output=True)

    tun = os.open('/dev/net/tun', os.O_RDWR)
    ifr = struct.pack('16sH', name.encode(), IFF_TAP | IFF_NO_PI)
    fcntl.ioctl(tun, TUNSETIFF, ifr)

    # Hand the TAP fd to the parent (it wires the mock AP/STA uplink),
    # then wait for the go signal before execing iperf3.
    ctl.sendmsg([b'F'],
                [(socket.SOL_SOCKET, socket.SCM_RIGHTS,
                  array.array('i', [tun]))])
    os.close(tun)

    if ctl.recv(1) != b'I':
        os._exit(0)
    iperf3 = _find_iperf3()
    if name.startswith('srv'):
        os.execv(iperf3, ['iperf3', '-s', '--one-off'])
    os.execv(iperf3, ['iperf3', '-c', peer_ip, '-t', '3'])


if __name__ == '__main__':
    main()
