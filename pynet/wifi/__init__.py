"""Wi-Fi mock toolkit: 802.11 frames, WPA2 crypto, handshake, AP/STA roles.

The subpackage speaks raw 802.11 frames over a pluggable air-link
:class:`~pynet.wifi.transport.Transport` (UNIX path, kernel TCP, or a
pre-connected socket): :class:`pynet.wifi.ap.MockAP` and
:class:`pynet.wifi.client.MockSTA` run WPA2-PSK-CCMP or open BSSes,
bridge decrypted Ethernet to a wired :class:`pynet.wifi.uplink.Uplink`
(TAP fd or socket pair), and sustain >= 10 Mbps in-process.  The wire
protocol for guest drivers is specified in
``docs/wifi-mock-protocol.md``.
"""
from ..errors import (
    ConfigError,
    CryptoError,
    FrameError,
    HandshakeError,
    PyNetError,
    StateError,
    TransportError,
)
from . import (
    ap,
    client,
    config,
    crypto,
    frames,
    handshake,
    keys,
    role,
    transport,
    uplink,
)
from .config import APConfig, STAConfig
from .role import ConnectionClosed
from .transport import TcpTransport, Transport, UnixPathTransport

__all__ = [
    'ap',
    'client',
    'config',
    'crypto',
    'frames',
    'handshake',
    'keys',
    'role',
    'transport',
    'uplink',
    'APConfig',
    'ConfigError',
    'ConnectionClosed',
    'CryptoError',
    'FrameError',
    'HandshakeError',
    'PyNetError',
    'STAConfig',
    'StateError',
    'TcpTransport',
    'Transport',
    'TransportError',
    'UnixPathTransport',
]
