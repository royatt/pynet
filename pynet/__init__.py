"""pynet: rootless full-session network testing harness + mock Wi-Fi toolkit."""
__version__ = "0.3.2"

from .bridge import BridgeStats, FirewallBridge
from .errors import (
    ConfigError,
    CryptoError,
    FrameError,
    HandshakeError,
    PyNetError,
    StateError,
    TransportError,
)
from .firewall_client import FirewallClient
from .headers import (
    EtherIPHeader,
    EthernetFrame,
    HeaderPipeline,
    PPPoEHeader,
    VlanTag,
)
from .hooks import HookRegistry
from .mock_firewall import MockFirewall

__all__ = [
    '__version__',
    'PyNetError',
    'FrameError',
    'CryptoError',
    'HandshakeError',
    'TransportError',
    'StateError',
    'ConfigError',
    'EthernetFrame',
    'VlanTag',
    'PPPoEHeader',
    'EtherIPHeader',
    'HeaderPipeline',
    'FirewallClient',
    'MockFirewall',
    'FirewallBridge',
    'BridgeStats',
    'HookRegistry',
]
