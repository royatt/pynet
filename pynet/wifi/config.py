"""Validated configuration bundles for the mock AP and station roles.

:class:`APConfig` / :class:`STAConfig` mirror the constructor defaults of
:class:`pynet.wifi.ap.MockAP` / :class:`pynet.wifi.client.MockSTA` and hold
the tunables those roles read live: mutate ``ap.config.beacon_interval``
(or any other field) at runtime and the next loop iteration picks it up.
Transport wiring (``socket_path``/``sock``/``uplink``) is per-instance and
stays a constructor argument, not config.
"""
from dataclasses import dataclass, field, fields
from typing import Any, Dict, Optional, Tuple

from ..errors import ConfigError
from .frames import AKM_PSK, CIPHER_CCMP, CIPHER_TKIP
from .keys import build_rsn_ie

__all__ = ["APConfig", "STAConfig"]

_DEFAULT_RATES: Tuple[int, ...] = (0x82, 0x84, 0x8b, 0x96)


def _check_ssid(ssid: bytes) -> None:
    if len(ssid) > 32:
        raise ConfigError("SSID longer than 32 octets")


def _check_rates(rates: Tuple[int, ...]) -> None:
    for rate in rates:
        if not 0 <= rate <= 255:
            raise ConfigError("supported rates must fit in one octet")


@dataclass
class APConfig:
    """Tunables of a :class:`pynet.wifi.ap.MockAP` BSS."""

    ssid: bytes = b"pynet-mock"
    passphrase: Optional[str] = "pynet-pass"
    bssid: Optional[bytes] = None
    beacon_interval: float = 0.1
    group_cipher: bytes = CIPHER_TKIP
    pairwise: Tuple[bytes, ...] = (CIPHER_CCMP,)
    akms: Tuple[bytes, ...] = (AKM_PSK,)
    capability: int = 0
    key_index: int = 0
    rates: Tuple[int, ...] = _DEFAULT_RATES
    ds_params: int = 6
    gtk: Optional[bytes] = None
    gmk: Optional[bytes] = None
    gnonce: Optional[bytes] = None
    time_bytes: Optional[bytes] = None
    random_bytes: Optional[bytes] = None

    def __post_init__(self) -> None:
        _check_ssid(self.ssid)
        if self.bssid is not None and len(self.bssid) != 6:
            raise ConfigError("BSSID must be 6 octets")
        if self.passphrase is not None and not isinstance(self.passphrase, str):
            raise ConfigError("passphrase must be a str or None")
        _check_rates(self.rates)
        if self.beacon_interval <= 0:
            raise ConfigError("beacon_interval must be positive")

    def to_kwargs(self) -> Dict[str, Any]:
        """Constructor kwargs that reproduce this configuration."""
        return {f.name: getattr(self, f.name) for f in fields(self)}


@dataclass
class STAConfig:
    """Tunables of a :class:`pynet.wifi.client.MockSTA`.

    ``rsn_ie`` defaults to the standard WPA2-PSK-CCMP IE, matching what
    the MockSTA constructor sends when no override is given.
    """

    ssid: bytes = b"pynet-mock"
    passphrase: Optional[str] = "pynet-pass"
    addr: Optional[bytes] = None
    rsn_ie: bytes = field(default_factory=build_rsn_ie)
    capability: int = 0x0011
    listen_interval: int = 0
    rates: Tuple[int, ...] = _DEFAULT_RATES

    def __post_init__(self) -> None:
        _check_ssid(self.ssid)
        if self.addr is not None and len(self.addr) != 6:
            raise ConfigError("station address must be 6 octets")
        if self.passphrase is not None and not isinstance(self.passphrase, str):
            raise ConfigError("passphrase must be a str or None")
        _check_rates(self.rates)

    def to_kwargs(self) -> Dict[str, Any]:
        """Constructor kwargs that reproduce this configuration."""
        return {f.name: getattr(self, f.name) for f in fields(self)}
