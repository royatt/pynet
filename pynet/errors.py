"""Exception hierarchy for pynet.

Every error the library raises deliberately derives from :class:`PyNetError`,
so a caller can catch everything pynet throws with a single ``except``.
Each concrete class also derives from the builtin it refines, which keeps
``except ValueError`` / ``except ConnectionError`` / ``except RuntimeError``
working for code written against the pre-hierarchy API:

* :class:`FrameError` (``ValueError``): a malformed, truncated, or
  out-of-range wire frame — 802.11, EAPOL, Ethernet/VLAN/PPPoE/EtherIP.
* :class:`CryptoError` (``ValueError``): a cryptographic primitive failure
  (CCM tag mismatch, key-wrap integrity) or an invalid key/nonce argument.
* :class:`HandshakeError` (``ValueError``): WPA2 connection-sequence
  failure — EAPOL-Key builder arguments, rejected authentication or
  association, MIC mismatch mid-handshake.
* :class:`TransportError` (``ConnectionError``): the underlying link (air
  socket, uplink, TAP fd, control socket) went away or misbehaved.
* :class:`StateError` (``RuntimeError``): an operation attempted in the
  wrong state (unsecured station, unstarted bridge, failed namespace).
* :class:`ConfigError` (``ValueError``): bad constructor/configuration
  arguments (mutually exclusive options, wrong-length addresses/SSIDs).

Stdlib exceptions that already say what they are (``TimeoutError``,
``FileNotFoundError``, ``BlockingIOError``) are raised as-is and are not
part of the hierarchy.
"""

__all__ = [
    "PyNetError",
    "FrameError",
    "CryptoError",
    "HandshakeError",
    "TransportError",
    "StateError",
    "ConfigError",
]


class PyNetError(Exception):
    """Root of the pynet exception hierarchy."""


class FrameError(PyNetError, ValueError):
    """Malformed, truncated, or out-of-range wire frame."""


class CryptoError(PyNetError, ValueError):
    """Cryptographic primitive failure or invalid key material."""


class HandshakeError(PyNetError, ValueError):
    """WPA2 connection-sequence (4-way handshake) failure."""


class TransportError(PyNetError, ConnectionError):
    """The underlying transport link failed or went away."""


class StateError(PyNetError, RuntimeError):
    """Operation attempted in the wrong state."""


class ConfigError(PyNetError, ValueError):
    """Invalid constructor or configuration argument."""
