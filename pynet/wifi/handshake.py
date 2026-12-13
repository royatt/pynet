"""WPA2 4-way handshake EAPOL-Key frame builders and verification.

These are pure builders: they take already-derived key material (KCK/KEK)
and nonces and return complete EAPOL frame bytes.  The AP/STA state
machines that drive them live in the role modules (Phase 2+); key
derivation lives in :mod:`pynet.wifi.keys`.

Layout and field semantics mirror hostapd/wpa_supplicant exactly
(``__wpa_send_eapol`` in wpa_auth.c, ``wpa_supplicant_send_2_of_4`` and
the M4 builder in wpa.c), with these defaults for WPA2-PSK-CCMP:

* M1: key_info 0x008a (ACK|KEY_TYPE|ver2), key_length 16, nonce ANonce,
  empty key data (the PMKID KDE is only sent for 802.1X/OWE/SAE/FILS).
* M2: key_info 0x010a (ver|KEY_TYPE|MIC), key_length 0 for RSN (the
  demo/legacy layout uses 0x0010 — override via ``key_length``), replay
  echoes M1, nonce SNonce, key data = the RSN IE verbatim (unencrypted).
* M3: key_info 0x13ca (ENCR|SECURE|MIC|ACK|INSTALL|KEY_TYPE|ver2),
  key_length 16, nonce ANonce, key data = RSN IE || GROUPKEY KDE,
  0xdd-padded and AES-KWP wrapped with the KEK.
* M4: key_info 0x030a ((M3 SECURE)|ver|KEY_TYPE|MIC), key_length 0,
  replay echoes M3, zero nonce, empty key data.

The MIC is HMAC-SHA1(KCK, frame-with-zeroed-MIC)[:16]; pass ``kck=None``
to emit a zero MIC field (used by the golden-layout tests, which verify
the MIC separately against an independent reference).  Verification uses
:func:`verify_mic`.
"""
import hmac
from typing import Optional

from ..errors import HandshakeError
from .crypto import aes_key_wrap, eapol_key_mic
from .frames import (
    EAPOL_KEY_TYPE_RSN,
    EID_VENDOR_SPECIFIC,
    KEYDATA_KEY_ID,
    WPA_KEY_INFO_ACK,
    WPA_KEY_INFO_ENCR_KEY_DATA,
    WPA_KEY_INFO_INSTALL,
    WPA_KEY_INFO_KEY_TYPE,
    WPA_KEY_INFO_MIC,
    WPA_KEY_INFO_SECURE,
    WPA_KEY_INFO_TYPE_HMAC_SHA1_AES,
    build_eapol_key_frame,
    build_ie,
)
from .keys import build_group_key_kde, pad_key_data

# Default key_info flag sets (version bits are OR'd in by the builders)
_M1_FLAGS = WPA_KEY_INFO_ACK | WPA_KEY_INFO_KEY_TYPE
_M2_FLAGS = WPA_KEY_INFO_KEY_TYPE | WPA_KEY_INFO_MIC
_M3_FLAGS = (WPA_KEY_INFO_ENCR_KEY_DATA | WPA_KEY_INFO_SECURE |
             WPA_KEY_INFO_MIC | WPA_KEY_INFO_ACK | WPA_KEY_INFO_INSTALL |
             WPA_KEY_INFO_KEY_TYPE)
_M4_FLAGS = WPA_KEY_INFO_SECURE | WPA_KEY_INFO_KEY_TYPE | WPA_KEY_INFO_MIC

# MIC field offset inside a full EAPOL-Key frame: 4 (EAPOL hdr) + 77 (body)
_MIC_OFFSET = 4 + 77


def _finish(frame: bytearray, kck: Optional[bytes]) -> bytes:
    """Compute and splice in the MIC when a KCK is supplied."""
    if kck is None:
        return bytes(frame)
    mic = eapol_key_mic(kck, bytes(frame), 16)
    frame[_MIC_OFFSET:_MIC_OFFSET + 16] = mic
    return bytes(frame)


def build_m1(anonce: bytes, replay_counter: bytes,
             key_info: Optional[int] = None,
             key_length: int = 16,
             kde: bytes = b"",
             version: int = WPA_KEY_INFO_TYPE_HMAC_SHA1_AES) -> bytes:
    """EAPOL-Key message 1/4 (AP -> STA).

    ``kde`` is empty for WPA2-PSK infrastructure networks; a PMKID KDE
    (:func:`pynet.wifi.keys.build_pmkid_kde`) is only appended by hostap
    for 802.1X/OWE/SAE/FILS, so callers pass it explicitly when needed.
    """
    if len(anonce) != 32:
        raise HandshakeError("ANonce must be 32 octets")
    if key_info is None:
        key_info = _M1_FLAGS | version
    return build_eapol_key_frame(
        EAPOL_KEY_TYPE_RSN, key_info, key_length, replay_counter, anonce,
        key_data=kde)


def build_m2(kck: Optional[bytes], snonce: bytes, replay_counter: bytes,
             rsn_ie: bytes, key_info: Optional[int] = None,
             key_length: int = 0,
             version: int = WPA_KEY_INFO_TYPE_HMAC_SHA1_AES) -> bytes:
    """EAPOL-Key message 2/4 (STA -> AP).

    The RSN IE is copied verbatim into the key data (hostap's non-testing
    M2 path applies no padding and no encryption).  ``key_length``
    defaults to 0 (current hostap RSN behaviour); pass 0x0010 to
    reproduce the demo/legacy layout.
    """
    if len(snonce) != 32:
        raise HandshakeError("SNonce must be 32 octets")
    if key_info is None:
        key_info = _M2_FLAGS | version
    frame = build_eapol_key_frame(
        EAPOL_KEY_TYPE_RSN, key_info, key_length, replay_counter, snonce,
        key_data=rsn_ie)
    return _finish(bytearray(frame), kck)


def build_m3(kck: Optional[bytes], kek: bytes, anonce: bytes,
             replay_counter: bytes, rsn_ie: bytes, gtk: bytes,
             key_info: Optional[int] = None, key_length: int = 16,
             key_index: int = 0, rsc: Optional[bytes] = None,
             ext_key_id: bool = False,
             version: int = WPA_KEY_INFO_TYPE_HMAC_SHA1_AES) -> bytes:
    """EAPOL-Key message 3/4 (AP -> STA), with the group key.

    Key data composition follows hostap ``PTKINITNEGOTIATING``:
    ``RSN IE || [KEYID KDE] || GROUPKEY KDE``, then the ``__wpa_send_eapol``
    padding rule (0xdd marker + zero fill to an 8-octet boundary; no
    marker when the length is already aligned) and an AES-KWP wrap with
    the KEK.  ``rsc`` defaults to zeroed (hostap copies the group
    sequence number there when it has one).  ``ext_key_id`` inserts the
    KEYID KDE, which hostap only does with ``use_ext_key_id`` set.
    """
    if len(anonce) != 32:
        raise HandshakeError("ANonce must be 32 octets")
    if len(kek) not in (16, 24, 32):
        raise HandshakeError("KEK must be 16/24/32 octets")
    if key_info is None:
        key_info = _M3_FLAGS | version

    kde = bytearray(rsn_ie)
    if ext_key_id:
        kde += build_ie(EID_VENDOR_SPECIFIC,
                        KEYDATA_KEY_ID + bytes([key_index & 0x01, 0]))
    kde += build_group_key_kde(gtk, key_index)

    padded = pad_key_data(bytes(kde), encrypt=True)
    key_data = aes_key_wrap(kek, padded)

    frame = build_eapol_key_frame(
        EAPOL_KEY_TYPE_RSN, key_info, key_length, replay_counter, anonce,
        key_rsc=rsc if rsc is not None else b"", key_data=key_data)
    return _finish(bytearray(frame), kck)


def build_m4(kck: Optional[bytes], replay_counter: bytes,
             key_info: Optional[int] = None, key_length: int = 0,
             version: int = WPA_KEY_INFO_TYPE_HMAC_SHA1_AES) -> bytes:
    """EAPOL-Key message 4/4 (STA -> AP).

    RSN key data is empty for PSK; the nonce field stays zeroed and the
    replay counter echoes M3 (hostap copies M1/M3's counter verbatim).
    """
    if key_info is None:
        key_info = _M4_FLAGS | version
    frame = build_eapol_key_frame(
        EAPOL_KEY_TYPE_RSN, key_info, key_length, replay_counter,
        b"\x00" * 32, key_data=b"")
    return _finish(bytearray(frame), kck)


def replay_counter_bytes(value: int) -> bytes:
    """Serialize a replay counter as the 8-octet big-endian wire field.

    hostap treats the counter as a BE64 integer; the state machines own
    the numbering (M1 = 0, M3 = 1, ...) and pass the encoded form to the
    builders.
    """
    if not 0 <= value <= 0xFFFFFFFFFFFFFFFF:
        raise HandshakeError("replay counter out of 64-bit range")
    return value.to_bytes(8, "big")


def verify_mic(kck: bytes, frame: bytes) -> bool:
    """Check an EAPOL-Key frame's MIC field against ``kck``.

    The MIC is recomputed over the frame with the 16-octet MIC field
    zeroed (hostap hashes an ``os_zalloc``-ed buffer) and compared in
    constant time.  Returns False for frames too short to carry a MIC;
    raises on an empty KCK (see :func:`pynet.wifi.crypto.eapol_key_mic`).
    """
    if len(frame) < _MIC_OFFSET + 16:
        return False
    mic = frame[_MIC_OFFSET:_MIC_OFFSET + 16]
    zeroed = frame[:_MIC_OFFSET] + b"\x00" * 16 + frame[_MIC_OFFSET + 16:]
    return hmac.compare_digest(mic, eapol_key_mic(kck, zeroed, 16))
