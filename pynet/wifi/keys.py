"""WPA2 key derivation and RSN information-element builders.

All derivations mirror hostapd/wpa_supplicant exactly:

* PMK  = PBKDF2-HMAC-SHA1(passphrase, SSID, 4096 iterations, 32 octets)
* PTK  = sha1_prf(PMK, "Pairwise key expansion", 76-octet seed) split
         KCK(16) || KEK(16) || TK(16) for CCMP
* GTK  = sha1_prf(GMK, "Group key expansion", 78-octet hostap seed),
         truncated to the group key length
* PMKID = HMAC-SHA1(PMK, "PMK Name" || AA || SPA)[:16]

The RSN IE / vendor-specific KDE builders emit the hostap wire format
(little-endian counts, big-endian ``00-0f-ac:xx`` selectors).
"""
import struct
from typing import Optional, Sequence, Tuple

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from ..errors import CryptoError, FrameError
from .crypto import sha1_prf
from .frames import (
    AKM_PSK,
    CIPHER_CCMP,
    CIPHER_TKIP,
    EID_RSN,
    EID_VENDOR_SPECIFIC,
    KEYDATA_GROUP_KEY,
    KEYDATA_PMKID,
    build_ie,
)

__all__ = [
    "derive_pmk",
    "derive_ptk",
    "derive_gtk",
    "compute_pmkid",
    "ntptime_bytes",
    "build_rsn_ie",
    "parse_rsn_ie",
    "build_group_key_kde",
    "build_pmkid_kde",
    "pad_key_data",
]

PBKDF2_ITERATIONS = 4096
PMK_LEN = 32
NONCE_LEN = 32

# Key-material split for CCMP (KDK/TK len 16)
KCK_LEN = 16
KEK_LEN = 16
TK_LEN = 16

PAIRWISE_LABEL = b"Pairwise key expansion"
GROUP_LABEL = b"Group key expansion"
PMK_NAME_LABEL = b"PMK Name"

# hostap NTP epoch offset: seconds between 1900-01-01 and 1970-01-01
_NTP_EPOCH_OFFSET = 2208988800


def derive_pmk(passphrase: str, ssid: bytes) -> bytes:
    """WPA2-PSK PMK: PBKDF2-HMAC-SHA1(passphrase, ssid, 4096, 32)."""
    kdf = PBKDF2HMAC(algorithm=hashes.SHA1(), length=PMK_LEN,
                     salt=ssid, iterations=PBKDF2_ITERATIONS)
    return kdf.derive(passphrase.encode("utf-8"))


def derive_ptk(pmk: bytes, aa: bytes, spa: bytes, anonce: bytes,
               snonce: bytes) -> Tuple[bytes, bytes, bytes]:
    """Derive the PTK; returns ``(kck, kek, tk)`` for CCMP.

    The 76-octet seed follows hostap ``wpa_pmk_to_ptk``: the min/max
    ordered address pair (``os_memcmp(addr1, addr2) < 0`` puts addr1
    first; Python bytes ``<`` matches memcmp), then the min/max ordered
    nonce pair.
    """
    if len(pmk) == 0:
        raise CryptoError("PMK is empty")
    if len(aa) != 6 or len(spa) != 6:
        raise CryptoError("addresses must be 6 octets")
    if len(anonce) != NONCE_LEN or len(snonce) != NONCE_LEN:
        raise CryptoError("nonces must be 32 octets")
    if aa < spa:
        addr_seed = aa + spa
    else:
        addr_seed = spa + aa
    if anonce < snonce:
        nonce_seed = anonce + snonce
    else:
        nonce_seed = snonce + anonce
    seed = addr_seed + nonce_seed
    out = sha1_prf(pmk, PAIRWISE_LABEL, seed, KCK_LEN + KEK_LEN + TK_LEN)
    return out[:KCK_LEN], out[KCK_LEN:KCK_LEN + KEK_LEN], out[KCK_LEN + KEK_LEN:]


def ntptime_bytes(timestamp: Optional[float] = None) -> bytes:
    """hostap-style NTP timestamp (BE64: seconds since 1900 << 32 | fraction).

    Only used inside mock<->mock pairs (the guest never derives the GTK
    from the GMK in our topologies); injectable for deterministic tests.
    """
    import time

    if timestamp is None:
        timestamp = time.time()
    sec = int(timestamp) + _NTP_EPOCH_OFFSET
    frac = int(round((timestamp - int(timestamp)) * (1 << 32)))
    if frac >= (1 << 32):  # rounding edge case
        sec += 1
        frac -= (1 << 32)
    return struct.pack(">Q", (sec << 32) | frac)


def derive_gtk(gmk: bytes, addr: bytes, gnonce: bytes, gtk_len: int = 16,
               time_bytes: Optional[bytes] = None,
               random_bytes: Optional[bytes] = None) -> bytes:
    """Derive a group key from the GMK (hostap ``wpa_gmk_to_gtk``).

    The seed is a 78-octet zeroed buffer: ``AA(6) || gnonce(32) ||
    NTP(8) || random(gtk_len)``, PRF'd over the FULL buffer and truncated
    to ``gtk_len``.  ``time_bytes``/``random_bytes`` are injectable for
    deterministic tests; ``gnonce`` is a required parameter (hostap has
    no default either).
    """
    if len(addr) != 6:
        raise CryptoError("addr must be 6 octets")
    if len(gnonce) != NONCE_LEN:
        raise CryptoError("gnonce must be 32 octets")
    if not 0 < gtk_len <= 64:
        raise CryptoError("gtk_len must be 1..64")
    if time_bytes is None:
        time_bytes = ntptime_bytes()
    if len(time_bytes) != 8:
        raise CryptoError("time_bytes must be 8 octets")
    if random_bytes is None:
        import os
        random_bytes = os.urandom(gtk_len)
    if len(random_bytes) > gtk_len:
        raise CryptoError("random_bytes longer than gtk_len")
    seed = bytearray(78)
    seed[0:6] = addr
    seed[6:38] = gnonce
    seed[38:46] = time_bytes
    seed[46:46 + len(random_bytes)] = random_bytes
    return sha1_prf(gmk, GROUP_LABEL, bytes(seed), gtk_len)


def compute_pmkid(pmk: bytes, aa: bytes, spa: bytes) -> bytes:
    """PMKID = HMAC-SHA1(PMK, "PMK Name" || AA || SPA)[:16] (hostap rsn_pmkid)."""
    import hmac

    if len(aa) != 6 or len(spa) != 6:
        raise CryptoError("addresses must be 6 octets")
    if len(pmk) == 0:
        raise CryptoError("PMK is empty")
    mac = hmac.new(pmk, PMK_NAME_LABEL + aa + spa, "sha1").digest()
    return mac[:16]


# ---------------------------------------------------------------------------
# RSN IE and vendor-specific KDE builders (hostap wire format)
# ---------------------------------------------------------------------------

def build_rsn_ie(group_cipher: bytes = CIPHER_TKIP,
                 pairwise: Sequence[bytes] = (CIPHER_CCMP,),
                 akms: Sequence[bytes] = (AKM_PSK,),
                 capability: int = 0,
                 pmkids: Sequence[bytes] = ()) -> bytes:
    """Build a full RSN IE (EID 48 + length + payload).

    Defaults reproduce the classic hostap WPA2-PSK/CCMP beacon IE: TKIP
    group cipher, CCMP pairwise, PSK AKM.  Payload layout (hostap parser
    enforces ``hdr->len == rsn_ie_len - 2``):

    ``version LE16 | group cipher | pairwise count LE16 | pairwise list |
    akm count LE16 | akm list | capability LE16 | [pmkid count LE16 + entries]``
    (hostap always emits the capability field).
    """
    for sel in (group_cipher, *pairwise, *akms):
        if len(sel) != 4:
            raise FrameError("RSN selectors must be 4 octets")
    payload = struct.pack("<H", 1)  # version
    payload += group_cipher
    payload += struct.pack("<H", len(pairwise))
    for sel in pairwise:
        payload += sel
    payload += struct.pack("<H", len(akms))
    for sel in akms:
        payload += sel
    payload += struct.pack("<H", capability)
    if pmkids:
        payload += struct.pack("<H", len(pmkids))
        for pmkid in pmkids:
            if len(pmkid) != 16:
                raise FrameError("PMKID must be 16 octets")
            payload += pmkid
    return build_ie(EID_RSN, payload)


def parse_rsn_ie(payload: bytes) -> dict:
    """Parse an RSN IE payload (hostap ``rsn_parse`` semantics).

    Raises ValueError on malformed input, including the strict
    ``len == payload_len`` check the hostap parser enforces.
    """
    need = 2 + 4 + 2 + 4 + 2  # version + group + pairwise count + 1 + akm count
    if len(payload) < need:
        raise FrameError("RSN IE too short")
    off = 0
    (version,) = struct.unpack_from("<H", payload, off)
    off += 2
    if version != 1:
        raise FrameError(f"unsupported RSN version {version}")
    group = payload[off:off + 4]
    off += 4
    (n_pair,) = struct.unpack_from("<H", payload, off)
    off += 2
    if n_pair < 1 or off + 4 * n_pair > len(payload):
        raise FrameError("bad pairwise cipher count")
    pairwise = [payload[off + 4 * i:off + 4 * (i + 1)] for i in range(n_pair)]
    off += 4 * n_pair
    (n_akm,) = struct.unpack_from("<H", payload, off)
    off += 2
    if n_akm < 1 or off + 4 * n_akm > len(payload):
        raise FrameError("bad AKM count")
    akms = [payload[off + 4 * i:off + 4 * (i + 1)] for i in range(n_akm)]
    off += 4 * n_akm
    capability = 0
    pmkids = []
    if off + 2 <= len(payload):
        (capability,) = struct.unpack_from("<H", payload, off)
        off += 2
        if off + 2 <= len(payload):
            (n_pmkid,) = struct.unpack_from("<H", payload, off)
            off += 2
            if n_pmkid and off + 16 * n_pmkid <= len(payload):
                pmkids = [payload[off + 16 * i:off + 16 * (i + 1)]
                          for i in range(n_pmkid)]
                off += 16 * n_pmkid
    if off != len(payload):
        raise FrameError("RSN IE has trailing garbage")
    return {"version": version, "group_cipher": group, "pairwise": pairwise,
            "akms": akms, "capability": capability, "pmkids": pmkids}


def build_group_key_kde(gtk: bytes, key_index: int = 0) -> bytes:
    """Vendor-specific EID 221 GROUPKEY KDE (hostap ``wpa_add_kde`` form).

    Layout: EID 221 | LE16 len | BE32 selector | key_index byte | 0 |
    gtk.  ``len`` counts selector(4) + data + extra(2) = 6 + len(gtk).
    """
    if not 0 <= key_index <= 3:
        raise FrameError("key index must be 0..3")
    data = bytes([key_index & 0x03, 0]) + gtk
    body = KEYDATA_GROUP_KEY + data
    return build_ie(EID_VENDOR_SPECIFIC, body)


def build_pmkid_kde(pmkid: bytes) -> bytes:
    """Vendor-specific EID 221 PMKID KDE (16-octet PMKID, no count byte)."""
    if len(pmkid) != 16:
        raise FrameError("PMKID must be 16 octets")
    body = KEYDATA_PMKID + pmkid
    return build_ie(EID_VENDOR_SPECIFIC, body)


def pad_key_data(key_data: bytes, encrypt: bool) -> bytes:
    """hostap ``__wpa_send_eapol`` padding rule for EAPOL-Key key data.

    For the encrypted (AES-KWP) path with an 8-octet-aligned payload the
    rule adds NO padding byte — only the +8-octet KWP expansion block
    (appended by the caller via :func:`pynet.wifi.crypto.aes_key_wrap`).
    When ``encrypt`` is false (M2 plaintext path) the data is copied
    verbatim.  Returns the pre-wrap buffer: key data + optional
    ``0xdd``-marked padding (zero-filled to an 8-octet boundary).
    """
    if not encrypt:
        return key_data
    pad_len = len(key_data) % 8
    if pad_len:
        pad_len = 8 - pad_len
    out = bytearray(key_data)
    if pad_len:
        out += b"\xdd" + b"\x00" * (pad_len - 1)
    return bytes(out)
