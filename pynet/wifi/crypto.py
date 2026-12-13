"""Cryptographic primitives for the Wi-Fi mock: CCM, AES-KWP, PRF, CCMP.

Everything is built on the vetted ``cryptography`` library (AES-ECB for the
CCM CBC-MAC/CTR internals, ``keywrap`` for RFC 3394); no hand-rolled
primitives.  The generic CCM here follows RFC 3610 including the mandated
big-endian ``l(a)`` length prefix on the additional data — the same
construction the Linux kernel crypto API performs inside ``crypto/ccm.c``
(see ``format_adata()``), so callers pass the *raw* AAD and the primitive
prepends the prefix itself.  Tag placement is tag-last (``ct || tag``),
matching the kernel's ``crypto_ccm`` layout used by mac80211.
"""
import hmac
import struct
from typing import Optional, Tuple

from cryptography.hazmat.primitives import keywrap
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from ..errors import CryptoError, FrameError

__all__ = [
    "ccm_encrypt",
    "ccm_decrypt",
    "aes_key_wrap",
    "aes_key_unwrap",
    "sha1_prf",
    "eapol_key_mic",
    "ccmp_pn_to_header",
    "ccmp_header_to_pn",
    "ccmp_nonce",
    "ccmp_b0",
    "ccmp_aad",
    "ccmp_encrypt",
    "ccmp_decrypt",
]

AES_BLOCK_LEN = 16

# CCM parameter limits (RFC 3610): l(a) is a 2-octet field, and the spec
# reserves the top of that range.
CCM_MAX_AAD_LEN = 65280


# ---------------------------------------------------------------------------
# CCM (RFC 3610) — generic encrypt/decrypt over AES-ECB
# ---------------------------------------------------------------------------

def _validate_ccm_params(key: bytes, nonce: bytes, data_len: int,
                         aad: bytes, tag_len: int) -> int:
    """Validate CCM parameters and return the length-field size L."""
    if len(key) not in (16, 24, 32):
        raise CryptoError(f"AES key must be 16/24/32 octets, got {len(key)}")
    l = 15 - len(nonce)
    if not 2 <= l <= 8:
        raise CryptoError(f"nonce of {len(nonce)} octets gives L={l}, "
                         f"outside the CCMP range (L must be 2..8)")
    if tag_len % 2 != 0 or not 4 <= tag_len <= 16:
        raise CryptoError(f"tag length {tag_len} must be even and 4..16")
    if data_len >= 1 << (8 * l):
        raise CryptoError("message length does not fit the L field")
    if len(aad) >= CCM_MAX_AAD_LEN:
        raise CryptoError(f"aad of {len(aad)} octets exceeds the CCM limit")
    return l


def _ccm_ctr(key: bytes, nonce: bytes, data: bytes, aad: bytes) -> bytes:
    """CTR pass: XOR ``data`` with the keystream (symmetric in both directions)."""
    l = 15 - len(nonce)
    ecb = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    enc = ecb.update

    ctr = bytearray(AES_BLOCK_LEN)
    ctr[0] = l - 1
    ctr[1:1 + len(nonce)] = nonce
    # A_0 is only needed for S0 (the MAC pass); skip it here.

    out = bytearray()
    j = 1
    while len(out) < len(data):
        ctr[-l:] = j.to_bytes(l, "big")
        s = enc(bytes(ctr))
        chunk = data[len(out):len(out) + AES_BLOCK_LEN]
        out += bytes(p ^ q for p, q in zip(chunk, s))
        j += 1
    return bytes(out)


def _ccm_mac(key: bytes, nonce: bytes, data: bytes, aad: bytes,
             tag_len: int) -> Tuple[bytes, bytes]:
    """CBC-MAC pass over ``data``; returns ``(tag, u)``.

    ``u`` is the truncated CBC-MAC XORed with S0 (the "U" of RFC 3610
    section 2.5), i.e. the tag the wire format appends.
    """
    l = 15 - len(nonce)
    ecb = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    enc = ecb.update  # block-aligned updates only; finalize() yields b''

    # B0: flags | nonce | l(m)
    flags = (0x40 if aad else 0) | (8 * ((tag_len - 2) // 2)) | (l - 1)
    b0 = bytes([flags]) + nonce + len(data).to_bytes(l, "big")

    # CBC-MAC over B0 || pad(l(a) || aad) || pad(message)
    mac_in = b0
    if aad:
        enc_aad = len(aad).to_bytes(2, "big") + aad
        mac_in += enc_aad + b"\x00" * ((-len(enc_aad)) % AES_BLOCK_LEN)
    mac_in += data + b"\x00" * ((-len(data)) % AES_BLOCK_LEN)

    x = b""
    for i in range(0, len(mac_in), AES_BLOCK_LEN):
        blk = mac_in[i:i + AES_BLOCK_LEN]
        if x:
            blk = bytes(p ^ q for p, q in zip(x, blk))
        x = enc(blk)
    tag = x[:tag_len]

    # S0 = E(K, A_0) with A_0 = L' | nonce | 0
    ctr = bytearray(AES_BLOCK_LEN)
    ctr[0] = l - 1
    ctr[1:1 + len(nonce)] = nonce
    s0 = enc(bytes(ctr))
    u = bytes(p ^ q for p, q in zip(tag, s0[:tag_len]))
    return tag, u


def ccm_encrypt(key: bytes, nonce: bytes, plaintext: bytes,
                aad: bytes = b"", tag_len: int = 8) -> bytes:
    """RFC 3610 CCM encryption; returns ``ciphertext || tag`` (tag last).

    ``aad`` is the *raw* additional data (no ``l(a)`` prefix — this
    function prepends the big-endian 16-bit length itself when ``aad`` is
    non-empty; empty aad produces no AAD blocks, per RFC 3610 section 2.3).
    """
    _validate_ccm_params(key, nonce, len(plaintext), aad, tag_len)
    ct = _ccm_ctr(key, nonce, plaintext, aad)
    _, u = _ccm_mac(key, nonce, plaintext, aad, tag_len)
    return ct + u


def ccm_decrypt(key: bytes, nonce: bytes, ciphertext: bytes,
                aad: bytes = b"", tag_len: int = 8) -> bytes:
    """RFC 3610 CCM decryption of ``ciphertext || tag`` (tag last).

    The CBC-MAC runs over the *recovered plaintext*, then the tag
    comparison is constant-time via :mod:`hmac`.  Raises
    :class:`ValueError` on malformed input or tag mismatch.
    """
    if len(ciphertext) < tag_len:
        raise CryptoError("ciphertext shorter than the tag")
    ct = ciphertext[:-tag_len]
    provided_tag = ciphertext[-tag_len:]
    _validate_ccm_params(key, nonce, len(ct), aad, tag_len)
    plaintext = _ccm_ctr(key, nonce, ct, aad)
    _, u = _ccm_mac(key, nonce, plaintext, aad, tag_len)
    if not hmac.compare_digest(provided_tag, u):
        raise CryptoError("CCM authentication failed (tag mismatch)")
    return plaintext


# ---------------------------------------------------------------------------
# AES Key Wrap (RFC 3394) — thin passthroughs over the vetted library
# ---------------------------------------------------------------------------

def aes_key_wrap(key_encryption_key: bytes, plaintext: bytes) -> bytes:
    """RFC 3394 key wrap; ``plaintext`` must be >= 16 octets, multiple of 8."""
    if len(plaintext) % 8 != 0:
        raise CryptoError("RFC 3394 plaintext must be a multiple of 8 octets")
    if len(plaintext) < 16:
        raise CryptoError("RFC 3394 plaintext must be at least 16 octets")
    return keywrap.aes_key_wrap(key_encryption_key, plaintext)


def aes_key_unwrap(key_encryption_key: bytes, ciphertext: bytes) -> bytes:
    """RFC 3394 key unwrap; raises :class:`ValueError` on integrity failure."""
    if len(ciphertext) % 8 != 0:
        raise CryptoError("RFC 3394 ciphertext must be a multiple of 8 octets")
    try:
        return keywrap.aes_key_unwrap(key_encryption_key, ciphertext)
    except keywrap.InvalidUnwrap as exc:
        raise CryptoError("AES key unwrap integrity check failed") from exc


# ---------------------------------------------------------------------------
# IEEE 802.11i PRF-X (802.11i-2004 8.5.1.2.1; hostap ``sha1_prf``) — the
# WPA/WPA2 KDF.  NOT the TLS P_hash of RFC 2246: blocks are counter-indexed
# and unchained, and a NUL separates label from data.
# ---------------------------------------------------------------------------

def sha1_prf(key: bytes, label: bytes, data: bytes, out_len: int) -> bytes:
    """IEEE 802.11i pseudo-random function PRF-X (SHA-1).

    ``R = HMAC-SHA1(key, label || 0x00 || data || counter)`` concatenated
    for ``counter = 0, 1, 2, ...`` (a single octet, wrapping at 256 like
    hostap's ``u8 counter``), truncated to ``out_len`` octets.  The NUL
    between label and data is part of the definition (hostap folds it into
    ``label_len`` via ``os_strlen(label) + 1``); omitting it — or chaining
    the accumulator the way TLS P_hash does — yields a plausible-looking
    keystream that no access point agrees with.
    """
    if out_len <= 0:
        raise CryptoError("out_len must be positive")
    prefix = label + b"\x00" + data
    out = bytearray()
    counter = 0
    while len(out) < out_len:
        out += hmac.new(key, prefix + bytes([counter]), "sha1").digest()
        counter = (counter + 1) & 0xFF
    return bytes(out[:out_len])


# ---------------------------------------------------------------------------
# EAPOL-Key MIC (hostap wpa_common.c wpa_eapol_key_mic)
# ---------------------------------------------------------------------------

def eapol_key_mic(kck: bytes, frame_with_zeroed_mic: bytes,
                  mic_len: int = 16) -> bytes:
    """HMAC-SHA1 over the EAPOL-Key frame, truncated to ``mic_len``.

    ``frame_with_zeroed_mic`` must be the complete EAPOL frame starting at
    the EAPOL version byte, with the 16-octet MIC field already zeroed —
    exactly what hostap hashes (its buffer is ``os_zalloc``-ed).  Raises
    on an empty KCK, mirroring hostap's failure path.
    """
    if len(kck) == 0:
        raise CryptoError("KCK is empty — cannot compute EAPOL-Key MIC")
    if not 0 <= mic_len <= 16:
        raise CryptoError("mic_len must be 0..16")
    if len(frame_with_zeroed_mic) < 4:
        raise FrameError("frame too short for an EAPOL header")
    mac = hmac.new(kck, frame_with_zeroed_mic, "sha1").digest()
    return mac[:mic_len]


# ---------------------------------------------------------------------------
# CCMP (802.11i) specific helpers — B0, AAD, PN encoding
# ---------------------------------------------------------------------------

# Frame-control bits as on the wire (values from linux ieee80211.h)
_FCTL_TYPE_MASK = 0x000C
_FCTL_RETRY = 0x0800
_FCTL_PM = 0x1000
_FCTL_MOREDATA = 0x2000
_FCTL_PROTECTED = 0x4000
_FCTL_ORDER = 0x8000
_FTYPE_MGMT = 0x0000
_FTYPE_DATA = 0x0008
_FTYPE_DATA_QOS = 0x0088  # (fc & 0x008c) == 0x0088


def _fc_is_mgmt(fc: int) -> bool:
    return (fc & _FCTL_TYPE_MASK) == _FTYPE_MGMT


def _fc_is_qos_data(fc: int) -> bool:
    return (fc & 0x008C) == _FTYPE_DATA_QOS


def ccmp_pn_to_header(pn: bytes, key_id: int = 0) -> bytes:
    """Encode a 6-octet PN into the 8-octet CCMP header (kernel ``ccmp_pn2hdr``).

    ``pn`` is big-endian with ``pn[0]`` the most significant octet.  The
    header layout is ``[pn5, pn4, 0, 0x20|key_id<<6, pn3, pn2, pn1, pn0]``.
    """
    if len(pn) != 6:
        raise CryptoError("PN must be 6 octets")
    if not 0 <= key_id <= 3:
        raise CryptoError("key id must be 0..3")
    return bytes([pn[5], pn[4], 0, 0x20 | (key_id << 6), pn[3], pn[2],
                  pn[1], pn[0]])


def ccmp_header_to_pn(hdr: bytes) -> bytes:
    """Inverse of :func:`ccmp_pn_to_header` (kernel ``ccmp_hdr2pn``)."""
    if len(hdr) != 8:
        raise CryptoError("CCMP header must be 8 octets")
    return bytes([hdr[7], hdr[6], hdr[5], hdr[4], hdr[1], hdr[0]])


def ccmp_b0(frame_control: int, ta: bytes, pn: bytes,
            qos_tid: int = 0) -> bytes:
    """Build the CCM B0 block (kernel ``ccmp_special_blocks``).

    ``b0[0] = 0x01`` is the L' placeholder — the kernel's CCM layer ORs in
    the flag bits and writes l(m) on top of it.  ``b0[1] = qos_tid |
    (mgmt << 4)``, ``b0[2:8] = TA`` (the transmitter address, A2),
    ``b0[8:14] = PN`` with ``pn[0]`` most significant.
    """
    if len(ta) != 6:
        raise CryptoError("TA must be 6 octets")
    if len(pn) != 6:
        raise CryptoError("PN must be 6 octets")
    if not 0 <= qos_tid <= 15:
        raise CryptoError("qos_tid must be 0..15")
    b0 = bytearray(AES_BLOCK_LEN)
    b0[0] = 0x01
    b0[1] = (qos_tid & 0x0F) | (0x10 if _fc_is_mgmt(frame_control) else 0)
    b0[2:8] = ta
    b0[8:14] = pn
    return bytes(b0)


def ccmp_nonce(b0: bytes) -> bytes:
    """Derive the CCM nonce (octets 1..13 of B0)."""
    if len(b0) != AES_BLOCK_LEN:
        raise CryptoError("B0 must be 16 octets")
    return b0[1:14]


def ccmp_aad(frame_bytes: bytes, qos_tid: Optional[int] = None) -> bytes:
    """Build the CCMP additional authentication data (raw A, no prefix).

    Mirrors the kernel's ``ccmp_gcmp_aad()``: the raw A is ``len_a`` octets
    — 22 for plain data, +6 for A4 (WDS) addressing, +2 for QoS (so
    len_a in {22, 24, 28, 30}); the BE16 ``l(a)`` prefix the kernel keeps
    at ``aad[0:2]`` is NOT emitted here — :func:`ccm_encrypt` prepends it.
    The frame control is masked
    (RETRY/PM/MOREDATA cleared, subtype bits cleared for data frames,
    ORDER cleared for QoS data, PROTECTED set) and stored little-endian;
    addresses follow on-wire order A1|A2|A3; the sequence field keeps only
    the fragment nibble.  ``frame_bytes`` must start at the 802.11 header.
    """
    if len(frame_bytes) < 24:
        raise FrameError("frame too short for an 802.11 header")
    fc = struct.unpack_from("<H", frame_bytes, 0)[0]
    a4_present = (fc & 0x0300) == 0x0300  # ToDS AND FromDS (WDS)
    is_qos = _fc_is_qos_data(fc)
    if qos_tid is None and is_qos:
        off = 24 + (6 if a4_present else 0)
        if len(frame_bytes) - off < 2:
            raise FrameError("frame too short for the QoS control field")
        (qos_ctl,) = struct.unpack_from("<H", frame_bytes, off)
        qos_tid = qos_ctl & 0x0F
    if qos_tid is None:
        qos_tid = 0

    mask_fc = fc & ~(_FCTL_RETRY | _FCTL_PM | _FCTL_MOREDATA)
    if not _fc_is_mgmt(fc):
        mask_fc &= ~0x0070
    mask_fc |= _FCTL_PROTECTED

    len_a = 22
    if a4_present:
        len_a += 6
    if is_qos:
        mask_fc &= ~_FCTL_ORDER
        len_a += 2

    raw = bytearray(len_a)  # mask_fc(2) + A1A2A3(18) + seq(2) [+ A4(6)] [+ qos(2)]
    raw[0:2] = struct.pack("<H", mask_fc)
    raw[2:8] = frame_bytes[4:10]    # A1
    raw[8:14] = frame_bytes[10:16]  # A2
    raw[14:20] = frame_bytes[16:22]  # A3
    (seq_ctrl,) = struct.unpack_from("<H", frame_bytes, 22)
    raw[20] = seq_ctrl & 0x0F
    raw[21] = 0
    pos = 22
    if a4_present:
        if len(frame_bytes) - 24 < 6:
            raise FrameError("frame too short for addr4")
        raw[pos:pos + 6] = frame_bytes[24:30]  # A4
        pos += 6
    if is_qos:
        raw[pos] = qos_tid & 0x0F
        raw[pos + 1] = 0
    return bytes(raw)


def ccmp_encrypt(key: bytes, tx_pkt: bytes, pn: bytes, ta: bytes,
                 key_id: int = 0, tag_len: int = 8) -> bytes:
    """Encrypt an 802.11 data frame with CCMP (kernel ``ccmp_encrypt_skb``).

    ``tx_pkt`` is the *original* frame: full 802.11 header with its real
    FC/addresses, plain payload, no CCMP header.  Returns
    ``[802.11 header][CCMP header][ciphertext][MIC]`` where the on-wire
    header keeps every original FC bit with PROTECTED set (the AAD masks
    only apply inside the CCM computation, never to the transmitted FC).
    The kernel increments the TX PN before use, so the first frame of a
    stream carries PN = 1; PN bookkeeping belongs to the caller.
    """
    if len(pn) != 6:
        raise CryptoError("PN must be 6 octets")
    if len(ta) != 6:
        raise CryptoError("TA must be 6 octets")
    if len(tx_pkt) < 24:
        raise FrameError("frame too short for an 802.11 header")
    fc, duration, a1, a2, a3, seq = struct.unpack_from("<HH6s6s6sH", tx_pkt, 0)
    a4_present = (fc & 0x0300) == 0x0300
    qos_tid: Optional[int] = None
    qos_off: Optional[int] = None
    if _fc_is_qos_data(fc):
        qos_off = 24 + (6 if a4_present else 0)
        (qos_ctl,) = struct.unpack_from("<H", tx_pkt, qos_off)
        qos_tid = qos_ctl & 0x0F
    hdr_len = 24 + (6 if a4_present else 0) + (2 if qos_tid is not None else 0)
    if len(tx_pkt) <= hdr_len:
        raise CryptoError("CCMP requires a non-empty payload")
    payload = tx_pkt[hdr_len:]

    aad = ccmp_aad(tx_pkt, qos_tid)
    b0 = ccmp_b0(fc, ta, pn, qos_tid if qos_tid is not None else 0)
    nonce = ccmp_nonce(b0)
    stream = ccm_encrypt(key, nonce, payload, aad, tag_len)
    ct, u = stream[:-tag_len], stream[-tag_len:]  # ccm_encrypt: ct || tag
    ccmp_hdr = ccmp_pn_to_header(pn, key_id)

    protected_fc = (fc | _FCTL_PROTECTED) & 0xFFFF
    out = struct.pack("<HH6s6s6sH", protected_fc, duration, a1, a2, a3, seq)
    if a4_present:
        out += tx_pkt[24:30]
    if qos_off is not None:
        out += tx_pkt[qos_off:qos_off + 2]
    return out + ccmp_hdr + ct + u


def ccmp_decrypt(key: bytes, rx_pkt: bytes, pn: bytes, ta: bytes,
                 tag_len: int = 8) -> bytes:
    """Decrypt a CCMP-protected frame; returns the plaintext 802.11 frame.

    ``rx_pkt`` is the complete received frame including the 8-octet CCMP
    header; the header's PN must equal ``pn`` (the caller owns the replay
    window).  ``ta`` is the transmitter address (A2) the key is bound to.
    Raises :class:`ValueError` on PN mismatch or tag failure.  The
    returned frame keeps the received header bytes verbatim (PROTECTED
    bit included), as the kernel does before handing the frame up.
    """
    if len(rx_pkt) < 24 + 8 + tag_len:
        raise FrameError("frame too short for CCMP")
    fc, duration, a1, a2, a3, seq = struct.unpack_from("<HH6s6s6sH", rx_pkt, 0)
    a4_present = (fc & 0x0300) == 0x0300
    is_qos = _fc_is_qos_data(fc)
    qos_off: Optional[int] = (24 + (6 if a4_present else 0)
                              if is_qos else None)
    ccmp_off = (24 + (6 if a4_present else 0) + (2 if is_qos else 0))
    if len(rx_pkt) < ccmp_off + 8 + tag_len:
        raise FrameError("frame too short for CCMP")
    ccmp_hdr = rx_pkt[ccmp_off:ccmp_off + 8]
    body = rx_pkt[ccmp_off + 8:]
    if ccmp_header_to_pn(ccmp_hdr) != pn:
        raise CryptoError("CCMP header PN does not match the expected PN")
    qos_tid: Optional[int] = None
    if qos_off is not None:
        (qos_ctl,) = struct.unpack_from("<H", rx_pkt, qos_off)
        qos_tid = qos_ctl & 0x0F
    aad = ccmp_aad(rx_pkt, qos_tid)
    b0 = ccmp_b0(fc, ta, pn, qos_tid if qos_tid is not None else 0)
    nonce = ccmp_nonce(b0)
    payload = ccm_decrypt(key, nonce, body, aad, tag_len)
    return rx_pkt[:ccmp_off] + payload
