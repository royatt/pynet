"""WPA2 key-derivation and RSN IE/KDE builder tests.

Cross-checks: PMK against the stdlib :mod:`hashlib` PBKDF2, PTK/GTK/PMKID
against independent stdlib :mod:`hmac` reference implementations of the
IEEE 802.11i PRF-X, and the IE/KDE builders against byte-exact golden
layouts.
"""
import hashlib
import hmac
import struct

import pytest

from pynet.wifi import keys
from pynet.wifi.frames import (
    AKM_PSK,
    CIPHER_CCMP,
    CIPHER_TKIP,
    EID_RSN,
    EID_VENDOR_SPECIFIC,
    KEYDATA_GROUP_KEY,
    KEYDATA_PMKID,
)

AA = bytes.fromhex("0200000000aa")
SPA = bytes.fromhex("0200000000bb")
ANONCE = b"\xaa" * 32
SNONCE = b"\xbb" * 32


def _reference_prf(key: bytes, label: bytes, data: bytes, n: int) -> bytes:
    """Independent stdlib-HMAC IEEE 802.11i PRF-X reference.

    ``R = HMAC-SHA1(key, label || 0x00 || data || counter)`` for
    ``counter = 0, 1, 2, ...``, truncated to ``n`` octets.
    """
    prefix = label + b"\x00" + data
    out = b""
    counter = 0
    while len(out) < n:
        out += hmac.new(key, prefix + bytes([counter]), "sha1").digest()
        counter = (counter + 1) & 0xFF
    return out[:n]


# ---------------------------------------------------------------------------
# PMK
# ---------------------------------------------------------------------------

def test_derive_pmk_matches_stdlib_pbkdf2():
    pmk = keys.derive_pmk("secret-pass", b"test-ssid")
    expected = hashlib.pbkdf2_hmac("sha1", b"secret-pass", b"test-ssid",
                                   4096, 32)
    assert pmk == expected


def test_derive_pmk_deterministic_and_sized():
    a = keys.derive_pmk("pass", b"ssid")
    b = keys.derive_pmk("pass", b"ssid")
    assert a == b and len(a) == 32


def test_derive_pmk_ssid_sensitive():
    assert keys.derive_pmk("pass", b"a") != keys.derive_pmk("pass", b"b")


# ---------------------------------------------------------------------------
# PTK
# ---------------------------------------------------------------------------

def test_derive_ptk_seed_ordering_and_split():
    pmk = bytes(range(32))
    kck, kek, tk = keys.derive_ptk(pmk, AA, SPA, ANONCE, SNONCE)
    # AA < SPA and ANONCE < SNONCE: seed = AA || SPA || ANONCE || SNONCE
    ref = _reference_prf(pmk, b"Pairwise key expansion",
                         AA + SPA + ANONCE + SNONCE, 48)
    assert (kck, kek, tk) == (ref[:16], ref[16:32], ref[32:])
    assert len(kck) == len(kek) == len(tk) == 16


def test_derive_ptk_address_order_is_symmetric():
    pmk = bytes(range(32))
    a = keys.derive_ptk(pmk, AA, SPA, ANONCE, SNONCE)
    b = keys.derive_ptk(pmk, SPA, AA, ANONCE, SNONCE)
    assert a == b


def test_derive_ptk_nonce_order_is_symmetric():
    pmk = bytes(range(32))
    a = keys.derive_ptk(pmk, AA, SPA, ANONCE, SNONCE)
    b = keys.derive_ptk(pmk, AA, SPA, SNONCE, ANONCE)
    assert a == b


def test_derive_ptk_uses_memcmp_ordering():
    # 0x02... < 0x02... is decided by the first differing octet; make sure
    # a byte-wise (not memcmp-style) comparison would differ.
    aa = bytes.fromhex("0200000000aa")
    spa = bytes.fromhex("0200000000ab")  # differs only in the last octet
    pmk = bytes(range(32))
    ref = _reference_prf(pmk, b"Pairwise key expansion",
                         aa + spa + ANONCE + SNONCE, 48)
    kck, _, _ = keys.derive_ptk(pmk, aa, spa, ANONCE, SNONCE)
    assert kck == ref[:16]


def test_derive_ptk_guards():
    pmk = bytes(range(32))
    with pytest.raises(ValueError):
        keys.derive_ptk(b"", AA, SPA, ANONCE, SNONCE)
    with pytest.raises(ValueError):
        keys.derive_ptk(pmk, b"\x00" * 5, SPA, ANONCE, SNONCE)
    with pytest.raises(ValueError):
        keys.derive_ptk(pmk, AA, SPA, ANONCE[:31], SNONCE)
    with pytest.raises(ValueError):
        keys.derive_ptk(pmk, AA, SPA, ANONCE, SNONCE[:31])


# ---------------------------------------------------------------------------
# GTK + NTP time
# ---------------------------------------------------------------------------

def test_ntptime_bytes_epoch():
    assert keys.ntptime_bytes(0.0) == struct.pack(">Q", 2208988800 << 32)


def test_ntptime_bytes_fraction():
    assert keys.ntptime_bytes(1.5) == \
        struct.pack(">Q", ((2208988800 + 1) << 32) | 0x80000000)


def test_derive_gtk_seed_layout():
    gmk = bytes(range(16))
    gnonce = b"\x01" * 32
    time_b = b"\x02" * 8
    rand = b"\x03" * 16
    gtk = keys.derive_gtk(gmk, AA, gnonce, 16, time_b, rand)
    seed = bytearray(78)
    seed[0:6] = AA
    seed[6:38] = gnonce
    seed[38:46] = time_b
    seed[46:62] = rand
    ref = _reference_prf(gmk, b"Group key expansion", bytes(seed), 16)
    assert gtk == ref


def test_derive_gtk_truncation():
    gmk = bytes(range(16))
    gnonce = b"\x01" * 32
    time_b = b"\x02" * 8
    rand = b"\x03" * 8
    gtk = keys.derive_gtk(gmk, AA, gnonce, 8, time_b, rand)
    seed = bytearray(78)
    seed[0:6] = AA
    seed[6:38] = gnonce
    seed[38:46] = time_b
    seed[46:54] = rand
    ref = _reference_prf(gmk, b"Group key expansion", bytes(seed), 8)
    assert gtk == ref


def test_derive_gtk_deterministic_with_injection():
    gmk = bytes(range(16))
    gnonce = b"\x01" * 32
    a = keys.derive_gtk(gmk, AA, gnonce, 16, b"\x02" * 8, b"\x03" * 16)
    b = keys.derive_gtk(gmk, AA, gnonce, 16, b"\x02" * 8, b"\x03" * 16)
    assert a == b


def test_derive_gtk_guards():
    gmk = bytes(range(16))
    gnonce = b"\x01" * 32
    with pytest.raises(ValueError):
        keys.derive_gtk(gmk, b"\x00" * 5, gnonce)
    with pytest.raises(ValueError):
        keys.derive_gtk(gmk, AA, gnonce[:31])
    with pytest.raises(ValueError):
        keys.derive_gtk(gmk, AA, gnonce, 0)
    with pytest.raises(ValueError):
        keys.derive_gtk(gmk, AA, gnonce, 65)
    with pytest.raises(ValueError):
        keys.derive_gtk(gmk, AA, gnonce, 16, b"\x00" * 7)
    with pytest.raises(ValueError):
        keys.derive_gtk(gmk, AA, gnonce, 8, b"\x00" * 8, b"\x01" * 9)


# ---------------------------------------------------------------------------
# PMKID
# ---------------------------------------------------------------------------

def test_compute_pmkid():
    pmk = bytes(range(32))
    expected = hmac.new(pmk, b"PMK Name" + AA + SPA, "sha1").digest()[:16]
    assert keys.compute_pmkid(pmk, AA, SPA) == expected


def test_compute_pmkid_address_order_matters():
    pmk = bytes(range(32))
    assert keys.compute_pmkid(pmk, AA, SPA) != \
        keys.compute_pmkid(pmk, SPA, AA)


def test_compute_pmkid_guards():
    with pytest.raises(ValueError):
        keys.compute_pmkid(b"", AA, SPA)
    with pytest.raises(ValueError):
        keys.compute_pmkid(bytes(range(32)), b"\x00" * 5, SPA)


# ---------------------------------------------------------------------------
# RSN IE
# ---------------------------------------------------------------------------

def test_build_rsn_ie_demo_golden():
    """Classic hostap WPA2-PSK/CCMP beacon IE: 20-octet payload, capability
    field always present (hostap emits it unconditionally)."""
    ie = keys.build_rsn_ie()
    assert ie.hex() == ("3014"
                        "0100"          # version 1
                        "000fac02"      # group cipher: TKIP
                        "0100" "000fac04"  # 1 pairwise: CCMP
                        "0100" "000fac02"  # 1 AKM: PSK
                        "0000")         # capability 0


def test_build_rsn_ie_pmkids():
    pmkid = bytes(range(16))
    ie = keys.build_rsn_ie(pmkids=[pmkid])
    assert ie[0] == EID_RSN and ie[1] == len(ie) - 2
    payload = ie[2:]
    assert payload[-18:-16] == b"\x01\x00"  # pmkid count
    assert payload[-16:] == pmkid


def test_build_rsn_ie_custom_selectors():
    ie = keys.build_rsn_ie(group_cipher=CIPHER_CCMP,
                           pairwise=(CIPHER_CCMP, CIPHER_TKIP),
                           akms=(AKM_PSK,), capability=0x0004)
    parsed = keys.parse_rsn_ie(ie[2:])
    assert parsed["group_cipher"] == CIPHER_CCMP
    assert parsed["pairwise"] == [CIPHER_CCMP, CIPHER_TKIP]
    assert parsed["akms"] == [AKM_PSK]
    assert parsed["capability"] == 0x0004


def test_build_rsn_ie_guard_bad_selector():
    with pytest.raises(ValueError):
        keys.build_rsn_ie(group_cipher=b"\x00\x01\x02")


def test_parse_rsn_ie_roundtrip():
    pmkid = bytes(range(16))
    ie = keys.build_rsn_ie(pmkids=[pmkid], capability=0x0011)
    parsed = keys.parse_rsn_ie(ie[2:])
    assert parsed["version"] == 1
    assert parsed["group_cipher"] == CIPHER_TKIP
    assert parsed["pairwise"] == [CIPHER_CCMP]
    assert parsed["akms"] == [AKM_PSK]
    assert parsed["capability"] == 0x0011
    assert parsed["pmkids"] == [pmkid]


def test_parse_rsn_ie_guards():
    with pytest.raises(ValueError):
        keys.parse_rsn_ie(b"\x01\x00\x00")  # too short
    bad_version = struct.pack("<H", 2) + b"\x00" * 12
    with pytest.raises(ValueError):
        keys.parse_rsn_ie(bad_version)
    good = keys.build_rsn_ie()[2:]
    with pytest.raises(ValueError):
        keys.parse_rsn_ie(good + b"\x00")  # trailing garbage


# ---------------------------------------------------------------------------
# Vendor-specific KDEs and padding
# ---------------------------------------------------------------------------

def test_build_group_key_kde_bytes():
    gtk = bytes(range(16))
    kde = keys.build_group_key_kde(gtk, key_index=1)
    assert kde == (bytes([EID_VENDOR_SPECIFIC, 22])
                   + KEYDATA_GROUP_KEY
                   + bytes([1, 0])
                   + gtk)


def test_build_group_key_kde_guard():
    with pytest.raises(ValueError):
        keys.build_group_key_kde(bytes(range(16)), key_index=4)


def test_build_pmkid_kde_bytes():
    pmkid = bytes(range(16))
    kde = keys.build_pmkid_kde(pmkid)
    assert kde == (bytes([EID_VENDOR_SPECIFIC, 20])
                   + KEYDATA_PMKID
                   + pmkid)


def test_build_pmkid_kde_guard():
    with pytest.raises(ValueError):
        keys.build_pmkid_kde(b"\x00" * 15)


def test_pad_key_data_plaintext_path():
    assert keys.pad_key_data(b"abc", encrypt=False) == b"abc"


def test_pad_key_data_encrypt_path():
    # 44 octets (RSN IE + GROUPKEY KDE): pad 4 -> 0xdd marker + 3 zeros
    data = b"\x01" * 44
    assert keys.pad_key_data(data, encrypt=True) == data + b"\xdd\x00\x00\x00"
    # already 8-aligned: no padding at all (hostap rule)
    aligned = b"\x01" * 48
    assert keys.pad_key_data(aligned, encrypt=True) == aligned
    assert keys.pad_key_data(b"\x01" * 40, encrypt=True) == b"\x01" * 40
