"""WPA2 4-way handshake builder tests.

Golden-layout tests build with ``kck=None`` (zero MIC field) and pin every
byte offset; MIC semantics are then verified against an independent
stdlib :mod:`hmac` reference over the frame with the MIC field zeroed.
"""
import hmac
import socket

import pytest

from pynet.wifi import crypto, handshake, keys
from pynet.wifi.client import _STATE_M3, _STATE_SECURED, MockSTA
from pynet.wifi.frames import (
    EAPOL_KEY_TYPE_RSN,
    KEYDATA_KEY_ID,
    build_ie,
    unwrap_eapol_80211,
)
from pynet.wifi.role import AirSocket

AA = bytes.fromhex("0200000000aa")
STA_ADDR = bytes.fromhex("0200000000bb")
PMK = bytes(range(32))
ANONCE = b"\xaa" * 32
SNONCE = b"\xbb" * 32
REPLAY1 = b"\x00" * 7 + b"\x01"
REPLAY2 = b"\x00" * 7 + b"\x02"
KCK = bytes(range(16))
KEK = bytes(range(16, 32))
RSN_IE = keys.build_rsn_ie()
GTK = bytes(range(16))

# Field offsets inside a full EAPOL-Key frame (4-octet EAPOL header + body)
_OFF_TYPE = 4
_OFF_KEY_INFO = 5
_OFF_KEY_LENGTH = 7
_OFF_REPLAY = 9
_OFF_NONCE = 17
_OFF_KEY_IV = 49
_OFF_RSC = 65
_OFF_KEY_ID = 73
_OFF_MIC = 81
_OFF_KDLEN = 97
_OFF_KEY_DATA = 99


def reference_mic(kck: bytes, frame: bytes) -> bytes:
    """Independent stdlib-HMAC reference for the EAPOL-Key MIC."""
    return hmac.new(kck, frame, "sha1").digest()[:16]


def zero_mic(frame: bytes) -> bytes:
    return frame[:_OFF_MIC] + b"\x00" * 16 + frame[_OFF_MIC + 16:]


def ki(frame: bytes) -> int:
    return int.from_bytes(frame[_OFF_KEY_INFO:_OFF_KEY_INFO + 2], "big")


def kl(frame: bytes) -> int:
    return int.from_bytes(frame[_OFF_KEY_LENGTH:_OFF_KEY_LENGTH + 2], "big")


# ---------------------------------------------------------------------------
# Golden layouts (kck=None -> zero MIC field)
# ---------------------------------------------------------------------------

def test_m1_golden_layout():
    m1 = handshake.build_m1(ANONCE, REPLAY1)
    assert len(m1) == 99
    # EAPOL header: wire version 1, type 3 (Key), body length 95 (BE16)
    assert m1[:4] == bytes.fromhex("0103005f")
    assert m1[_OFF_TYPE] == EAPOL_KEY_TYPE_RSN
    assert ki(m1) == 0x008A          # ACK | KEY_TYPE | RSN descriptor v2
    assert kl(m1) == 16
    assert m1[_OFF_REPLAY:_OFF_REPLAY + 8] == REPLAY1
    assert m1[_OFF_NONCE:_OFF_NONCE + 32] == ANONCE
    assert m1[_OFF_KEY_IV:_OFF_MIC] == b"\x00" * 32  # iv + rsc + key_id
    assert m1[_OFF_MIC:_OFF_MIC + 16] == b"\x00" * 16  # zeroed MIC
    assert m1[_OFF_KDLEN:_OFF_KDLEN + 2] == b"\x00\x00"
    assert len(m1) == _OFF_KEY_DATA  # empty key data


def test_m2_golden_layout_demo_key_length():
    m2 = handshake.build_m2(None, SNONCE, REPLAY1, RSN_IE, key_length=0x0010)
    assert len(m2) == 99 + len(RSN_IE)
    assert ki(m2) == 0x010A          # KEY_TYPE | MIC | ver2
    assert kl(m2) == 0x0010
    assert m2[_OFF_REPLAY:_OFF_REPLAY + 8] == REPLAY1  # echoes M1
    assert m2[_OFF_NONCE:_OFF_NONCE + 32] == SNONCE
    assert m2[_OFF_MIC:_OFF_MIC + 16] == b"\x00" * 16
    assert m2[_OFF_KEY_DATA:] == RSN_IE  # RSN IE verbatim, unencrypted


def test_m2_default_key_length_is_zero():
    m2 = handshake.build_m2(None, SNONCE, REPLAY1, RSN_IE)
    assert kl(m2) == 0  # current hostap RSN behaviour


def test_m4_golden_layout():
    m4 = handshake.build_m4(None, REPLAY2)
    assert len(m4) == 99
    assert ki(m4) == 0x030A          # (M3 SECURE) | KEY_TYPE | MIC | ver2
    assert kl(m4) == 0
    assert m4[_OFF_REPLAY:_OFF_REPLAY + 8] == REPLAY2  # echoes M3
    assert m4[_OFF_NONCE:_OFF_NONCE + 32] == b"\x00" * 32
    assert m4[_OFF_MIC:_OFF_MIC + 16] == b"\x00" * 16
    assert m4[_OFF_KDLEN:_OFF_KDLEN + 2] == b"\x00\x00"


# ---------------------------------------------------------------------------
# MIC semantics
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("builder,extra", [
    ("m2", (KCK, SNONCE, REPLAY1, RSN_IE)),
    ("m3", (KCK, KEK, ANONCE, REPLAY2, RSN_IE, GTK)),
    ("m4", (KCK, REPLAY2)),
])
def test_mic_over_zeroed_frame(builder, extra):
    frame = getattr(handshake, f"build_{builder}")(*extra)
    assert frame[_OFF_MIC:_OFF_MIC + 16] != b"\x00" * 16
    assert frame[_OFF_MIC:_OFF_MIC + 16] == reference_mic(KCK, zero_mic(frame))


def test_mic_field_offset_pinned():
    # kck=None leaves the 16-octet MIC field zeroed at offset 81
    m2 = handshake.build_m2(None, SNONCE, REPLAY1, RSN_IE)
    assert m2[_OFF_MIC:_OFF_MIC + 16] == b"\x00" * 16
    m2k = handshake.build_m2(KCK, SNONCE, REPLAY1, RSN_IE)
    assert m2k[:_OFF_MIC] == m2[:_OFF_MIC]  # only the MIC differs


# ---------------------------------------------------------------------------
# M3 composition: RSN IE || [KEYID KDE] || GROUPKEY KDE -> pad -> KWP
# ---------------------------------------------------------------------------

def test_m3_key_info_and_fields():
    m3 = handshake.build_m3(KCK, KEK, ANONCE, REPLAY2, RSN_IE, GTK)
    assert ki(m3) == 0x13CA  # ENCR|SECURE|MIC|ACK|INSTALL|KEY_TYPE|ver2
    assert kl(m3) == 16
    assert m3[_OFF_REPLAY:_OFF_REPLAY + 8] == REPLAY2
    assert m3[_OFF_NONCE:_OFF_NONCE + 32] == ANONCE
    assert m3[_OFF_RSC:_OFF_RSC + 8] == b"\x00" * 8  # zeroed group seq
    assert m3[_OFF_KEY_ID:_OFF_KEY_ID + 8] == b"\x00" * 8


def test_m3_kwp_wrapping():
    m3 = handshake.build_m3(KCK, KEK, ANONCE, REPLAY2, RSN_IE, GTK)
    kdlen = int.from_bytes(m3[_OFF_KDLEN:_OFF_KDLEN + 2], "big")
    # RSN IE (20) + GROUPKEY KDE (24) = 44 -> pad 4 -> 48 -> KWP +8 = 56
    assert kdlen == 56
    padded = keys.pad_key_data(RSN_IE + keys.build_group_key_kde(GTK),
                               encrypt=True)
    assert len(padded) == 48
    assert crypto.aes_key_unwrap(KEK, m3[_OFF_KEY_DATA:]) == padded


def test_m3_ext_key_id_kde():
    m3 = handshake.build_m3(KCK, KEK, ANONCE, REPLAY2, RSN_IE, GTK,
                            ext_key_id=True)
    kdlen = int.from_bytes(m3[_OFF_KDLEN:_OFF_KDLEN + 2], "big")
    # RSN (20) + KEYID KDE (8) + GROUPKEY KDE (24) = 52 -> pad 4 -> 56 -> 64
    assert kdlen == 64
    keyid_kde = build_ie(221, KEYDATA_KEY_ID + bytes([0, 0]))
    padded = keys.pad_key_data(RSN_IE + keyid_kde
                               + keys.build_group_key_kde(GTK),
                               encrypt=True)
    assert crypto.aes_key_unwrap(KEK, m3[_OFF_KEY_DATA:]) == padded


def test_m3_rsc_param():
    rsc = b"\x00" * 7 + b"\x05"
    m3 = handshake.build_m3(KCK, KEK, ANONCE, REPLAY2, RSN_IE, GTK, rsc=rsc)
    assert m3[_OFF_RSC:_OFF_RSC + 8] == rsc


def test_m3_guards():
    with pytest.raises(ValueError):
        handshake.build_m3(KCK, KEK, ANONCE[:31], REPLAY2, RSN_IE, GTK)
    with pytest.raises(ValueError):
        handshake.build_m3(KCK, KEK[:8], ANONCE, REPLAY2, RSN_IE, GTK)


# ---------------------------------------------------------------------------
# Overrides and guards
# ---------------------------------------------------------------------------

def test_key_info_override_not_or_ed():
    m1 = handshake.build_m1(ANONCE, REPLAY1, key_info=0x1234)
    assert ki(m1) == 0x1234  # explicit value used verbatim


def test_version_override_or_ed_into_key_info():
    m1 = handshake.build_m1(ANONCE, REPLAY1, version=1)
    assert m1[0] == 1                # EAPOL version byte
    assert ki(m1) == 0x0088 | 1      # flags | version


def test_replay_counter_passthrough():
    # Builders copy the replay counter verbatim; the caller owns the
    # echo semantics (M2 echoes M1, M4 echoes M3).
    m2 = handshake.build_m2(None, SNONCE, b"\xff" * 8, RSN_IE)
    assert m2[_OFF_REPLAY:_OFF_REPLAY + 8] == b"\xff" * 8


def test_nonce_guards():
    with pytest.raises(ValueError):
        handshake.build_m1(ANONCE[:31], REPLAY1)
    with pytest.raises(ValueError):
        handshake.build_m2(None, SNONCE[:31], REPLAY1, RSN_IE)
    with pytest.raises(ValueError):
        handshake.build_m3(None, KEK, ANONCE[:31], REPLAY2, RSN_IE, GTK)


def test_m1_kde_param():
    kde = keys.build_pmkid_kde(bytes(range(16)))
    m1 = handshake.build_m1(ANONCE, REPLAY1, kde=kde)
    assert m1[_OFF_KEY_DATA:] == kde
    assert len(m1) == 99 + len(kde)


# ---------------------------------------------------------------------------
# Client state machine: descriptor gating of EAPOL-Key frames
# ---------------------------------------------------------------------------

def _eapol_from_sent(frame: bytes) -> bytes:
    """Pull the EAPOL body back out of a captured 802.11 data frame."""
    eapol = unwrap_eapol_80211(frame[24:])  # plain data-frame header
    assert eapol is not None
    return eapol


def test_m1_retransmit_in_m3_state_resends_m2():
    # An M1 retransmit (the AP never saw our M2) must not be misread as M3:
    # the STA stays in the M3 state, records no error, and resends M2
    # echoing the retransmit's replay counter.  A genuine M3 (carrying
    # MIC|INSTALL|SECURE) then still completes the handshake.
    a, b = socket.socketpair()
    sta = MockSTA(sock=b, addr=STA_ADDR)
    sta._link = AirSocket(b)
    sta.ap_addr = AA
    sta.pmk = PMK
    sta.kck, sta.kek = KCK, KEK
    sta.snonce = SNONCE
    sta.state = _STATE_M3
    sent = []
    sta.hooks.add("send", sent.append)
    try:
        sta._handle_eapol(handshake.build_m1(ANONCE, REPLAY1))
        assert sta.state == _STATE_M3   # not torn down, not completed
        assert sta.error is None        # not misread as a bad-M3
        assert len(sent) == 1           # exactly one frame out: the M2
        m2 = _eapol_from_sent(sent[0])
        assert ki(m2) == 0x010A         # KEY_TYPE | MIC | ver2
        assert m2[_OFF_REPLAY:_OFF_REPLAY + 8] == REPLAY1  # echoes M1

        sta._handle_eapol(
            handshake.build_m3(KCK, KEK, ANONCE, REPLAY2, RSN_IE, GTK))
        assert sta.state == _STATE_SECURED
        assert sta.gtk == GTK
        assert len(sent) == 2
        m4 = _eapol_from_sent(sent[1])
        assert m4[_OFF_REPLAY:_OFF_REPLAY + 8] == REPLAY2  # echoes M3
    finally:
        sta.stop()
        a.close()
