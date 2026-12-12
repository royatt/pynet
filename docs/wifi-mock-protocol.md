# pynet Wi-Fi mock: air-interface wire protocol

This document specifies the wire protocol between a QEMU guest running
OpenWrt (with a user-built mocked Wi-Fi driver) and `pynet`'s mock AP /
mock STA roles (`pynet.wifi`).  It is the contract for the guest-side
driver: everything the driver must produce, consume, or tolerate is
described here.  The Python implementation is the reference.

Scope (v1): **WPA2-PSK-CCMP** and **open** networks, AP and STA roles,
infrastructure (BSS) addressing only.  Out of scope: WPA3-SAE, 802.1X/EAP,
802.11ax/be, fragmentation/AMSDU, WDS/mesh (A4), RF medium simulation,
power save, 802.11h/TPC.

---

## 1. Transport and air framing

One **air link** is a connected `AF_UNIX` `SOCK_STREAM` socket pair.  One
endpoint belongs to the AP, the other to the guest's mocked driver (the
STA side).  In `socket_path` mode the AP listens on a filesystem path and
accepts one station link per connection; in `sock`/socketpair mode both
ends are pre-connected (used by in-process tests).

Frames on the link are **length-prefixed**:

```
+---------------------+------------------------+
| length: uint32, BE  | 802.11 frame (raw)     |
+---------------------+------------------------+
```

* `length` is the octet count of the 802.11 frame that follows (MAC
  header + body), big-endian.
* Maximum frame length: **4095** octets (`MAX_AIR_FRAME_LEN`).  Longer
  frames are a protocol violation — the receiver tears the link down.
* No FCS, no preamble, no PLCP: the raw 802.11 MAC frame only.  The
  mock adds no LLC/SNAP to user data (see §7.1) and none to EAPOL
  beyond what §5.1 specifies.
* Streams may interleave arbitrarily: readers must re-frame on the
  length prefix (`pynet.wifi.frames.AirDecoder` is the reference).

Both sides may send management frames, EAPOL and data frames on the same
link; there is no separate control channel.

## 2. 802.11 MAC header

Standard 24-octet header (32 with A4, 26 with QoS — the mock uses QoS
data, see §7.1), fields as on the wire:

| Field | Size | Notes |
|---|---|---|
| Frame control | 2 | little-endian bitfield (§2.1) |
| Duration/ID | 2 | little-endian; mock sends 0 |
| Address 1 | 6 | receiver (DA in infra) |
| Address 2 | 6 | transmitter (SA in infra) |
| Address 3 | 6 | per direction rules (§2.2) |
| Sequence control | 2 | little-endian; `(seq << 4) \| frag` |
| QoS control | 2 | present on QoS data only, value 0 |
| Address 4 | 6 | never (no WDS/A4 in v1) |

### 2.1 Frame control bits (wire values)

```
FCTL_TODS       0x0100   FCTL_FROMDS    0x0200
FCTL_MOREFRAGS  0x0400   FCTL_RETRY     0x0800
FCTL_PM         0x1000   FCTL_MOREDATA  0x2000
FCTL_PROTECTED  0x4000   FCTL_ORDER     0x8000

type:   mgmt 0x0000   data 0x0008
subtypes (FC bits): assoc req 0x0000, assoc resp 0x0010, probe req
0x0040, probe resp 0x0050, beacon 0x0080, disassoc 0x00A0, auth 0x00B0,
deauth 0x00C0, action 0x00D0; QoS data is type=data with the QoS bit
0x0080 set ((fc & 0x008c) == 0x0088).
```

The mock sets `FCTL_PROTECTED` on every CCMP-encrypted data frame and
clears it on open-network frames; the receiver **must** gate on it
(§7.4–§7.5).
`FCTL_MOREDATA`/power-save bits are never used.

### 2.2 Infrastructure addressing (no A4)

| Direction | DS bits | A1 | A2 | A3 |
|---|---|---|---|---|
| STA → AP (ToDS) | TODS | BSSID | STA addr | Ethernet DA |
| AP → STA (FromDS) | FROMDS | Ethernet DA | BSSID | Ethernet SA |

Broadcast/multicast from the AP uses the same FromDS form (A1 = the
Ethernet destination, multicast bit set).  The Ethernet payload is the
full Ethernet II frame (§7.1).

### 2.3 Sequence numbers

Each transmitter keeps its own 12-bit sequence counter, incremented per
frame (all types share it).  The mock does not require sequence
correctness from peers and never retransmits; the guest driver should
increment per frame and may reset on (re)connection.

## 3. Connection sequence — secured network (WPA2-PSK-CCMP)

```
STA                                AP
 |---- (passive scan) ------------->|   beacon every beacon_interval
 |<=== beacon (SSID, RSN IE) =======|
 |---- auth (open system, t=0) ---->|
 |<=== auth resp (status 0) ========|
 |---- assoc req (RSN IE) --------->|
 |<=== assoc resp (status 0, AID,   |
 |      rates, RSN IE) =============|
 |<=== M1 (EAPOL-Key, ANonce) ======|   replay counter 0
 |---- M2 (SNonce, RSN IE) -------->|
 |<=== M3 (GTK key data) ==========|   replay counter 1
 |---- M4 =========================>|
 |          [secured: CCMP data]    |
```

* **Beacons** carry the RSN IE (secured) or no RSN IE (open, §4).  Probe
  requests/responses use the same IE set; the mock STA does passive scan
  only.
* **Authentication**: open system (`auth_alg=0`, transaction 0, status 0).
  No shared-key auth in v1.
* **Association request**: capability, listen interval, SSID IE, supported
  rates, RSN IE.  The AP rejects on SSID mismatch or an RSN IE that
  lacks `AKM_PSK (00-0f-ac:2)` or `CIPHER_CCMP (00-0f-ac:4)`.
* **Association response**: capability, status 0, AID (from 1), supported
  rates, and the AP's RSN IE.  A WPA-configured station that sees no RSN
  IE here must fail the association (the mock STA does).
* Beacons stop for a link once that station associates; beacons go only
  to unassociated links (destined for the authenticated station address,
  or broadcast while it is unknown).

Default parameters: SSID `pynet-mock`, passphrase `pynet-pass`,
BSSID = random locally-administered unicast MAC, rates
`0x82 0x84 0x8b 0x96`, capability 0x0011, group cipher TKIP
(`00-0f-ac:2`), pairwise CCMP, AKM PSK, key index 0.

## 4. Open network

`passphrase=None` on both sides:

* Beacons/probe responses/association responses carry **no RSN IE**.
* Association gates on SSID only; on status 0 the station is usable
  immediately — **no EAPOL, no 4-way handshake**.
* Data frames are plain (no `FCTL_PROTECTED`, no CCMP header).  A
  PROTECTED frame on an open BSS is dropped by both sides.
* A WPA-configured station against an open AP: the association response
  has no RSN IE → the station must tear down (fail fast, not wait for M1).

## 5. EAPOL-Key frames (4-way handshake)

### 5.1 Encapsulation in data frames

EAPOL travels in QoS data frames (ToDS for STA→AP, FromDS for AP→STA,
§2.2 addressing).  The frame body is the LLC/SNAP-wrapped EAPOL frame:

```
AA AA 03 00 00 00 88 8E  ||  EAPOL frame
```

(`LLC_SNAP_EAPOL`.)  A data frame whose body does not start with this
prefix is user traffic (§7.1).  The receiver strips the 8-octet prefix
to obtain the EAPOL frame.

### 5.2 EAPOL-Key layout

Header (4 octets): `version=2` (1 octet), `type=3` (Key) (1 octet),
`body_length` uint16 BE (2 octets).  Body = hostap
`struct wpa_eapol_key`: a fixed 77-octet prefix (descriptor type ..
key ID), then the MIC, then the key data.  Offsets from the start of
the EAPOL frame; multi-octet scalars are big-endian, octet arrays are
copied verbatim:

| Offset | Field | Size |
|---|---|---|
| 0 | version | 1 |
| 1 | type (3 = Key) | 1 |
| 2 | body length | 2 BE |
| 4 | descriptor type (1 = RSN) | 1 |
| 5 | key info | 2 BE |
| 7 | key length | 2 BE |
| 9 | replay counter (BE64 integer) | 8 |
| 17 | key nonce (ANonce/SNonce) | 32 |
| 49 | key IV | 16 |
| 65 | key RSC (BE64 integer) | 8 |
| 73 | key ID | 8 |
| 81 | key MIC | 16 |
| 97 | key data length | 2 BE |
| 99 | key data | variable |

The MIC sits at offset **4 + 77 = 81** (16 octets; there is no separate
MIC-length field on the wire — the length is implied by the suite).
Key data follows the 2-octet length field at offset 97.

### 5.3 Per-message field values

| | M1 (AP→STA) | M2 (STA→AP) | M3 (AP→STA) | M4 (STA→AP) |
|---|---|---|---|---|
| key_info | `0x008a` | `0x010a` | `0x13ca` | `0x030a` |
| key length | 16 | 0 | 16 | 0 |
| replay counter | 0 | echoes M1 (= 0) | 1 | echoes M3 (= 1) |
| nonce | ANonce | SNonce | ANonce | all zeros |
| key data | empty | RSN IE verbatim | AES-KWP-wrapped RSN IE ‖ GROUPKEY KDE | empty |

The mock's wire replay counters are 0 for M1 and 1 for M3; each message
echoes the counter of its predecessor verbatim (BE64).

Flag decode: `0x0008` KEY_TYPE (1 = pairwise), `0x0040` INSTALL,
`0x0080` ACK, `0x0100` MIC, `0x0200` SECURE, `0x1000` ENCR_KEY_DATA;
bits 0–2 are the key descriptor type/version (value `2` = RSN, OR'd in
by the builders).  M3 key data: `RSN IE ‖ [KEYID KDE] ‖ GROUPKEY KDE`,
0xdd-padded to an 8-octet boundary (hostap `__wpa_send_eapol` rule: no
marker when already aligned), then AES-KWP (RFC 3394, default wrapping
key = KEK) wrapped.  GROUPKEY KDE = EID 221, selector `00-0f-ac:01`,
key index byte, 0, GTK.

### 5.4 MIC

`MIC = HMAC-SHA1(KCK, EAPOL frame with the 16-octet MIC field zeroed)[:16]`,
computed over the whole EAPOL frame starting at the version byte (hostap
hashes an `os_zalloc`-ed buffer).  Both sides verify every received MIC;
a mismatch aborts the handshake (mock records the error and goes down).

## 6. Key derivation (hostap-exact)

* `PMK = PBKDF2-HMAC-SHA1(passphrase, salt=SSID, 4096 iterations, 32)`.
* `PTK = P_SHA1(PMK, "Pairwise key expansion", seed)` split
  `KCK(16) ‖ KEK(16) ‖ TK(16)`.  Seed (76 octets) = min/max-ordered
  address pair ‖ min/max-ordered nonce pair: `min(AA,SPA) ‖ max(AA,SPA) ‖
  min(ANonce,SNonce) ‖ max(ANonce,SNonce)` where "min/max" is memcmp
  order (`os_memcmp(a,b) < 0` puts a first).
* `GTK = P_SHA1(GMK, "Group key expansion", seed)` truncated to 16;
  seed = 78-octet zeroed buffer `AA(6) ‖ GNonce(32) ‖ NTP-timestamp(8)
  ‖ random(16)` (the random part defaults to `gtk_len` octets; the rest
  of the buffer stays zero).  The guest never derives the GTK from the
  GMK in mock topologies — it receives it in M3.
* `PMKID = HMAC-SHA1(PMK, "PMK Name" ‖ AA ‖ SPA)[:16]` (not sent for PSK).
* RSN IE payload: `version LE16=1 ‖ group cipher ‖ pairwise count LE16 ‖
  list ‖ akm count LE16 ‖ list ‖ capability LE16 ‖ [pmkid count + list]`.
  Selectors are big-endian `00-0f-ac:xx`.

## 7. CCMP data path (secured networks)

### 7.1 Frame shape

User traffic is a **QoS data frame** (`(fc & 0x008c) == 0x0088`,
QoS control = 0) with `FCTL_PROTECTED` set, §2.2 addressing, body:

```
CCMP header (8) ‖ Ethernet II frame (payload)
```

No LLC/SNAP on user data — the payload after the CCMP header is the
complete Ethernet II frame exactly as it appeared on the wired side.

### 7.2 CCMP header and PN rules

8-octet header (kernel `ccmp_pn2hdr`), with the 6-octet big-endian PN
(`pn[0]` most significant):

```
[pn5, pn4, 0x00, 0x20 | key_id<<6, pn3, pn2, pn1, pn0]
```

* **PN convention: increment-before-use** — the first data frame on a
  key carries PN = 1, each subsequent frame increments by 1.  TX and RX
  counters are independent per key.
* Encryption/decryption is AES-CCMP (128-bit key, 8-octet MIC/tag) per
  the kernel's CCM construction: B0 = `0x01 ‖ (qos_tid | mgmt<<4) ‖
  TA(6) ‖ PN(6)` padded, nonce = B0[1:14], AAD = raw A (masked frame
  control with PROTECTED set, RETRY/PM/MOREDATA cleared, subtype bits
  cleared for data, ORDER cleared for QoS data; addresses A1|A2|A3 on
  wire; sequence keeps only the fragment nibble; +2 for QoS).  `TA` is
  the transmitter address (A2).
* **Replay check**: kernel-style 64-packet sliding window per receive
  key (TK window and GTK window are separate on the STA).  A frame whose
  PN is already seen, or older than the window, is dropped (counted, not
  fatal).  TX must never reuse a PN on a key.

### 7.3 Key selection (STA receiver)

* `A1 == station addr` (unicast) → decrypt under **TK**, TK replay window.
* Otherwise (broadcast/multicast A1) → decrypt under **GTK**, GTK window.

### 7.4 AP behavior (hub)

* STA→AP: PROTECTED gate → session secured check → replay window →
  CCMP decrypt with the station's TK → Ethernet payload bridged to the
  wired side (§8).  Decrypt/replay failures are counted, never fatal.
* Wired→air: Ethernet destination byte 0 bit 0 set (multicast/broadcast)
  → fan out to **every** associated+secured station under the GTK with a
  **shared per-BSS PN counter** (one counter for all stations, one
  increment per fanout frame).  Unicast → the single station whose
  address matches, under its TK with that station's TX PN counter.
  Unknown unicast → dropped (counted).  No MAC learning, no filtering,
  no intra-BSS switching.

### 7.5 Open-network data path

Identical shape minus crypto: no CCMP header, `FCTL_PROTECTED` clear,
payload is the Ethernet II frame.  PROTECTED frames are dropped by both
sides (counted).

## 8. Wired side (uplink) — harness contract

The AP/STA can bridge to a wired endpoint (`Uplink`): either a raw TAP
file descriptor (one `read` = one unpadded Ethernet frame, v1 bridge
convention) or a connected `AF_UNIX SOCK_DGRAM` socket pair (datagram
boundaries preserved).  Semantics:

* Air→wired: one decrypted (or plain) Ethernet frame per datagram/read.
* Wired→air: one Ethernet frame per datagram/read, fanned out per §7.4.
* Backpressure: a full wired buffer drops the frame and bumps a counter
  (`data_dropped`); it never blocks or kills the event loop.  Test
  harnesses must drain concurrently (see §9).
* The endpoint is caller-owned in tests; `stop()` closes it.

## 9. Throughput expectations

The reference Python implementation sustains **~25 Mbps** in-process
(400 × 1500-byte frames, both directions, zero drops) on a laptop-class
CPU; the project target is **≥10 Mbps** for OpenWrt bridge-mode
exercises.  The bottleneck is the Python event loop + AES via the
`cryptography` library, not the wire format.  Guidance for the guest
harness:

* Drain the wired side **concurrently** with sending (a reader thread or
  interleaved polls); the default AF_UNIX buffer (~208 KB) absorbs only
  ~140 full-size frames, and bursts beyond that are dropped by design.
* Pace in chunks (e.g. 25 frames, then drain) — the reference throughput
  test does exactly this and sees ~2.5× headroom over 10 Mbps.
* `tests/test_wifi_throughput.py` is the executable version of this
  section.

## 10. Guest driver integration notes

* The mocked driver presents a standard Linux netdev (e.g. `wlan0`) to
  OpenWrt; the bridge (`br-lan`) then does what it would with any port.
  Everything above the MAC layer is real kernel traffic — pynet only
  replaces the radio.
* The driver owns: air framing (§1), MAC header construction (§2),
  beacon-driven association (§3/§4), the supplicant side of the 4-way
  handshake (§5, via wpa_supplicant with the mock driver, or an
  embedded supplicant), and CCMP (§7).  It does **not** implement
  retransmission, aggregation, power save, or rate control — the mock
  link is lossless and unlimited.
* Recommended split: `wpa_supplicant` untouched (it already speaks the
  exact EAPOL/CCMP this spec describes); the mock driver only needs to
  move frames between the netdev and the UNIX socket.
* Failure injection for negative tests: corrupt a CCMP tag (decrypt
  failure counter), resend a frame (replay counter), clear the PROTECTED
  bit on a secured BSS (drop counter) — all counters are exposed on the
  mock AP/STA objects.
