# Changelog

All notable changes to this project are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

No release was tagged before 0.2.0; the pre-release development history
(2026-10-22 .. 2026-12-11) is summarized under [Unreleased-era
development](#pre-release-development-2026-10-22--2026-12-11).

## [0.3.3] - 2026-12-13

### Fixed

- **sha1_prf**: the WPA/WPA2 KDF implemented TLS P_hash (RFC 2246)
  instead of the IEEE 802.11i PRF-X -- `HMAC(key, label || 0x00 ||
  data || counter)`, counter-indexed and unchained.  Every real AP
  rejected the derived keystreams, so no WPA2 session ever
  completed; proven fixed against hostapd in a QEMU guest.
- **LLC/SNAP data framing**: 802.11 data frames now carry the
  Ethernet payload inside an RFC 1042 SNAP header (wrap on TX,
  lenient unwrap on RX, addresses rebuilt from the 802.11
  addressing); real kernels drop frames without the SNAP header.
- **parse_beacon** parsed its IEs from `body[8:]` instead of
  `body[12:]`, misreading beacon interval and capability as the
  first two IEs.
- **STA handshake**: open-system auth now uses transaction 1; the
  RSN check reads the beacon (hostapd omits the RSN IE from plain
  association responses); an M1 retransmit in the M3 state resends
  M2 instead of being misread as M3 and tearing down the session.

### Added

- **Packaged QEMU/OpenWrt e2e tests**
  (`tests/test_qemu_openwrt_wifi.py`): full WPA2 4-way handshake
  plus an encrypted ARP/ICMP data path against real hostapd in an
  OpenWrt guest under KVM, with a guest-side wmediumd ferry
  (`tests/data/qemu_ferry.py`); skips cleanly without qemu,
  `/dev/kvm` or a base image.

## [0.3.2] - 2026-12-13

### Added

- **pytest-repeat in dev extras**: the full suite is gated with
  `--count 5` (1575 tests); repetition catches interleaving flakes a
  single pass misses.

### Fixed

- **MockFirewall stream reassembly**: the loop sliced a frame as soon
  as its length was *decidable* from the header, without waiting for
  the remaining bytes -- a split write arriving as a lone partial recv
  was mis-framed (garbage verdict reply, then `FrameError` on the
  remainder and an early close).  It now waits until the buffer holds
  the full frame; pinned by a deterministic regression test that fails
  against the old loop.

## [0.3.1] - 2026-12-13

### Added

- **Child exec mode** (`X`): `pynet.netns.child_exec(ctl, argv)` tells a
  rootless endpoint child to replace its process image with an arbitrary
  command after namespace setup.  The iperf3 e2e test now drives the
  stock `pynet._endpoint_child` this way; the duplicated
  `tests/iperf_child.py` variant is gone and the test no longer
  monkeypatches a private attribute.

### Fixed

- **Order-independent shutdown**: `MockSTA.stop()` no longer races a
  peer-closed air link into `error` ("air peer closed the link") when
  the AP is stopped first -- the client now treats air-link EOF as
  routine link management, matching the AP side.  Caught by
  `tools/smoke_wifi_ap.py` failing ~50% of runs.

## [0.3.0] - 2026-12-12

### Added

- **End-to-end iperf3 test** (`tests/test_netns_wifi_iperf.py`): a real
  iperf3 session between two rootless network-namespace endpoints
  joined by the mock WPA2-PSK/CCMP air link, with a vendored static
  iperf3 3.16 (`tests/data/iperf3`, provenance in `tests/data/README.md`)
  for reproducible CI.
- **Dev tooling in-repo**: `tools/smoke_wifi_ap.py` (AP/STA handshake
  diagnostics) and `tools/smoke_tutorial.py` (executes every
  docs/tutorial.md snippet) replace the out-of-repo smoke scripts;
  `tools/gen_wifi_vectors.py` no longer defaults to machine-local paths.
- **Demo docs**: README "Try it" section; e2e/smoke commands added to
  docs/index.md, docs/tutorial.md, and docs/architecture.md.

### Fixed

- **Test stability**: `test_open_sta_against_secured_ap_rejected` now
  waits for the STA to *process* the association rejection instead of
  only the AP-side counter (the two are racy); the `bench` throughput
  tests sample `/proc/stat` and drop to a low Mbps floor under CPU
  contention (delivery/correctness assertions unchanged).

## [0.2.0] - 2026-12-12

First packaged release. Minor bump from the pre-release series: the API
gained new public surface (typing gate, config dataclasses, hooks,
`Transport`, `inject_raw`, CLI) without breaking changes.

### Added

- **Typing gate** (`5be812a`): `py.typed` marker, full annotations across
  `pynet/` and `pynet/wifi/`; mypy (`disallow_untyped_defs`) and ruff
  (`target-version = py38`, E/F/W/I/B) run clean over the package and
  tests.
- **Error hierarchy, logging, stats** (`3dfd02e`): `PyNetError` root with
  `FrameError`/`CryptoError`/`ConfigError`/`HandshakeError` (also
  `ValueError`), `TransportError` (also `ConnectionError`), and
  `StateError` (also `RuntimeError`); per-module loggers; `stats()`
  snapshots on the mock AP/STA and bridge.
- **Config dataclasses, event hooks, raw injection** (`c778be4`):
  `APConfig`/`STAConfig` with `to_kwargs()`; `HookRegistry` exposed as
  `ap.hooks`/`sta.hooks` (`add`/`remove`/`fire`, fire snapshots
  listeners and never raises); `inject_raw()` via a deque plus
  `os.pipe()` self-pipe for raw air-frame injection in tests.
- **Transport abstraction + kernel-TCP air link** (`8eec8a1`):
  `Transport` protocol, `UnixPathTransport` (historic `socket_path=`
  behavior factored out) and `TcpTransport` (real AF_INET, `TCP_NODELAY`,
  configurable host/port, `port=0` ephemeral reported via `.port`).
  `MockAP`/`MockSTA` accept `transport=` alongside `socket_path=`/`sock=`
  (exactly one source, else `ConfigError`); role logic unchanged.
- **Packaging & CI hygiene** (this release): single-source
  `pynet.__version__` consumed by `pyproject.toml` via
  `[tool.setuptools.dynamic]`; `pynet` CLI (`version`, `selftest`,
  `bench`) via `[project.scripts]`; pytest `bench` marker registered and
  applied to the sustained-throughput tests (`-m 'not bench'` deselects
  them); hypothesis property tests for the crypto primitives, PN framing,
  management-frame builders, the RSN IE, the replay window, and the
  air-link decoder.

## Pre-release development (2026-10-22 .. 2026-12-11)

- `a984f77` initial commit; `b221e44` encapsulation pipeline (VLAN,
  PPPoE, EtherIP); `954d248` UNIX-socket firewall client + conntracking
  mock; `b6b4055` rootless dual-TAP bridge and netns runner; `eb911e8`
  end-to-end TCP session tests.
- `8f310f2` exec a fresh interpreter for endpoints instead of forking a
  multi-threaded process; `82908d7` `uv.lock` for reproducible runs;
  `af4aa43` deterministic framing, ready handshakes, loud failure
  propagation; `33f8695`/`87d232b` expanded coverage.
- Wi-Fi toolkit (`ddd1d44` .. `1f65ea6`): CCMP/KWP/PRF crypto and RFC
  vectors, 802.11 codecs, RSN key setup, EAPOL builders, mock AP/STA
  roles with a full WPA2-PSK handshake over air sockets, CCMP data path
  and wired uplink, open-network BSS and bridged STA mode, backpressure
  hardening, wire-protocol spec, and the sustained-throughput check.
