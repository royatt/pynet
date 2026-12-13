"""Mock WPA2-PSK station (fake supplicant) for e2e tests and guest stand-ins.

The STA drives the client side of the full connection sequence over an
:mod:`~pynet.wifi.role` air link: passive scan (beacon) to learn the
BSSID, open-system authentication, association with the RSN IE, then the
4-way handshake as supplicant — M2 with a fresh SNonce, M3 key-data
unwrap + GTK extraction, M4.  Every received EAPOL-Key MIC is verified;
a mismatch is recorded on :attr:`error` and the handshake aborts.

Once secured (handshake done, or associated on an open BSS),
:meth:`~pynet.wifi.client.MockSTA.send_ethernet` sends Ethernet frames to
the AP — CCMP-encrypted under the station TK on secured networks, plain
on an open one — and received data frames (TK for unicast, GTK for
broadcast/multicast, each with its own replay window) are decrypted into
a queue drained by :meth:`poll_data`.  Pass ``passphrase=None`` for an
open network; pass ``uplink=`` to bridge the STA between the air link
and a wired-side :class:`~pynet.wifi.uplink.Uplink` (both directions).

Like the AP, lifecycle mirrors :class:`pynet.mock_firewall.MockFirewall`
(daemon loop thread, idempotent ``stop()``, context manager).  Connect
to a listening AP via ``socket_path=``, an explicit ``transport=``
(e.g. :class:`~pynet.wifi.transport.TcpTransport` for a kernel-TCP air
link), or a pre-connected ``sock=`` for socketpair e2e.
"""
import logging
import os
import selectors
import socket
import threading
import time
from collections import deque
from types import TracebackType
from typing import Any, Deque, Dict, List, Optional, Tuple, Type

from ..errors import ConfigError, FrameError, StateError
from ..hooks import HookRegistry
from .config import STAConfig
from .crypto import aes_key_unwrap, ccmp_decrypt, ccmp_encrypt, ccmp_header_to_pn
from .frames import (
    EAPOL_TYPE_KEY,
    EID_RSN,
    EID_VENDOR_SPECIFIC,
    FCTL_PROTECTED,
    FTYPE_MGMT,
    KEYDATA_GROUP_KEY,
    STYPE_ASSOC_REQ,
    STYPE_ASSOC_RESP,
    STYPE_AUTH,
    STYPE_BEACON,
    STYPE_DEAUTH,
    STYPE_DISASSOC,
    STYPE_PROBE_RESP,
    WPA_KEY_INFO_INSTALL,
    WPA_KEY_INFO_KEY_TYPE,
    WPA_KEY_INFO_MIC,
    WPA_KEY_INFO_SECURE,
    Dot11Header,
    build_association_request,
    build_authentication,
    build_data_frame,
    build_deauth,
    eapol_data_frame,
    is_mgmt,
    llc_snap_unwrap,
    llc_snap_wrap,
    parse_authentication,
    parse_beacon,
    parse_deauth,
    parse_eapol_header,
    parse_ies,
    parse_key_body,
    unwrap_eapol_80211,
)
from .handshake import build_m2, build_m4, verify_mic
from .keys import build_rsn_ie, derive_pmk, derive_ptk
from .role import AirSocket, ConnectionClosed, ReplayWindow, random_mac
from .transport import Transport, UnixPathTransport
from .uplink import Uplink

_LOG = logging.getLogger(__name__)

_SELECT_TIMEOUT = 0.05
_JOIN_TIMEOUT = 3.0
_BEACON_TIMEOUT = 5.0

# Counter attributes exposed by :meth:`MockSTA.stats`.
_STAT_FIELDS = (
    "data_frames", "data_decrypt_failures", "data_replay_failures",
    "data_dropped", "data_to_uplink", "data_from_uplink",
    "malformed_frames",
)

# State machine: auth -> assoc -> m1 (waiting for M1) -> m3 (waiting for
# M3) -> secured; "down" on deauth/rejection.
_STATE_AUTH = "auth"
_STATE_ASSOC = "assoc"
_STATE_M1 = "m1"
_STATE_M3 = "m3"
_STATE_SECURED = "secured"
_STATE_DOWN = "down"


class MockSTA:
    """Mock WPA2-PSK-CCMP station."""

    def __init__(self,
                 ssid: bytes = b"pynet-mock",
                 passphrase: Optional[str] = "pynet-pass",
                 addr: Optional[bytes] = None,
                 socket_path: Optional[str] = None,
                 sock: Optional[socket.socket] = None,
                 transport: Optional[Transport] = None,
                 uplink: Optional[Uplink] = None,
                 rsn_ie: Optional[bytes] = None,
                 capability: int = 0x0011,
                 listen_interval: int = 0,
                 rates: Tuple[int, ...] = (0x82, 0x84, 0x8b, 0x96)):
        sources = [s is not None for s in (socket_path, sock, transport)]
        if sum(sources) != 1:
            raise ConfigError(
                "provide exactly one of socket_path, sock, or transport")
        if addr is not None and len(addr) != 6:
            raise ConfigError("station address must be 6 octets")
        self.ssid = ssid
        self.passphrase = passphrase
        self._open_mode = passphrase is None  # open network: no RSN, no CCMP
        self.addr = addr if addr is not None else random_mac()
        self.socket_path = socket_path
        self._transport = transport if transport is not None else (
            UnixPathTransport(socket_path) if socket_path is not None
            else None)
        self._sock_arg = sock
        self._uplink = uplink
        self.config = STAConfig(
            ssid=ssid, passphrase=passphrase, addr=self.addr,
            rsn_ie=rsn_ie if rsn_ie is not None else build_rsn_ie(),
            capability=capability, listen_interval=listen_interval,
            rates=rates)
        self.hooks = HookRegistry()

        # inject_raw plumbing: a queue plus a self-pipe that wakes the
        # loop thread's select() the moment a frame is queued.
        self._inject_queue: Deque[bytes] = deque()
        self._inject_r, self._inject_w = os.pipe()
        os.set_blocking(self._inject_r, False)

        self.running = False
        self.error: Optional[BaseException] = None
        self._lock = threading.Lock()
        self._link: Optional[AirSocket] = None
        self._thread: Optional[threading.Thread] = None

        # handshake progress (written by the loop thread, read via events)
        self.ap_addr: bytes = b""
        self.aid: int = 0
        self._state: str = _STATE_AUTH
        self.deauth_reason: Optional[int] = None
        self.anonce: bytes = b""
        self.snonce: bytes = b""
        self.pmk: bytes = b""
        self.kck: bytes = b""
        self.kek: bytes = b""
        self.tk: bytes = b""
        self.gtk: bytes = b""
        self.last_beacon: Optional[dict] = None
        self.data_frames = 0  # Ethernet frames delivered to the queue
        self.data_decrypt_failures = 0
        self.data_replay_failures = 0
        self.data_dropped = 0
        self.data_to_uplink = 0  # bridged air -> wired frames
        self.data_from_uplink = 0  # bridged wired -> air frames
        self.malformed_frames = 0
        self._tx_seq = 0
        self._tx_pn = 0
        self._rx_tk_window = ReplayWindow()   # pairwise (unicast) replay
        self._rx_gtk_window = ReplayWindow()  # group (broadcast/multicast)
        self._data_queue: List[bytes] = []
        self._beacon_event = threading.Event()
        self._handshake_event = threading.Event()
        self._data_event = threading.Event()

    # ------------------------------------------------------------------
    # lifecycle
    # ------------------------------------------------------------------

    def start(self) -> None:
        """Connect and start the loop thread."""
        try:
            if self._transport is not None:
                self._link = self._transport.connect()
            else:
                assert self._sock_arg is not None  # ctor: exactly one source
                self._link = AirSocket(self._sock_arg)
            self.running = True
            self._thread = threading.Thread(target=self._run, daemon=True)
            self._thread.start()
        except BaseException:
            self._shutdown()
            raise

    def stop(self) -> None:
        """Stop the loop and close the link.  Idempotent."""
        self.running = False
        if self._thread is not None:
            self._thread.join(timeout=_JOIN_TIMEOUT)
            self._thread = None
        self._shutdown()

    def _shutdown(self) -> None:
        if self._link is not None:
            self._link.close()
            self._link = None
        if self._uplink is not None:
            self._uplink.close()
            self._uplink = None
        self._close_inject_pipe()

    def __enter__(self) -> "MockSTA":
        self.start()
        return self

    def __exit__(self, exc_type: Optional[Type[BaseException]],
                 exc_val: Optional[BaseException],
                 exc_tb: Optional[TracebackType]) -> None:
        self.stop()

    # ------------------------------------------------------------------
    # state
    # ------------------------------------------------------------------

    @property
    def state(self) -> str:
        """Current connection state; assignments fire the ``state`` hook."""
        return self._state

    @state.setter
    def state(self, value: str) -> None:
        self._state = value
        self.hooks.fire("state", value)

    # ------------------------------------------------------------------
    # raw injection (test / negative-path API)
    # ------------------------------------------------------------------

    def inject_raw(self, frame: bytes) -> None:
        """Deliver ``frame`` as if it arrived from the AP over the air.

        The frame takes the same receive path (including the ``frame``
        hook) as a real transmission, bypassing socket plumbing so tests
        can craft hostile frames without hand-rolling the wire prefix.
        Delivery happens on the loop thread, not synchronously here;
        raises StateError unless the station is running.
        """
        if not self.running:
            raise StateError("STA is not running")
        with self._lock:
            self._inject_queue.append(frame)
        os.write(self._inject_w, b"I")

    def _drain_inject(self) -> None:
        inject_r = self._inject_r
        assert inject_r is not None  # stop() joins the loop before closing
        try:
            os.read(inject_r, 4096)
        except BlockingIOError:
            pass
        with self._lock:
            pending = list(self._inject_queue)
            self._inject_queue.clear()
        for frame in pending:
            try:
                self._handle_frame(frame)
            except ValueError:
                self.malformed_frames += 1

    def _close_inject_pipe(self) -> None:
        for attr in ("_inject_r", "_inject_w"):
            fd = getattr(self, attr)
            if fd is not None:
                setattr(self, attr, None)
                try:
                    os.close(fd)
                except OSError:
                    pass

    # ------------------------------------------------------------------
    # waits
    # ------------------------------------------------------------------

    def wait_handshake(self, timeout: float) -> bool:
        """Block until the station is usable: M4 sent (secured network)
        or association accepted (open network)."""
        return self._handshake_event.wait(timeout)

    def wait_beacon(self, timeout: float) -> bool:
        """Block until a beacon with the configured SSID arrives."""
        return self._beacon_event.wait(timeout)

    def deauth(self, reason: int = 3) -> None:
        """Send a deauth frame and tear the session down locally."""
        assert self._link is not None and self.ap_addr
        # Tear down locally first: the AP's deauth echo must not fire a
        # second "deauth" hook event for a self-initiated teardown.
        self.deauth_reason = reason
        self.state = _STATE_DOWN
        self._send_mgmt(STYPE_DEAUTH, build_deauth(reason))
        self.hooks.fire("deauth", reason)

    def stats(self) -> Dict[str, int]:
        """Snapshot of every counter as a plain dict copy."""
        with self._lock:
            return {name: getattr(self, name) for name in _STAT_FIELDS}

    # ------------------------------------------------------------------
    # secured data path
    # ------------------------------------------------------------------

    def send_ethernet(self, eth: bytes) -> None:
        """Send one Ethernet frame to the AP (STA -> DS).

        Secured networks encrypt and authenticate it under the station
        TK; an open BSS sends it in the clear.  Raises ``RuntimeError``
        unless the station is associated (handshake completed, or open),
        and ``ValueError`` on frames too short to carry MAC addresses.
        """
        if self.state != _STATE_SECURED:
            raise StateError("station is not secured")
        assert self._link is not None and self.ap_addr
        if len(eth) < 14:
            raise FrameError("Ethernet frame too short")
        # ToDS infrastructure addressing: A1=BSSID, A2=SA, A3=DA; the
        # Ethernet payload rides inside an LLC/SNAP header (RFC 1042).
        plain = build_data_frame(self.ap_addr, self.addr, eth[0:6],
                                 llc_snap_wrap(eth),
                                 seq=self._next_seq(), to_ds=True,
                                 qos_ctl=0)
        if not self._open_mode:
            self._tx_pn += 1
            pn = self._tx_pn.to_bytes(6, "big")
            plain = ccmp_encrypt(self.tk, plain, pn, self.addr)
        self._link.send(plain)
        self.hooks.fire("send", plain)

    def wait_data(self, timeout: float) -> bool:
        """Block until at least one Ethernet frame is queued."""
        return self._data_event.wait(timeout)

    def poll_data(self) -> List[bytes]:
        """Return every queued Ethernet frame and clear the queue."""
        with self._lock:
            out, self._data_queue = self._data_queue, []
        if out:
            self._data_event.clear()
        return out

    # ------------------------------------------------------------------
    # event loop
    # ------------------------------------------------------------------

    def _record_error(self, exc: BaseException) -> None:
        with self._lock:
            if self.error is None:
                self.error = exc

    def _run(self) -> None:
        link = self._link
        assert link is not None  # start() connects before the thread runs
        sel = selectors.DefaultSelector()
        try:
            sel.register(link.sock, selectors.EVENT_READ, "air")
            if self._uplink is not None:
                sel.register(self._uplink.fileno, selectors.EVENT_READ,
                             "uplink")
            inject_r = self._inject_r
            assert inject_r is not None  # __init__ makes it; stop() joins first
            sel.register(inject_r, selectors.EVENT_READ, "inject")
            deadline = time.monotonic() + _BEACON_TIMEOUT
            auth_sent = False
            while self.running and self.state != _STATE_DOWN:
                for key, _events in sel.select(timeout=_SELECT_TIMEOUT):
                    if key.data == "uplink":
                        self._pump_uplink_to_air()
                    elif key.data == "inject":
                        self._drain_inject()
                    else:
                        for frame in link.poll_frames(timeout=0.0):
                            try:
                                self._handle_frame(frame)
                            except ValueError:
                                self.malformed_frames += 1
                        self._pump_data_to_uplink()
                if not auth_sent:
                    if self._beacon_event.is_set():
                        # Passive scan done: open-system auth (transaction 1
                        # per 802.11 auth sequence numbering).
                        auth_sent = True
                        self._send_mgmt(STYPE_AUTH,
                                        build_authentication(0, 1, 0))
                    elif time.monotonic() > deadline:
                        self._record_error(
                            RuntimeError("no beacon within timeout"))
                        self.state = _STATE_DOWN
        except ConnectionClosed:
            # Peer closed the air link: routine link management -- the
            # AP side drops closed links silently as well.  Recording
            # this would make stop() order-dependent: stopping the AP
            # first leaves a window in which the STA sees the EOF as
            # an error.
            pass
        except Exception as exc:  # the loop must fail loudly, not silently
            if self.running:
                self._record_error(exc)
        finally:
            sel.close()

    def _pump_data_to_uplink(self) -> None:
        """Bridged mode: hand decrypted air frames to the wired side."""
        if self._uplink is None:
            return
        while True:
            with self._lock:
                if not self._data_queue:
                    return
                eth = self._data_queue.pop(0)
            try:
                self._uplink.send(eth)
            except BlockingIOError:
                # Wired side full: put the frame back and retry next round.
                with self._lock:
                    self._data_queue.insert(0, eth)
                return
            except OSError as exc:
                self._record_error(exc)
                return
            self.data_to_uplink += 1

    def _pump_uplink_to_air(self) -> None:
        """Bridged mode: send wired-side frames to the AP."""
        assert self._uplink is not None
        while self.running:
            try:
                eth = self._uplink.read()
            except BlockingIOError:
                return  # drained for this round
            except (ConnectionClosed, OSError) as exc:
                self._record_error(exc)
                return
            if self.state != _STATE_SECURED:
                self.data_dropped += 1
                continue
            if len(eth) < 14:
                self.malformed_frames += 1
                continue
            try:
                self.send_ethernet(eth)
            except OSError as exc:
                self._record_error(exc)
                return
            self.data_from_uplink += 1

    def _next_seq(self) -> int:
        self._tx_seq = (self._tx_seq + 1) & 0xFFF
        return self._tx_seq

    def _send_mgmt(self, subtype: int, body: bytes) -> None:
        assert self._link is not None and self.ap_addr
        fc = FTYPE_MGMT | subtype
        seq = self._next_seq()
        frame = Dot11Header(fc, 0, self.ap_addr, self.addr, self.ap_addr,
                            (seq << 4) & 0xFFF0).pack() + body
        self._link.send(frame)
        self.hooks.fire("send", frame)

    def _send_eapol(self, eapol: bytes) -> None:
        assert self._link is not None and self.ap_addr
        frame = eapol_data_frame(self.ap_addr, self.addr, eapol,
                                 to_sta=False, seq=self._next_seq())
        self._link.send(frame)
        self.hooks.fire("send", frame)

    def _handle_frame(self, frame: bytes) -> None:
        self.hooks.fire("frame", frame)
        if len(frame) < 24:
            raise FrameError("frame too short")
        fc = int.from_bytes(frame[0:2], "little")
        hdr = Dot11Header.parse(frame)
        if not self.ap_addr:
            self.ap_addr = hdr.addr2  # AP is the transmitter of every frame
        body = frame[hdr.body_offset:]
        if is_mgmt(fc):
            subtype = fc & 0x00F0
            if subtype == STYPE_AUTH:
                self._handle_auth_response(body)
            elif subtype == STYPE_ASSOC_RESP:
                self._handle_assoc_response(body)
            elif subtype in (STYPE_BEACON, STYPE_PROBE_RESP):
                self._handle_beacon(body)
            elif subtype in (STYPE_DEAUTH, STYPE_DISASSOC):
                self._handle_deauth(parse_deauth(body)["reason_code"])
            # action frames and the rest are out of scope
        else:
            eapol = unwrap_eapol_80211(body)
            if eapol is None:
                self._handle_data(frame, fc, hdr, body)
            else:
                self._handle_eapol(eapol)

    def _handle_data(self, frame: bytes, fc: int, hdr: Dot11Header,
                     body: bytes) -> None:
        """AP -> STA user traffic: pick the key, replay-check, decrypt."""
        if self._open_mode:
            if fc & FCTL_PROTECTED:
                self.data_dropped += 1  # open BSS carries plain frames only
                return
            # FromDS: DA=A1, SA=A3.
            eth = llc_snap_unwrap(body, hdr.addr1, hdr.addr3)
            with self._lock:
                self._data_queue.append(eth)
            self.data_frames += 1
            self._data_event.set()
            self.hooks.fire("data", eth)
            return
        if not (fc & FCTL_PROTECTED) or self.state != _STATE_SECURED:
            self.data_dropped += 1
            return
        if hdr.addr1 == self.addr:
            key, window = self.tk, self._rx_tk_window
        else:
            key, window = self.gtk, self._rx_gtk_window
        if not key:
            self.data_dropped += 1
            return
        if len(body) < 8:
            raise FrameError("data frame too short for a CCMP header")
        pn = ccmp_header_to_pn(body[:8])
        if not window.check_and_mark(int.from_bytes(pn, "big")):
            self.data_replay_failures += 1
            return
        try:
            plain = ccmp_decrypt(key, frame, pn, ta=hdr.addr2)
        except ValueError:
            self.data_decrypt_failures += 1
            return
        eth = llc_snap_unwrap(plain[hdr.body_offset:], hdr.addr1, hdr.addr3)
        with self._lock:
            self._data_queue.append(eth)
        self.data_frames += 1
        self._data_event.set()
        self.hooks.fire("data", eth)

    # ------------------------------------------------------------------
    # connection sequence
    # ------------------------------------------------------------------

    def _handle_beacon(self, body: bytes) -> None:
        parsed = parse_beacon(body)
        if parsed["ssid"] == self.ssid:
            self.last_beacon = parsed
            self._beacon_event.set()
            self.hooks.fire("beacon", parsed)

    def _handle_auth_response(self, body: bytes) -> None:
        parsed = parse_authentication(body)
        if parsed["status_code"] != 0:
            self._record_error(
                RuntimeError(f"authentication rejected: "
                             f"status {parsed['status_code']}"))
            self.state = _STATE_DOWN
            return
        # Open-system auth succeeded: associate (RSN IE only if secured).
        extra_ies = (() if self._open_mode
                     else ((EID_RSN, self.config.rsn_ie[2:]),))
        self._send_mgmt(
            STYPE_ASSOC_REQ,
            build_association_request(capability=self.config.capability,
                                      listen_interval=self.config.listen_interval,
                                      ssid=self.ssid, rates=self.config.rates,
                                      extra_ies=extra_ies))

    def _handle_assoc_response(self, body: bytes) -> None:
        _cap, status, aid = _parse_assoc_resp(body)
        if status != 0:
            self._record_error(
                StateError(f"association rejected: status {status}"))
            self.state = _STATE_DOWN
            return
        self.aid = aid
        if self._open_mode:
            # Open network: no key material follows association — the
            # station is usable right away.
            self.state = _STATE_SECURED
            self._handshake_event.set()
            _LOG.info("associated on open BSS %s", self.ap_addr.hex(":"))
            return
        # Real APs (hostapd) only echo the RSN IE in the association
        # response under 802.11r/FT; a plain WPA2 BSS omits it.  The
        # beacon is the authoritative source of BSS security, so fail
        # fast only when the BSS is open while the STA is configured
        # for WPA.
        beacon_ies = (self.last_beacon or {}).get("ies", ())
        if not any(eid == EID_RSN for eid, _payload in beacon_ies):
            self._record_error(
                StateError("BSS beacon carried no RSN IE"))
            self.state = _STATE_DOWN
            return
        self.state = _STATE_M1  # waiting for M1

    def _handle_deauth(self, reason: int) -> None:
        if self.state != _STATE_DOWN:
            self.hooks.fire("deauth", reason)
        _LOG.warning("deauthenticated by AP (reason %d)", reason)
        self.deauth_reason = reason
        self.state = _STATE_DOWN

    # ------------------------------------------------------------------
    # 4-way handshake (supplicant side)
    # ------------------------------------------------------------------

    def _handle_eapol(self, eapol: bytes) -> None:
        version, pkt_type, _ = parse_eapol_header(eapol)
        # hostap accepts any EAPOL version >= 1; real APs send 1.
        if version < 1 or pkt_type != EAPOL_TYPE_KEY:
            return
        kb = parse_key_body(eapol[4:])
        if self.state == _STATE_M1:
            self._handle_m1(eapol, kb)
        elif self.state == _STATE_M3:
            # Gate on the message descriptor, not just the state: a real M3
            # always carries MIC|INSTALL|SECURE, an M1 retransmit (the AP
            # never saw our M2) carries none of them.  Misreading the M1 as
            # M3 fails MIC verification and tears the session down; the
            # correct response is to resend M2, echoing the retransmit's
            # replay counter.
            key_info = kb["key_info"]
            if key_info & (WPA_KEY_INFO_MIC | WPA_KEY_INFO_INSTALL
                           | WPA_KEY_INFO_SECURE):
                self._handle_m3(eapol, kb)
            elif key_info & WPA_KEY_INFO_KEY_TYPE:
                _LOG.debug("M1 retransmit while awaiting M3; resending M2")
                self._send_eapol(build_m2(self.kck, self.snonce,
                                          kb["replay_counter"],
                                          self.config.rsn_ie))
            # Other EAPOL-Key frames (e.g. a group rekey) are not expected
            # here in infrastructure mode; ignore.
        # M2/M4 received by a supplicant are not expected in infrastructure.

    def _handle_m1(self, eapol: bytes, kb: Dict[str, Any]) -> None:
        self.anonce = kb["nonce"]
        self.snonce = os.urandom(32)
        if not self.pmk:
            assert self.passphrase is not None  # M1 only on WPA-configured STA
            self.pmk = derive_pmk(self.passphrase, self.ssid)
        kck, kek, tk = derive_ptk(self.pmk, self.ap_addr, self.addr,
                                  self.anonce, self.snonce)
        self.kck, self.kek, self.tk = kck, kek, tk
        # M2 echoes M1's replay counter and carries the RSN IE as key data.
        self._send_eapol(build_m2(kck, self.snonce, kb["replay_counter"],
                                  self.config.rsn_ie))
        self.state = _STATE_M3

    def _handle_m3(self, eapol: bytes, kb: Dict[str, Any]) -> None:
        if not verify_mic(self.kck, eapol):
            self._record_error(RuntimeError("M3 MIC verification failed"))
            self.state = _STATE_DOWN
            return
        gtk = self._extract_group_key(kb["key_data"])
        if gtk is None:
            self._record_error(
                FrameError("M3 key data carried no GROUPKEY KDE"))
            self.state = _STATE_DOWN
            return
        self.gtk = gtk
        # M4 echoes M3's replay counter; empty key data for PSK.
        self._send_eapol(build_m4(self.kck, kb["replay_counter"]))
        self.state = _STATE_SECURED
        self._handshake_event.set()
        _LOG.info("4-way handshake complete with %s",
                  self.ap_addr.hex(":"))

    def _extract_group_key(self, key_data: bytes) -> Optional[bytes]:
        """Unwrap KWP key data and pull the GTK out of the GROUPKEY KDE."""
        try:
            padded = aes_key_unwrap(self.kek, key_data)
        except ValueError:
            return None
        for eid, payload in parse_ies(padded):
            if (eid == EID_VENDOR_SPECIFIC
                    and payload[:4] == KEYDATA_GROUP_KEY):
                return payload[4 + 2:]  # selector + key index + zero + key
        return None


def _parse_assoc_resp(body: bytes) -> Tuple[int, int, int]:
    """Return ``(capability, status, aid)`` from an association response."""
    if len(body) < 6:
        raise FrameError("association response too short")
    cap = int.from_bytes(body[0:2], "little")
    status = int.from_bytes(body[2:4], "little")
    aid = int.from_bytes(body[4:6], "little")
    return cap, status, aid
