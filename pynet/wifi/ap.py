"""Mock WPA2-PSK access point for rootless Wi-Fi bridge testing.

The AP speaks real 802.11 management and EAPOL-Key frames over a
length-prefixed air link (:mod:`pynet.wifi.role`) and drives the full
WPA2-PSK 4-way handshake with hostap-compatible key material and frame
layout: beacon/probe responses carry the RSN IE, association is gated on
authentication + SSID + a PSK/CCMP RSN IE, and the 4-way handshake
verifies every MIC (and replay counter) before installing keys.

Lifecycle mirrors :class:`pynet.mock_firewall.MockFirewall`: ``start()``
binds and listens synchronously (the socket path is live before ``start()``
returns), a daemon thread runs a selectors loop, ``stop()`` is idempotent,
and the first fatal loop error is recorded on :attr:`error` instead of
dying silently.  The air link rides a :class:`~pynet.wifi.transport.Transport`:
``socket_path=`` is the UNIX-domain shorthand, ``transport=`` takes an
explicit one (e.g. :class:`~pynet.wifi.transport.TcpTransport` for a
kernel-TCP air link), and a pre-connected ``socketpair`` end can be passed
via ``sock=`` for in-process e2e tests.

Once a station is secured, user traffic rides CCMP: STA->AP data frames
are replay-checked and decrypted with the station's TK and bridged to the
optional wired-side :class:`~pynet.wifi.uplink.Uplink` (``stop()`` closes
it), while uplink frames fan out to secured stations — GTK for
broadcast/multicast destinations, the per-station TK for unicast.  With
``passphrase=None`` the BSS is open: no RSN IE, no 4-way handshake, and
plain (unencrypted) data frames in both directions.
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
from .config import APConfig
from .crypto import ccmp_decrypt, ccmp_encrypt, ccmp_header_to_pn
from .frames import (
    AKM_PSK,
    CIPHER_CCMP,
    CIPHER_TKIP,
    EAPOL_TYPE_KEY,
    EID_RSN,
    FCTL_PROTECTED,
    FTYPE_MGMT,
    STYPE_ASSOC_REQ,
    STYPE_ASSOC_RESP,
    STYPE_AUTH,
    STYPE_BEACON,
    STYPE_DEAUTH,
    STYPE_DISASSOC,
    STYPE_PROBE_REQ,
    STYPE_PROBE_RESP,
    Dot11Header,
    build_association_response,
    build_authentication,
    build_beacon,
    build_data_frame,
    build_deauth,
    build_disassoc,
    build_ie,
    eapol_data_frame,
    find_ie,
    is_mgmt,
    llc_snap_unwrap,
    llc_snap_wrap,
    parse_association_request,
    parse_authentication,
    parse_deauth,
    parse_eapol_header,
    parse_ies,
    parse_key_body,
    unwrap_eapol_80211,
)
from .handshake import build_m1, build_m3, replay_counter_bytes, verify_mic
from .keys import build_rsn_ie, derive_gtk, derive_pmk, derive_ptk, parse_rsn_ie
from .role import BROADCAST_ADDR, AirSocket, ConnectionClosed, StaSession, random_mac
from .transport import Transport, UnixPathTransport
from .uplink import Uplink

_LOG = logging.getLogger(__name__)

# 802.11 status codes used by the mock (hostap uses finer-grained ones;
# the mock only needs "accepted" vs "rejected").
_STATUS_SUCCESS = 0
_STATUS_REJECT = 1

# Deauth reasons
_REASON_MIC_FAILURE = 2
_REASON_CLASS2_FRAME = 3

_SELECT_TIMEOUT = 0.05
_JOIN_TIMEOUT = 3.0

# Counter attributes exposed by :meth:`MockAP.stats`.
_STAT_FIELDS = (
    "beacons_sent", "auth_frames", "assoc_frames", "assoc_rejected",
    "eapol_frames", "mic_failures", "replay_failures", "unexpected_eapol",
    "data_dropped", "data_frames", "data_decrypt_failures",
    "data_replay_failures", "air_to_uplink", "uplink_to_air",
    "uplink_dropped", "malformed_frames", "handshakes_completed",
)


class _DropLink(Exception):
    """Internal signal: close this station link after the current frame."""


class MockAP:
    """Mock WPA2-PSK-CCMP access point."""

    def __init__(self,
                 ssid: bytes = b"pynet-mock",
                 passphrase: Optional[str] = "pynet-pass",
                 bssid: Optional[bytes] = None,
                 socket_path: Optional[str] = None,
                 sock: Optional[socket.socket] = None,
                 transport: Optional[Transport] = None,
                 uplink: Optional[Uplink] = None,
                 beacon_interval: float = 0.1,
                 group_cipher: bytes = CIPHER_TKIP,
                 pairwise: Tuple[bytes, ...] = (CIPHER_CCMP,),
                 akms: Tuple[bytes, ...] = (AKM_PSK,),
                 capability: int = 0,
                 key_index: int = 0,
                 gtk: Optional[bytes] = None,
                 gmk: Optional[bytes] = None,
                 gnonce: Optional[bytes] = None,
                 time_bytes: Optional[bytes] = None,
                 random_bytes: Optional[bytes] = None,
                 rates: Tuple[int, ...] = (0x82, 0x84, 0x8b, 0x96),
                 ds_params: int = 6):
        sources = [s is not None for s in (socket_path, sock, transport)]
        if sum(sources) != 1:
            raise ConfigError(
                "provide exactly one of socket_path, sock, or transport")
        if len(ssid) > 32:
            raise ConfigError("SSID longer than 32 octets")
        if bssid is not None and len(bssid) != 6:
            raise ConfigError("BSSID must be 6 octets")
        self.ssid = ssid
        self.passphrase = passphrase
        self._open_mode = passphrase is None  # open network: no RSN, no CCMP
        self.bssid = bssid if bssid is not None else random_mac()
        self.socket_path = socket_path
        self._transport = transport if transport is not None else (
            UnixPathTransport(socket_path) if socket_path is not None
            else None)
        self._uplink = uplink
        self.rsn_ie = build_rsn_ie(group_cipher, pairwise, akms, capability)
        self._sock_arg = sock
        self.config = APConfig(
            ssid=ssid, passphrase=passphrase, bssid=self.bssid,
            beacon_interval=beacon_interval, group_cipher=group_cipher,
            pairwise=pairwise, akms=akms, capability=capability,
            key_index=key_index, rates=rates, ds_params=ds_params,
            gtk=gtk, gmk=gmk, gnonce=gnonce, time_bytes=time_bytes,
            random_bytes=random_bytes)
        self.hooks = HookRegistry()

        # inject_raw plumbing: a queue plus a self-pipe that wakes the
        # loop thread's select() the moment a frame is queued.
        self._inject_queue: Deque[Tuple[AirSocket, bytes]] = deque()
        self._inject_r, self._inject_w = os.pipe()
        os.set_blocking(self._inject_r, False)

        self.running = False
        self.error: Optional[BaseException] = None
        self._lock = threading.Lock()
        self._links: Dict[AirSocket, StaSession] = {}
        self._fixed_link: Optional[AirSocket] = None
        self._thread: Optional[threading.Thread] = None
        self._tx_seq = 0
        self._mcast_pn = 0  # shared GTK TX packet number (one per BSS)
        self._next_aid = 1
        self._next_beacon = 0.0

        # stats
        self.beacons_sent = 0
        self.auth_frames = 0
        self.assoc_frames = 0
        self.assoc_rejected = 0
        self.eapol_frames = 0
        self.mic_failures = 0
        self.replay_failures = 0
        self.unexpected_eapol = 0
        self.data_dropped = 0
        self.data_frames = 0
        self.data_decrypt_failures = 0
        self.data_replay_failures = 0
        self.air_to_uplink = 0
        self.uplink_to_air = 0
        self.uplink_dropped = 0
        self.malformed_frames = 0
        self.handshakes_completed = 0

    # ------------------------------------------------------------------
    # lifecycle
    # ------------------------------------------------------------------

    def start(self) -> None:
        """Bind/listen and start the loop thread."""
        try:
            if self._transport is not None:
                self._transport.listen()
            else:
                assert self._sock_arg is not None  # ctor: exactly one source
                self._fixed_link = AirSocket(self._sock_arg)
                with self._lock:
                    self._links[self._fixed_link] = StaSession()
            self.running = True
            self._thread = threading.Thread(target=self._run, daemon=True)
            self._thread.start()
        except BaseException:
            self._shutdown_sockets()
            raise

    def stop(self) -> None:
        """Stop the loop and release sockets/transport.  Idempotent."""
        self.running = False
        if self._thread is not None:
            self._thread.join(timeout=_JOIN_TIMEOUT)
            self._thread = None
        self._shutdown_sockets()

    def _shutdown_sockets(self) -> None:
        with self._lock:
            links = list(self._links)
            self._links.clear()
        for link in links:
            link.close()
        if self._uplink is not None:
            self._uplink.close()
            self._uplink = None
        if self._fixed_link is not None:
            self._fixed_link.close()
            self._fixed_link = None
        if self._transport is not None:
            self._transport.close()
        self._close_inject_pipe()

    def __enter__(self) -> "MockAP":
        self.start()
        return self

    def __exit__(self, exc_type: Optional[Type[BaseException]],
                 exc_val: Optional[BaseException],
                 exc_tb: Optional[TracebackType]) -> None:
        self.stop()

    # ------------------------------------------------------------------
    # introspection
    # ------------------------------------------------------------------

    def session_info(self, sta_addr: bytes) -> Optional[dict]:
        """Snapshot of the session for ``sta_addr``, or None."""
        with self._lock:
            for session in self._links.values():
                if session.sta_addr == sta_addr:
                    return session.snapshot()
        return None

    def stats(self) -> Dict[str, int]:
        """Snapshot of every counter as a plain dict copy."""
        with self._lock:
            return {name: getattr(self, name) for name in _STAT_FIELDS}

    def _record_error(self, exc: BaseException) -> None:
        with self._lock:
            if self.error is None:
                self.error = exc

    # ------------------------------------------------------------------
    # event loop
    # ------------------------------------------------------------------

    def _run(self) -> None:
        sel = selectors.DefaultSelector()
        try:
            listen_sock = (self._transport.listen_sock
                           if self._transport is not None else None)
            if listen_sock is not None:
                sel.register(listen_sock, selectors.EVENT_READ, "listen")
            elif self._fixed_link is not None:
                sel.register(self._fixed_link.sock, selectors.EVENT_READ,
                             self._fixed_link)
            if self._uplink is not None:
                sel.register(self._uplink.fileno, selectors.EVENT_READ,
                             "uplink")
            inject_r = self._inject_r
            assert inject_r is not None  # __init__ makes it; stop() joins first
            sel.register(inject_r, selectors.EVENT_READ, "inject")
            self._next_beacon = time.monotonic()
            while self.running:
                for key, _events in sel.select(timeout=_SELECT_TIMEOUT):
                    if key.data == "listen":
                        self._accept(sel)
                    elif key.data == "uplink":
                        self._handle_uplink(sel, key)
                    elif key.data == "inject":
                        self._drain_inject(sel)
                    else:
                        link = key.data
                        if link not in self._links:
                            continue
                        if not self._handle_link(link):
                            self._drop_link(link, sel)
                self._beacon_tick()
        except Exception as exc:  # the loop must fail loudly, not silently
            if self.running:
                self._record_error(exc)
        finally:
            sel.close()

    def _accept(self, sel: selectors.DefaultSelector) -> None:
        assert self._transport is not None  # transport mode only
        try:
            link = self._transport.accept()
        except OSError:
            return  # would block or closing listener
        with self._lock:
            self._links[link] = StaSession()
        sel.register(link.sock, selectors.EVENT_READ, link)
        _LOG.debug("air link accepted")

    # ------------------------------------------------------------------
    # raw injection (test / negative-path API)
    # ------------------------------------------------------------------

    @property
    def links(self) -> List[AirSocket]:
        """Snapshot of the currently connected air links."""
        with self._lock:
            return list(self._links)

    def inject_raw(self, link: AirSocket, frame: bytes) -> None:
        """Deliver ``frame`` to ``link`` as if it arrived over the air.

        The frame takes the same receive path (including the ``frame``
        hook) as a real transmission, bypassing socket plumbing so tests
        can craft hostile frames without hand-rolling the wire prefix.
        Delivery happens on the loop thread, not synchronously here;
        raises StateError unless the AP is running.
        """
        if not self.running:
            raise StateError("AP is not running")
        with self._lock:
            self._inject_queue.append((link, frame))
        os.write(self._inject_w, b"I")

    def _drain_inject(self, sel: selectors.DefaultSelector) -> None:
        inject_r = self._inject_r
        assert inject_r is not None  # stop() joins the loop before closing
        try:
            os.read(inject_r, 4096)
        except BlockingIOError:
            pass
        with self._lock:
            pending = list(self._inject_queue)
            self._inject_queue.clear()
        for link, frame in pending:
            session = self._links.get(link)
            if session is None:
                continue  # link departed between queueing and draining
            try:
                self._handle_frame(link, session, frame)
            except _DropLink:
                self._drop_link(link, sel)
            except ValueError:
                self.malformed_frames += 1
            except OSError as exc:
                self._record_error(exc)

    def _drop_link(self, link: AirSocket, sel: selectors.DefaultSelector) -> None:
        try:
            sel.unregister(link.sock)
        except (KeyError, ValueError):
            pass
        link.close()
        with self._lock:
            self._links.pop(link, None)

    def _close_inject_pipe(self) -> None:
        for attr in ("_inject_r", "_inject_w"):
            fd = getattr(self, attr)
            if fd is not None:
                setattr(self, attr, None)
                try:
                    os.close(fd)
                except OSError:
                    pass

    def _beacon_tick(self) -> None:
        now = time.monotonic()
        if now < self._next_beacon:
            return
        self._next_beacon = now + self.config.beacon_interval
        with self._lock:
            links = list(self._links)
        for link in links:
            # Beacons never stop, associated or not: a real AP keeps
            # beaconing, and stations (wpa_supplicant among them) tear
            # the link down on beacon loss.  802.11 beacons are always
            # broadcast -- a unicast DA is non-standard and real stacks
            # (mac80211 included) do not reliably process them.
            try:
                frame = self._beacon_frame(BROADCAST_ADDR)
                link.send(frame)
                self.beacons_sent += 1
                self.hooks.fire("send", frame)
            except OSError:
                # A station that leaves mid-beacon is normal; never fatal.
                _LOG.debug("beacon send failed (station departing?)",
                           exc_info=True)

    def _beacon_frame(self, dest: bytes) -> bytes:
        body = build_beacon(
            self.bssid, self.ssid,
            timestamp=int(time.monotonic() * 1_000_000) & 0xFFFFFFFFFFFFFFFF,
            beacon_int=100, capability=0x0011, rates=self.config.rates,
            ds_params=self.config.ds_params,
            extra_ies=self._security_ies())
        fc = FTYPE_MGMT | STYPE_BEACON
        seq = self._next_seq()
        return Dot11Header(fc, 0, dest, self.bssid, self.bssid,
                           (seq << 4) & 0xFFF0).pack() + body

    def _security_ies(self) -> Tuple[Tuple[int, bytes], ...]:
        """RSN IE for secured networks; nothing for an open one."""
        if self._open_mode:
            return ()
        return ((EID_RSN, self.rsn_ie[2:]),)

    def _next_seq(self) -> int:
        self._tx_seq = (self._tx_seq + 1) & 0xFFF
        return self._tx_seq

    # ------------------------------------------------------------------
    # frame dispatch
    # ------------------------------------------------------------------

    def _handle_link(self, link: AirSocket) -> bool:
        """Process one poll round; False drops (and closes) the link."""
        session = self._links.get(link)
        if session is None:
            return True
        try:
            frames = link.poll_frames(timeout=0.0)
        except ConnectionClosed:
            return False
        except OSError as exc:
            self._record_error(exc)
            return False
        for frame in frames:
            try:
                self._handle_frame(link, session, frame)
            except _DropLink:
                return False
            except ValueError:
                self.malformed_frames += 1
            except OSError as exc:
                self._record_error(exc)
                return False
        return True

    def _handle_frame(self, link: AirSocket, session: StaSession,
                      frame: bytes) -> None:
        self.hooks.fire("frame", frame)
        if len(frame) < 24:
            raise FrameError("frame too short")
        fc = int.from_bytes(frame[0:2], "little")
        hdr = Dot11Header.parse(frame)
        if not session.sta_addr:
            session.sta_addr = hdr.addr2
        body = frame[hdr.body_offset:]
        if is_mgmt(fc):
            subtype = fc & 0x00F0
            if subtype == STYPE_AUTH:
                self._handle_auth(link, session, body)
            elif subtype == STYPE_ASSOC_REQ:
                self._handle_assoc(link, session, body)
            elif subtype == STYPE_DEAUTH:
                self._handle_deauth(link, session, body, deauth=True)
            elif subtype == STYPE_DISASSOC:
                self._handle_deauth(link, session, body, deauth=False)
            elif subtype == STYPE_PROBE_REQ:
                self._handle_probe(link, session, body)
            else:
                self.malformed_frames += 1
        else:
            # Data frames carry EAPOL during the handshake; anything else
            # is CCMP user traffic on the secured data path.
            eapol = unwrap_eapol_80211(body)
            if eapol is None:
                self._handle_data(session, frame, fc, hdr, body)
            else:
                self._handle_eapol(link, session, eapol)

    def _handle_data(self, session: StaSession, frame: bytes, fc: int,
                     hdr: Dot11Header, body: bytes) -> None:
        """STA -> AP user traffic: replay-check, decrypt, forward uplink."""
        if self._open_mode:
            if fc & FCTL_PROTECTED:
                self.data_dropped += 1  # open BSS carries plain frames only
                return
            self.data_frames += 1
            # ToDS: DA=A3, SA=A2.
            self._forward_to_uplink(llc_snap_unwrap(body, hdr.addr3, hdr.addr2))
            return
        if not (fc & FCTL_PROTECTED) or not session.secured or not session.tk:
            self.data_dropped += 1
            return
        if len(body) < 8:
            raise FrameError("data frame too short for a CCMP header")
        pn = ccmp_header_to_pn(body[:8])
        if not session.rx_window.check_and_mark(int.from_bytes(pn, "big")):
            self.data_replay_failures += 1
            return
        try:
            plain = ccmp_decrypt(session.tk, frame, pn, ta=hdr.addr2)
        except ValueError:
            self.data_decrypt_failures += 1
            return
        self.data_frames += 1
        self._forward_to_uplink(
            llc_snap_unwrap(plain[hdr.body_offset:], hdr.addr3, hdr.addr2))

    def _forward_to_uplink(self, eth: bytes) -> None:
        if self._uplink is None:
            self.data_dropped += 1  # nowhere to forward
            return
        try:
            self._uplink.send(eth)
        except OSError:
            # Wired side full: drop the frame and keep serving the BSS
            # rather than letting backpressure kill the loop thread.
            self.data_dropped += 1
            return
        self.air_to_uplink += 1

    # ------------------------------------------------------------------
    # uplink (wired side) -> air
    # ------------------------------------------------------------------

    def _handle_uplink(self, sel: selectors.DefaultSelector,
                       key: selectors.SelectorKey) -> None:
        """Drain the wired endpoint; fatal errors kill just the uplink."""
        assert self._uplink is not None
        try:
            while True:
                self._uplink_frame(self._uplink.read())
        except BlockingIOError:
            return  # drained for this round
        except (ConnectionClosed, OSError) as exc:
            self._record_error(exc)
            try:
                sel.unregister(key.fileobj)
            except (KeyError, ValueError):
                pass

    def _uplink_frame(self, eth: bytes) -> None:
        """Forward one Ethernet frame from the wired side to the air.

        Broadcast/multicast destinations fan out to every secured station
        under the GTK (shared PN counter); unicast destinations go to the
        one matching station under its TK.  An open BSS fans the same way
        with plain frames.  The mock is a hub: no MAC learning, no
        intra-BSS switching, no filtering.
        """
        if len(eth) < 14:
            self.malformed_frames += 1
            return
        dst, src = eth[0:6], eth[6:12]
        with self._lock:
            sessions = [(link, s) for link, s in self._links.items()
                        if s.associated and s.secured]
        # (link, key, pn); key/pn are None on an open BSS
        targets: List[Tuple[AirSocket, Optional[bytes], Optional[bytes]]] = []
        if dst[0] & 0x01:  # multicast or broadcast: GTK to everyone
            if self._open_mode:
                targets = [(link, None, None) for link, _s in sessions]
            else:
                self._mcast_pn += 1
                mcast_pn = self._mcast_pn.to_bytes(6, "big")
                targets = [(link, s.gtk, mcast_pn) for link, s in sessions]
        else:
            for link, s in sessions:
                if s.sta_addr == dst:
                    if self._open_mode:
                        targets.append((link, None, None))
                    else:
                        s.tx_pn += 1
                        targets.append((link, s.tk,
                                        s.tx_pn.to_bytes(6, "big")))
        if not targets:
            self.uplink_dropped += 1
            return
        for link, key, pn in targets:
            try:
                self._send_data(link, dst, src, eth, key, pn)
            except OSError:
                self.uplink_dropped += 1

    def _send_data(self, link: AirSocket, dst: bytes, src: bytes,
                   eth: bytes, key: Optional[bytes], pn: Optional[bytes]) -> None:
        plain = build_data_frame(dst, self.bssid, src, llc_snap_wrap(eth),
                                 seq=self._next_seq(), from_ds=True,
                                 qos_ctl=0)
        if key is not None and pn is not None:
            plain = ccmp_encrypt(key, plain, pn, self.bssid)
        link.send(plain)
        self.hooks.fire("send", plain)
        self.uplink_to_air += 1

    def _send_mgmt(self, link: AirSocket, session: StaSession,
                   subtype: int, body: bytes) -> None:
        fc = FTYPE_MGMT | subtype
        a1 = session.sta_addr or BROADCAST_ADDR
        seq = self._next_seq()
        frame = Dot11Header(fc, 0, a1, self.bssid, self.bssid,
                            (seq << 4) & 0xFFF0).pack() + body
        link.send(frame)
        self.hooks.fire("send", frame)

    def _handle_auth(self, link: AirSocket, session: StaSession, body: bytes) -> None:
        self.auth_frames += 1
        parsed = parse_authentication(body)
        alg = parsed["auth_alg"]
        # The reply carries the next transaction sequence number, not an
        # echo of the request's: real clients (mac80211 rx_auth) require
        # the auth response at request_seq + 1 and drop anything else.
        resp_txn = (parsed["transaction"] + 1) & 0xFFFF
        if alg not in (0, 3):  # open system / legacy shared key only
            self._send_mgmt(link, session, STYPE_AUTH,
                            build_authentication(alg, resp_txn,
                                                 _STATUS_REJECT))
            return
        session.authenticated = True
        self._send_mgmt(link, session, STYPE_AUTH,
                        build_authentication(alg, resp_txn,
                                             _STATUS_SUCCESS))

    def _handle_probe(self, link: AirSocket, session: StaSession,
                      body: bytes) -> None:
        ssid = find_ie(parse_ies(body), 0)
        if ssid is not None and ssid != self.ssid:
            return  # not for us
        self._send_mgmt(link, session, STYPE_PROBE_RESP,
                        build_beacon(self.bssid, self.ssid,
                                     timestamp=int(time.monotonic() * 1_000_000),
                                     beacon_int=100, capability=0x0011,
                                     rates=self.config.rates,
                                     ds_params=self.config.ds_params,
                                     extra_ies=self._security_ies()))

    def _handle_assoc(self, link: AirSocket, session: StaSession,
                      body: bytes) -> None:
        self.assoc_frames += 1
        if not session.authenticated:
            # Unsolicited association: hostap tears the station down.
            self._send_mgmt(link, session, STYPE_DEAUTH,
                            build_deauth(_REASON_CLASS2_FRAME))
            raise _DropLink
        parsed = parse_association_request(body)
        rsn_payload = find_ie(parsed["ies"], EID_RSN)
        if self._open_mode:
            reject = parsed["ssid"] != self.ssid
        else:
            reject = (parsed["ssid"] != self.ssid or rsn_payload is None)
            if not reject and rsn_payload is not None:
                try:
                    rsn = parse_rsn_ie(rsn_payload)
                    reject = (AKM_PSK not in rsn["akms"]
                              or CIPHER_CCMP not in rsn["pairwise"])
                except ValueError:
                    reject = True
        if reject:
            self.assoc_rejected += 1
            self._send_mgmt(link, session, STYPE_ASSOC_RESP,
                            build_association_response(status=_STATUS_REJECT,
                                                       aid=0, rates=self.config.rates))
            return
        session.aid = self._next_aid
        self._next_aid += 1
        session.associated = True
        session.rsn_ie = build_ie(EID_RSN, rsn_payload) if rsn_payload else b""
        if self._open_mode:
            # Open network: no key material, no 4-way handshake — the
            # station is "secured" (i.e. usable) as soon as it associates.
            session.secured = True
            self._send_mgmt(link, session, STYPE_ASSOC_RESP,
                            build_association_response(status=_STATUS_SUCCESS,
                                                       aid=session.aid,
                                                       rates=self.config.rates))
            return
        assert self.passphrase is not None  # open mode returned above
        session.pmk = derive_pmk(self.passphrase, self.ssid)
        session.anonce = os.urandom(32)
        session.gmk = self.config.gmk if self.config.gmk is not None else os.urandom(16)
        session.gnonce = (self.config.gnonce if self.config.gnonce is not None
                          else os.urandom(32))
        if self.config.gtk is not None:
            session.gtk = self.config.gtk
        else:
            session.gtk = derive_gtk(session.gmk, self.bssid, session.gnonce,
                                     16, self.config.time_bytes,
                                     self.config.random_bytes)
        # The response carries the AP's own RSN IE (empty on an open BSS).
        self._send_mgmt(link, session, STYPE_ASSOC_RESP,
                        build_association_response(status=_STATUS_SUCCESS,
                                                   aid=session.aid,
                                                   rates=self.config.rates,
                                                   extra_ies=self._security_ies()))
        # M1 carries replay counter 0; the counter then advances to 1 for M3.
        session.expect = "m2"
        session.replay = 0
        self.hooks.fire("associate", session.sta_addr)
        self._send_eapol(link, session,
                         build_m1(session.anonce, replay_counter_bytes(0)))
        session.replay = 1

    def _handle_deauth(self, link: AirSocket, session: StaSession,
                       body: bytes, deauth: bool) -> None:
        reason = parse_deauth(body)["reason_code"]
        self.hooks.fire("deauth", session.sta_addr, reason)
        self._send_mgmt(link, session,
                        STYPE_DEAUTH if deauth else STYPE_DISASSOC,
                        build_deauth(reason) if deauth
                        else build_disassoc(reason))
        raise _DropLink

    def _handle_eapol(self, link: AirSocket, session: StaSession,
                      eapol: bytes) -> None:
        self.eapol_frames += 1
        version, pkt_type, _ = parse_eapol_header(eapol)
        # hostap accepts any EAPOL version >= 1; real clients send 1.
        if version < 1 or pkt_type != EAPOL_TYPE_KEY:
            self.unexpected_eapol += 1
            return
        kb = parse_key_body(eapol[4:])
        if session.expect == "m2":
            self._handshake_m2(link, session, eapol, kb)
        elif session.expect == "m4":
            self._handshake_m4(link, session, eapol, kb)
        else:
            self.unexpected_eapol += 1

    def _handshake_m2(self, link: AirSocket, session: StaSession,
                      eapol: bytes, kb: Dict[str, Any]) -> None:
        rc = int.from_bytes(kb["replay_counter"], "big")
        if rc != 0 or not session.anonce:
            self.replay_failures += 1
            self._teardown(link, session, _REASON_MIC_FAILURE)
            return
        kck, kek, tk = derive_ptk(session.pmk, self.bssid, session.sta_addr,
                                  session.anonce, kb["nonce"])
        if not verify_mic(kck, eapol):
            self.mic_failures += 1
            self._teardown(link, session, _REASON_MIC_FAILURE)
            return
        session.snonce = kb["nonce"]
        session.kck, session.kek, session.tk = kck, kek, tk
        m3 = build_m3(kck, kek, session.anonce,
                      replay_counter_bytes(session.replay), self.rsn_ie,
                      session.gtk, key_index=self.config.key_index)
        session.expect = "m4"
        self._send_eapol(link, session, m3)
        session.replay = 2

    def _handshake_m4(self, link: AirSocket, session: StaSession,
                      eapol: bytes, kb: Dict[str, Any]) -> None:
        rc = int.from_bytes(kb["replay_counter"], "big")
        if rc != 1:
            self.replay_failures += 1
            self._teardown(link, session, _REASON_MIC_FAILURE)
            return
        if not verify_mic(session.kck, eapol):
            self.mic_failures += 1
            self._teardown(link, session, _REASON_MIC_FAILURE)
            return
        session.secured = True
        session.expect = None
        self.handshakes_completed += 1
        self.hooks.fire("handshake", session.sta_addr)
        _LOG.info("4-way handshake complete with %s",
                  session.sta_addr.hex(":"))

    def _send_eapol(self, link: AirSocket, session: StaSession,
                    eapol: bytes) -> None:
        frame = eapol_data_frame(self.bssid, session.sta_addr, eapol,
                                 to_sta=True, seq=self._next_seq())
        link.send(frame)
        self.hooks.fire("send", frame)

    def _teardown(self, link: AirSocket, session: StaSession, reason: int) -> None:
        self.hooks.fire("deauth", session.sta_addr, reason)
        _LOG.warning("tearing down %s: handshake failure (reason %d)",
                     session.sta_addr.hex(":"), reason)
        try:
            self._send_mgmt(link, session, STYPE_DEAUTH,
                            build_deauth(reason))
        except OSError:
            pass
        raise _DropLink
