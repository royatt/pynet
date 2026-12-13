#!/usr/bin/env python3
"""wmediumd ferry for the packaged QEMU e2e test (runs inside the guest).

Registers as mac80211_hwsim wmediumd, ships every radio TX frame to the
host over TCP (4-byte BE length + raw 802.11, no radiotap/FCS), answers
TX_INFO with the kernel's raw TX_INFO blob echoed verbatim, and injects
frames the host sends into the radio that beacons the target SSID.

Usage: qemu_ferry.py <tcp-port> <ssid>
"""
import select
import socket
import struct
import sys
import time

PORT = int(sys.argv[1])
SSID = sys.argv[2].encode()

NETLINK_GENERIC = 16
GENL_ID_CTRL = 0x10
CTRL_CMD_NEWFAMILY = 1
CTRL_CMD_GETFAMILY = 3
CTRL_ATTR_FAMILY_ID = 1
CTRL_ATTR_FAMILY_NAME = 2
NLMSG_ERROR = 2
NLM_F_REQUEST = 0x01
NLM_F_ACK = 0x04

HWSIM_FAMILY = b"MAC80211_HWSIM"
HWSIM_CMD_REGISTER = 1
HWSIM_CMD_FRAME = 2
HWSIM_CMD_TX_INFO_FRAME = 3
HWSIM_ATTR_ADDR_RECEIVER = 1
HWSIM_ATTR_ADDR_TRANSMITTER = 2
HWSIM_ATTR_FRAME = 3
HWSIM_ATTR_FLAGS = 4
HWSIM_ATTR_RX_RATE = 5
HWSIM_ATTR_SIGNAL = 6
HWSIM_ATTR_TX_INFO = 7
HWSIM_ATTR_COOKIE = 8
HWSIM_TX_CTL_NO_ACK = 0x2
HWSIM_TX_STAT_ACK = 0x4


def log(msg):
    sys.stderr.write("[ferry %s] %s\n" % (time.strftime("%H:%M:%S"), msg))
    sys.stderr.flush()


def nla(attr_type, payload):
    ln = 4 + len(payload)
    return struct.pack("<HH", ln, attr_type) + payload + b"\x00" * ((-ln) % 4)


_SEQ = [0]


def genl_msg(family_id, cmd, attrs=b""):
    _SEQ[0] += 1
    body = struct.pack("BBH", cmd, 1, 0) + attrs
    return struct.pack("<IHHII", 16 + len(body), family_id,
                       NLM_F_REQUEST | NLM_F_ACK, _SEQ[0], 0) + body


def parse_nlmsgs(buf):
    off = 0
    while off + 16 <= len(buf):
        (ln, nlt, _flags, _seq, _pid) = struct.unpack_from("<IHHII", buf, off)
        if ln < 16 or off + ln > len(buf):
            break
        yield nlt, buf[off + 16:off + ln]
        off += (ln + 3) & ~3


def parse_attrs(buf):
    off = 0
    while off + 4 <= len(buf):
        (ln, nlt) = struct.unpack_from("<HH", buf, off)
        if ln < 4 or off + ln > len(buf):
            break
        yield nlt & 0x3FFF, buf[off + 4:off + ln]
        off += (ln + 3) & ~3


def beacon_ssid(frame):
    """Return the SSID of a beacon/probe-response frame, else None."""
    if len(frame) < 38:
        return None
    fc = frame[0] | frame[1] << 8
    # subtype (bits 4-7) must be beacon (8) or probe response (5); the
    # ToDS/FromDS flags live in bits 8-9 of fc.
    if ((fc >> 4) & 0x0F) not in (5, 8) or (fc & 0x0300):
        return None
    i = 36  # 24-byte MAC header + timestamp/interval/capability
    while i + 2 <= len(frame):
        ie_id, ie_len = frame[i], frame[i + 1]
        if ie_id == 0:
            return frame[i + 2:i + 2 + ie_len]
        i += 2 + ie_len
    return None


class Genl:
    def __init__(self):
        self.s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW,
                               NETLINK_GENERIC)
        self.s.bind((0, 0))
        self.s.setblocking(False)

    def send(self, family_id, cmd, attrs=b""):
        msg = genl_msg(family_id, cmd, attrs)
        (seq,) = struct.unpack_from("<I", msg, 8)
        self.s.send(msg)
        return seq

    def recv_msgs(self, timeout=0.0):
        try:
            r, _, _ = select.select([self.s], [], [], timeout)
        except OSError:
            return []
        if not r:
            return []
        try:
            data = self.s.recv(65536)
        except OSError:
            return []
        return list(parse_nlmsgs(data))

    def resolve_family(self):
        attrs = nla(CTRL_ATTR_FAMILY_NAME, HWSIM_FAMILY + b"\x00")
        self.send(GENL_ID_CTRL, CTRL_CMD_GETFAMILY, attrs)
        deadline = time.time() + 3.0
        while time.time() < deadline:
            for nlt, body in self.recv_msgs(1.0):
                if nlt == GENL_ID_CTRL and body and body[0] == CTRL_CMD_NEWFAMILY:
                    for at, av in parse_attrs(body[4:]):
                        if at == CTRL_ATTR_FAMILY_ID:
                            return struct.unpack("<H", av[:2])[0]
                elif nlt == NLMSG_ERROR:
                    (err,) = struct.unpack("<i", body[:4])
                    if err:
                        raise RuntimeError("GETFAMILY failed: %d" % err)
        raise RuntimeError("family resolution timed out")


def main():
    g = Genl()
    fid = g.resolve_family()
    g.send(fid, HWSIM_CMD_REGISTER)
    deadline = time.time() + 3.0
    registered = False
    while time.time() < deadline:
        for nlt, body in g.recv_msgs(1.0):
            if nlt == NLMSG_ERROR:
                (err,) = struct.unpack("<i", body[:4])
                registered = err == 0
                break
        if registered:
            break
    log("registered as wmediumd: %s" % registered)

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(1)
    srv.setblocking(False)
    log("listening on :%d" % PORT)

    conn = None
    rbuf = b""
    addr_ap = None

    while True:
        rlist = [g.s, srv] + ([conn] if conn is not None else [])
        try:
            r, _, _ = select.select(rlist, [], [], 1.0)
        except OSError as exc:
            log("select error: %s" % exc)
            break

        if g.s in r:
            for nlt, body in g.recv_msgs(0.0):
                if nlt == NLMSG_ERROR:
                    continue
                if not body or body[0] != HWSIM_CMD_FRAME:
                    continue
                attrs = dict(parse_attrs(body[4:]))
                frame = attrs.get(HWSIM_ATTR_FRAME, b"")
                txattrs = attrs.get(HWSIM_ATTR_ADDR_TRANSMITTER, b"")
                flags = struct.unpack("<I", attrs.get(
                    HWSIM_ATTR_FLAGS, b"\x00\x00\x00\x00"))[0]
                cookie = attrs.get(HWSIM_ATTR_COOKIE, b"\x00" * 8)
                signal = attrs.get(HWSIM_ATTR_SIGNAL, b"\x1e\x00\x00\x00")
                txinfo_raw = attrs.get(HWSIM_ATTR_TX_INFO,
                                       b"\x00\x01\xff\x00\xff\x00\xff\x00")
                if addr_ap is None and txattrs and beacon_ssid(frame) == SSID:
                    addr_ap = txattrs
                    log("AP radio learned: %s" % addr_ap.hex(":"))
                if conn is not None and frame:
                    try:
                        conn.sendall(struct.pack(">I", len(frame)) + frame)
                    except OSError:
                        conn = None
                tx_flags = (flags & HWSIM_TX_CTL_NO_ACK) | HWSIM_TX_STAT_ACK
                reply = genl_msg(fid, HWSIM_CMD_TX_INFO_FRAME, b"".join([
                    nla(HWSIM_ATTR_ADDR_TRANSMITTER, txattrs),
                    nla(HWSIM_ATTR_FLAGS, struct.pack("<I", tx_flags)),
                    nla(HWSIM_ATTR_COOKIE, cookie),
                    nla(HWSIM_ATTR_SIGNAL, signal),
                    nla(HWSIM_ATTR_TX_INFO, txinfo_raw),
                ]))
                try:
                    g.s.send(reply)
                except OSError as exc:
                    log("TX_INFO send failed: %s" % exc)

        if srv in r:
            client, addr = srv.accept()
            if conn is not None:
                try:
                    conn.close()
                except OSError:
                    pass
            client.setblocking(False)
            client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            conn = client
            rbuf = b""
            log("host connected from %s:%d" % addr)

        if conn is not None and conn in r:
            try:
                data = conn.recv(65536)
            except OSError:
                data = b""
            if not data:
                log("host disconnected")
                try:
                    conn.close()
                except OSError:
                    pass
                conn = None
                rbuf = b""
            else:
                rbuf += data
                while len(rbuf) >= 4:
                    (ln,) = struct.unpack_from(">I", rbuf, 0)
                    if len(rbuf) < 4 + ln:
                        break
                    frame = rbuf[4:4 + ln]
                    rbuf = rbuf[4 + ln:]
                    if addr_ap is None:
                        log("dropping host frame (AP radio unknown)")
                        continue
                    inject = genl_msg(fid, HWSIM_CMD_FRAME, b"".join([
                        nla(HWSIM_ATTR_ADDR_RECEIVER, addr_ap),
                        nla(HWSIM_ATTR_FRAME, frame),
                        nla(HWSIM_ATTR_RX_RATE, struct.pack("<I", 0)),
                        nla(HWSIM_ATTR_SIGNAL, struct.pack("<I", 30)),
                    ]))
                    try:
                        g.s.send(inject)
                    except OSError as exc:
                        log("host inject failed: %s" % exc)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:  # noqa: BLE001
        log("FATAL: %r" % exc)
        raise
