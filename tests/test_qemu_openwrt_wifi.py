"""End-to-end WPA2 proof against a real hostapd in an OpenWrt QEMU guest.

Boots the stock OpenWrt x86_64 image under KVM (two mac80211_hwsim
radios), runs a wmediumd ferry inside the guest that ships every frame
to the host over TCP, then from pynet's MockSTA:

  1. completes the full WPA2 4-way handshake with real hostapd, and
  2. proves the encrypted data path: ARP + ICMP echo round trip through
     the guest kernel (host TX -> kernel TK decrypt -> L3 -> kernel TX
     encrypt -> host RX decrypt), with kernel L3 counters as
     corroboration.

Skipped unless qemu-system-x86_64/qemu-img, /dev/kvm and a base image
are available.  Image: $PYNET_QEMU_IMAGE, else globbed from
~/code/qemu-wifi-spike/openwrt-*.img.  The stock image is stripped, so
the first boot installs the wireless stack via apk (needs internet);
a pre-provisioned image skips that.  Runtime ~2-5 min; the guest is
ephemeral (fresh qcow2 overlay in a temp dir, removed afterwards).
"""
import glob
import os
import shutil
import socket
import struct
import subprocess
import time

import pytest

from pynet.wifi.client import MockSTA
from pynet.wifi.frames import CIPHER_CCMP
from pynet.wifi.keys import build_rsn_ie, derive_pmk
from pynet.wifi.transport import TcpTransport

SSID = b"pynet-test"
PASSPHRASE = "hello1234"
AP_IP = b"\x0a\x63\x00\x01"   # 10.99.0.1 (guest ap0)
STA_IP = b"\x0a\x63\x00\x02"  # 10.99.0.2 (MockSTA)
BSSID = "02:00:00:00:00:00"
_FERRY_SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                          "data", "qemu_ferry.py")


# --- frame builders (same wire format as the spike harness) -------------

def _cksum(data):
    if len(data) % 2:
        data += b"\x00"
    s = sum(int.from_bytes(data[i:i + 2], "big") for i in range(0, len(data), 2))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def _build_ip(src, dst, proto, payload):
    tot = 20 + len(payload)
    hdr = bytearray()
    hdr += bytes((0x45, 0x00))
    hdr += tot.to_bytes(2, "big")
    hdr += (0x1234).to_bytes(2, "big")          # id
    hdr += (0x0000).to_bytes(2, "big")          # flags/frag
    hdr += bytes((64, proto))                   # ttl, proto
    hdr += b"\x00\x00"                          # cksum placeholder
    hdr += src + dst
    c = _cksum(bytes(hdr))
    hdr[10:12] = c.to_bytes(2, "big")
    return bytes(hdr) + payload


def _build_echo(typ, ident, seq, data):
    body = bytearray()
    body += bytes((typ, 0x00))
    body += b"\x00\x00"                         # cksum placeholder
    body += ident.to_bytes(2, "big") + seq.to_bytes(2, "big")
    body += data
    c = _cksum(bytes(body))
    body[2:4] = c.to_bytes(2, "big")
    return bytes(body)


def _parse_echo(msg):
    """Return (typ, ident, seq, data) for an ICMP message, else None."""
    if len(msg) < 8:
        return None
    return msg[0], msg[4] << 8 | msg[5], msg[6] << 8 | msg[7], msg[8:]


def _arp_request(sta_mac, sender_ip, target_ip):
    body = struct.pack(">HHBBH", 1, 0x0800, 6, 4, 1)
    body += sta_mac + sender_ip + b"\x00" * 6 + target_ip
    body += b"\x00" * (46 - len(body))
    return b"\xff" * 6 + sta_mac + b"\x08\x06" + body


def _build_arp_reply(req_eth, sta_mac):
    """Answer an ARP request: 'STA_IP is-at sta_mac'."""
    target_mac = req_eth[6:12]                  # requester (SA of request)
    target_ip = req_eth[28:32]                  # requester IP
    body = struct.pack(">HHBBH", 1, 0x0800, 6, 4, 2)   # ARP reply
    body += sta_mac + STA_IP + target_mac + target_ip
    body += b"\x00" * (46 - len(body))
    return target_mac + sta_mac + b"\x08\x06" + body


# --- guest lifecycle -----------------------------------------------------

def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _find_image():
    env = os.environ.get("PYNET_QEMU_IMAGE")
    if env:
        return env if os.path.isfile(env) else None
    for path in sorted(glob.glob(
            os.path.expanduser("~/code/qemu-wifi-spike/openwrt-*combined*.img"))):
        return path
    return None


def _ssh(port, cmd, stdin_text=None, timeout=30):
    return subprocess.run(
        ["ssh", "-o", "StrictHostKeyChecking=no",
         "-o", "UserKnownHostsFile=/dev/null", "-o", "ConnectTimeout=5",
         "-p", str(port), "root@127.0.0.1", cmd],
        input=stdin_text, capture_output=True, text=True, timeout=timeout)


def _serial_cmd(sock_path, cmd, wait=2.0):
    """Run one command on the guest's serial console; return the output."""
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect(sock_path)
    s.sendall((cmd + "\n").encode())
    time.sleep(wait)
    s.setblocking(False)
    try:
        out = s.recv(1 << 16)
    except BlockingIOError:
        out = b""
    s.close()
    return out


def _wait_serial_prompt(sock_path, timeout=120):
    """Wait for the guest's init to hand out a shell prompt."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            if b"#" in _serial_cmd(sock_path, "", wait=1.0):
                return True
        except OSError:
            pass  # qemu hasn't created the socket yet
        time.sleep(2)
    return False


def _snmp(port, proto, field):
    out = _ssh(port, "grep '^%s:' /proc/net/snmp" % proto).stdout
    lines = out.splitlines()
    if len(lines) < 2:
        return None
    hdr, val = lines[0].split()[1:], lines[1].split()[1:]
    return int(val[hdr.index(field)])


def _counters(port):
    return {"IpInReceives": _snmp(port, "Ip", "InReceives"),
            "IcmpInEchos": _snmp(port, "Icmp", "InEchos")}


_GUEST_SETUP = """\
set -x
# The stock image is stripped (no wireless stack): install what the test
# needs via apk (slirp provides NAT/DNS).  Skipped if already present.
if ! modprobe mac80211_hwsim 2>/dev/null || \
   ! command -v python3 >/dev/null 2>&1; then
  apk update >/tmp/apk.log 2>&1 || {{ echo NO_PKGS; exit 1; }}
  apk add hostapd-basic-mbedtls iw python3-light \\
    kmod-cfg80211 kmod-mac80211 kmod-mac80211-hwsim \\
    kmod-crypto-null kmod-crypto-aead kmod-crypto-manager \\
    kmod-crypto-hmac kmod-crypto-sha3 kmod-crypto-sha512 \\
    kmod-crypto-rng kmod-crypto-geniv kmod-crypto-seqiv \\
    kmod-crypto-ctr kmod-crypto-ccm kmod-crypto-cmac \\
    kmod-crypto-gf128 kmod-crypto-ghash kmod-crypto-gcm \\
    >>/tmp/apk.log 2>&1 || {{ echo NO_PKGS; exit 1; }}
  modprobe mac80211_hwsim || {{ echo NO_MODPROBE; exit 1; }}
fi
i=0
while [ $i -lt 30 ]; do
  n=$(ls /sys/class/ieee80211/ 2>/dev/null | wc -l)
  [ "$n" -ge 2 ] && break
  sleep 1; i=$((i+1))
done
[ "$n" -ge 2 ] || {{ echo NO_RADIOS; exit 1; }}
PHY=$(ls /sys/class/ieee80211/ | sort -V | head -1)
# "type managed": iw refuses "type ap" without a running daemon; hostapd
# flips the interface to AP mode itself once it starts.
iw phy $PHY interface add ap0 type managed 2>/dev/null || true
[ -d /sys/class/net/ap0 ] || {{ echo NO_AP0; exit 1; }}
ip link set ap0 down
ip link set ap0 address {bssid}
ip addr flush dev ap0 2>/dev/null || true
ip addr add 10.99.0.1/24 dev ap0
ip link set ap0 up
cat > /tmp/hostapd.conf <<EOF
interface=ap0
driver=nl80211
ssid=pynet-test
channel=6
hw_mode=g
ieee80211n=1
wpa=2
wpa_psk={psk}
wpa_key_mgmt=WPA-PSK
rsn_pairwise=CCMP
EOF
(hostapd /tmp/hostapd.conf >/tmp/hostapd.log 2>&1 &)
i=0
while [ $i -lt 60 ]; do
  grep -q AP-ENABLED /tmp/hostapd.log 2>/dev/null && break
  sleep 1; i=$((i+1))
done
grep -q AP-ENABLED /tmp/hostapd.log || {{ echo NO_AP; exit 1; }}
i=0
while [ $i -lt 15 ]; do
  nft insert rule inet fw4 input iifname "ap0" accept 2>/dev/null && break
  sleep 1; i=$((i+1))
done
(python3 /tmp/qemu_ferry.py 5555 pynet-test >/tmp/ferry.log 2>&1 &)
i=0
while [ $i -lt 15 ]; do
  grep -q listening /tmp/ferry.log 2>/dev/null && break
  sleep 1; i=$((i+1))
done
grep -q listening /tmp/ferry.log || {{ echo NO_FERRY; exit 1; }}
echo GUEST_READY
"""


@pytest.fixture(scope="module")
def guest(tmp_path_factory):
    qemu = os.environ.get("PYNET_QEMU", "qemu-system-x86_64")
    if shutil.which(qemu) is None:
        pytest.skip("%s not on PATH" % qemu)
    if shutil.which("qemu-img") is None:
        pytest.skip("qemu-img not on PATH")
    image = _find_image()
    if image is None:
        pytest.skip("no OpenWrt base image (set PYNET_QEMU_IMAGE)")
    if not os.access("/dev/kvm", os.R_OK | os.W_OK):
        pytest.skip("/dev/kvm unavailable")

    d = tmp_path_factory.mktemp("qemu")
    overlay = str(d / "openwrt.qcow2")
    subprocess.run(["qemu-img", "create", "-f", "qcow2", "-b", image,
                    "-F", "raw", overlay], check=True, capture_output=True)
    ssh_port, ferry_port = _free_port(), _free_port()
    serial_sock = str(d / "serial.sock")
    pidfile = str(d / "qemu.pid")
    try:
        subprocess.run(
            [qemu, "-name", "pynet-e2e", "-accel", "kvm", "-cpu", "qemu64",
             "-smp", "2", "-m", "512",
             "-drive", "file=%s,format=qcow2,if=virtio" % overlay,
             "-netdev",
             "user,id=net0,hostfwd=tcp:127.0.0.1:%d-:22,"
             "hostfwd=tcp:127.0.0.1:%d-:5555" % (ssh_port, ferry_port),
             "-device", "virtio-net-pci,netdev=net0",
             "-display", "none", "-no-reboot",
             "-serial", "unix:%s,server=on,wait=off" % serial_sock,
             "-daemonize", "-pidfile", pidfile],
            check=True, capture_output=True)
    except subprocess.CalledProcessError as exc:
        pytest.skip("qemu failed to start: %s"
                    % exc.stderr.decode(errors="replace")[-400:])

    try:
        # The base image ships lan at 192.168.1.1; slirp hostfwd reaches
        # the guest at 10.0.2.15.  Fix the LAN config over the serial
        # console (ssh is not reachable until this is done).  The dns
        # list is what populates dnsmasq's upstream (resolv.conf.auto);
        # without it the guest has no DNS and apk fails.
        assert _wait_serial_prompt(serial_sock), "no serial prompt in 120 s"
        for cmd in (
                "uci set network.lan.proto='static'",
                "uci set network.lan.ipaddr='10.0.2.15'",
                "uci set network.lan.netmask='255.255.255.0'",
                "uci set network.lan.gateway='10.0.2.2'",
                "uci add_list network.lan.dns='10.0.2.3'",
                "uci commit network",
                "/etc/init.d/network restart",
        ):
            _serial_cmd(serial_sock, cmd, wait=3.0)
        time.sleep(5)

        deadline = time.monotonic() + 150
        while True:
            if _ssh(ssh_port, "true", timeout=10).returncode == 0:
                break
            if time.monotonic() > deadline:
                pytest.fail("guest ssh never came up within 150 s")
            time.sleep(2)

        with open(_FERRY_SRC, encoding="utf-8") as fh:
            ferry_src = fh.read()
        _ssh(ssh_port, "cat > /tmp/qemu_ferry.py", stdin_text=ferry_src)
        script = _GUEST_SETUP.format(bssid=BSSID,
                                     psk=derive_pmk(PASSPHRASE, SSID).hex())
        out = _ssh(ssh_port, "sh -s", stdin_text=script, timeout=600)
        if "GUEST_READY" not in out.stdout:
            if "NO_PKGS" in out.stdout:
                pytest.skip("guest lacks the wireless stack and the apk "
                            "install failed (needs internet on first boot)")
            pytest.fail("guest setup failed:\n%s\n%s"
                        % (out.stdout[-2000:], out.stderr[-2000:]))
        yield {"ssh": ssh_port, "ferry": ferry_port}
    finally:
        if os.path.exists(pidfile):
            with open(pidfile, encoding="utf-8") as fh:
                pid = int(fh.read().strip())
            subprocess.run(["kill", str(pid)], capture_output=True)


def _mock_sta(ferry_port):
    transport = TcpTransport("127.0.0.1", ferry_port)
    return MockSTA(ssid=SSID, passphrase=PASSPHRASE, transport=transport,
                   rsn_ie=build_rsn_ie(group_cipher=CIPHER_CCMP))


def test_qemu_openwrt_handshake(guest):
    """Real hostapd (guest) completes the 4-way handshake with MockSTA."""
    sta = _mock_sta(guest["ferry"])
    sta.start()
    try:
        assert sta.wait_beacon(30), "no beacon: %r" % sta.error
        assert sta.wait_handshake(30), "handshake: %r" % sta.error
        assert sta.state == "secured"
    finally:
        sta.stop()


def test_qemu_openwrt_encrypted_data_path(guest):
    """ICMP echo round trip through the guest kernel under CCMP.

    Phase 1 (control): a broadcast ARP request must be GTK-decrypted and
    rebroadcast by the kernel -- proves the pairwise TK works this moment.
    Phase 2 (test): an ICMP echo request to the guest's own IP; the
    kernel resolves the STA via ARP on air, then replies.  Receiving the
    reply proves host TX -> kernel decrypt -> L3 -> kernel encrypt ->
    ferry -> MockSTA decrypt, end to end.
    """
    pre = _counters(guest["ssh"])
    sta = _mock_sta(guest["ferry"])
    sta.start()
    try:
        assert sta.wait_beacon(30) and sta.wait_handshake(30), \
            "handshake: %r" % sta.error

        # Phase 1: control -- kernel GTK-rebroadcasts a broadcast ARP req.
        sta.send_ethernet(_arp_request(sta.addr, STA_IP, AP_IP))
        rebroadcast = False
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and not rebroadcast:
            if sta.wait_data(0.5):
                rebroadcast = True
                for _ in sta.poll_data():
                    pass
        assert rebroadcast, \
            "kernel never rebroadcast the ARP request (TK broken?)"

        # Stale neighbours from earlier sessions would short-circuit the
        # kernel's ARP; flush so phase 2 proves air-side resolution too.
        _ssh(guest["ssh"], "ip neigh flush dev ap0 2>/dev/null || true")
        time.sleep(1)

        # Phase 2: ICMP echo request to 10.99.0.1 (the guest itself).
        ident, seq = 0x1234, 1
        icmp = _build_echo(8, ident, seq, b"pynet-data-path")
        ip = _build_ip(STA_IP, AP_IP, 1, icmp)
        sta.send_ethernet(sta.ap_addr + sta.addr + b"\x08\x00" + ip)

        got_arp = got_reply = False
        reply_data = b""
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline and not got_reply:
            if not sta.wait_data(0.5):
                continue
            for frame in sta.poll_data():
                if frame[12:14] == b"\x08\x06" and frame[20:22] == b"\x00\x01":
                    sta.send_ethernet(_build_arp_reply(frame, sta.addr))
                    got_arp = True
                elif frame[12:14] == b"\x08\x00" and len(frame) >= 42:
                    ihl = (frame[14] & 0x0F) * 4   # IHL nibble
                    if frame[23] == 1:             # IP protocol = ICMP
                        parsed = _parse_echo(frame[14 + ihl:])
                        if parsed and parsed[0] == 0 and parsed[1] == ident:
                            got_reply, reply_data = True, parsed[3]

        assert got_arp, "kernel never emitted an ARP request for the STA"
        assert got_reply, "no ICMP echo reply from the guest kernel"
        assert reply_data == b"pynet-data-path"

        post = _counters(guest["ssh"])
        delta = {k: post[k] - pre[k] for k in pre
                 if None not in (pre[k], post[k])}
        assert delta.get("IcmpInEchos", 0) >= 1, \
            "kernel ICMP InEchos did not move: %r" % delta
    finally:
        sta.stop()
