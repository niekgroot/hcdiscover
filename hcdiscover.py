#!/usr/bin/env python3
"""
hcdiscover: HControl discovery tool.

Discovers HControl devices (Harman) continuously in the background and
logs them as they are discovered (+), change (~) or are
disconnected (-, no longer replying). Press Enter to list the devices
currently responding. With --timestamps, each live event line starts with
the date and time. With --log, every event is also written, with a
timestamp, to a log file (by default under logs/ next to this script).

Can also be imported as a module (Discovery, list_once).

Discovery:
  request:  UDP broadcast to port 4197, from port 4197, on every network
            interface (as the MUSE VS Code Extension does):
            disco {"params":[...]}\\n
  reply:    UDP unicast from the device to port 4197 on the requester
            (whatever the request's source port):
            @disco {"ip":"...","mac":"...","serialnumber":"...",...}\\n

A device that has no MAC address or serial number yet reports "mac":"" and
"serialnumber":"".

Controllers ("mode":"router" for MUSE, "controller" for BSS OMNI) also list
the HControl devices they can see and the endpoints they host themselves
(e.g. "idevice", "led"), over HControl on TCP 4197 (no login; disco first,
then list, on one connection):
  list {"command":"discovered"}
  @list {"endpoints":[{"ip":"...","realIP":"...","name":"...",...}, ...],"command":"discovered"}
Listed devices that don't already reply are sent discovery directly, until
one has gone EXPIRE_ROUNDS rounds without replying or being listed (or kept
while its controller replies but can't be asked for its list); --target
addresses are sent discovery throughout. The
endpoints a controller hosts (child devices) share the controller's address
and port and don't answer discovery, so they are shown straight from the
list, unless --no-children.

Controllers are asked over secure HControl: starttls on the same port, after
which the connection continues over TLS (controllers with insecure HControl
disabled refuse plain requests with {"error":"unsecure traffic not allowed"}):
  starttls {}
  @starttls
  <TLS handshake, then disco and list as above>
A device that doesn't support starttls (error reply, connection closed, or no
reply) is asked over plain HControl instead, and remembered as plain from then on.

Endpoints off the standard port: a BSS Soundweb OMNI runs a MUSE controller of
its own on the same address, as an HControl endpoint on port 54197 (UDP and
TCP). On its subnet it broadcasts its own disco request from that port, with
"replyport" naming it, as controllers do; any such request off port 4197
makes that address and port a target. Requests from HControl clients (no
replyport, or one other than the port they came from) are not. From other
subnets, every OMNI found is also sent disco on port 54197.

Devices are keyed by (ip, port), which is also where discovery is sent to
them; a child device by its controller's (ip, port) and its name.

With --proxy, the tool is also an HControl router, as a MUSE controller is:
it answers disco requests with its own @disco ("mode":"router"), and on its
HControl port (TCP 4197, or 54197 if 4197 is in use here) answers disco and
list {"command":"discovered"}, over secure HControl (starttls) or plain,
with the devices found. Clients such as AVX Manager fetch the list of every
router they find, so they also find devices they can reach but not discover
themselves, such as those on other subnets. See Proxy.

Usage:
  python3 hcdiscover.py                 # discover continuously
  python3 hcdiscover.py --list          # discover and list once, then exit
  python3 hcdiscover.py --target 172.16.3.1-254,172.16.2.12   # also other subnets/units
  python3 hcdiscover.py --target 172.16.3.0/24 --interval 30  # larger systems
  python3 hcdiscover.py --target 172.16.3.0/24 --no-local     # remote site only
  python3 hcdiscover.py --no-children --timestamps            # no child devices; time each event
  python3 hcdiscover.py --columns ip,name,model,firmware      # fewer columns, for a narrow window
  python3 hcdiscover.py --log                                  # also log to logs/ next to this script

--target addresses are sent discovery in addition to the local broadcasts
(unless --no-local); devices on other subnets reply to this machine's address.
--timestamps applies to live output only, not --list.
  python3 hcdiscover.py --target 172.16.3.0/24 --proxy       # list another subnet's devices to AVX Manager
  python3 hcdiscover.py --install       # then type hcdiscover in any terminal
"""

import argparse
import base64
import ctypes
import ctypes.util
import errno
import hashlib
import ipaddress
import json
import logging
import math
import os
import secrets
import shutil
import socket
import subprocess
import ssl
import sys
import tempfile
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

try:
    import readline  # macOS/Linux: lets log lines restore the input being typed
except ImportError:
    readline = None

HCONTROL_PORT = 4197

# Background discovery: default pause between rounds (--interval; a round is
# one disco request to every target, sent every 5 s like the MUSE VS Code
# Extension) and rounds run in --list mode before listing (each followed by its
# pause, so devices listed by controllers get a full round to reply). A device
# is reported disconnected after EXPIRE_ROUNDS rounds without a reply plus EXPIRE_GRACE_S.
DISCOVERY_INTERVAL_S = 5
LIST_ROUNDS = 2
EXPIRE_ROUNDS = 3
EXPIRE_GRACE_S = 2

# If no device at all replies for this many rounds, the listeners are assumed
# dead and re-opened (before devices are reported disconnected). On macOS a reply to a
# shared address:port goes to one socket only, the one bound most recently, so
# another program binding UDP 4197 later (a second copy of this tool, the MUSE
# VS Code Extension reloading, AVX Manager) takes every reply.
SILENT_ROUNDS = 2

# Pacing for large --target ranges: pause briefly after every SEND_BURST packets.
SEND_BURST = 64
SEND_PAUSE_S = 0.002

# Upper limit on unicast addresses, to catch typos like 10.0.0.0/8.
MAX_TARGETS = 65536

BROADCAST = "255.255.255.255"

# Controller device lists (see above). Fetched at the start of every round,
# and as soon as a controller is first discovered.
CONTROLLER_MODES = ("router", "controller")
CONTROLLER_TIMEOUT_S = 5
LIST_REQUEST = b'list {"command":"discovered"}\n'

# A BSS Soundweb OMNI ("mode":"controller") runs a MUSE controller of its own
# on the same address, as a separate HControl endpoint on this port (UDP and
# TCP). On its own subnet it announces itself with a disco request carrying
# "replyport"; from other subnets it is found by sending disco to this port.
OMNI_MUSE_PORT = 54197

# Secure HControl: switches an HControl connection to TLS. Tried first;
# controllers that don't support it are asked over plain HControl.
STARTTLS_REQUEST = b"starttls {}\n"

# --proxy: an HControl connection with no request for this long is closed.
PROXY_IDLE_S = 120

# Fields asked for in every disco request.
DISCO_PARAMS = [
    "classname", "container", "descriptorversion", "devicelisttime", "devicestate",
    "dhcp", "exclusions", "family", "fingerprint", "gateway", "guid", "inclusions",
    "ip", "label", "lastdeployedtimestamp", "locating", "location", "mac",
    "manufacturer", "mode", "model", "name", "parent", "port", "primarycontrol",
    "protocolversion", "secondarycontrol", "serialnumber", "subnetmask", "version",
]

DISCO_REQUEST = ("disco " + json.dumps({"params": DISCO_PARAMS}, separators=(",", ":")) + "\n").encode()

# Fields reported as changes ("~" notices).
WATCHED_FIELDS = ("name", "model", "mac", "serialnumber", "version", "devicestate")

LOG_DIR = Path(__file__).parent / "logs"


# ----------------------------------------------------------------------
# HControl discovery (UDP, background)
# ----------------------------------------------------------------------



def tool_version():
    """(version, commit): the date of the last commit to this script as
    YYYY.M.D, numeric so that tools showing firmware versions (AVX Manager)
    can show it, and moving with every change without being kept up by hand;
    and that commit's short hash. Outside a git checkout: the script's
    modification date, and no hash. git is only run in a checkout, as on
    macOS without the developer tools it asks to install them."""
    script = Path(__file__).resolve()
    day, commit = None, ""
    if (script.parent / ".git").exists():
        try:
            out = subprocess.run(
                ["git", "-C", str(script.parent), "log", "-1", "--format=%cs %h", "--", script.name],
                capture_output=True, text=True, timeout=5,
            ).stdout.split()
            if len(out) == 2:
                day, commit = datetime.strptime(out[0], "%Y-%m-%d"), out[1]
        except (OSError, subprocess.SubprocessError, ValueError):
            pass
    if day is None:
        day = datetime.fromtimestamp(script.stat().st_mtime)
    return f"{day.year}.{day.month}.{day.day}", commit

def local_ip_for(target):
    """Local interface address the OS would use to reach target (sends nothing)."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        s.connect(target)
        return s.getsockname()[0]


class _Ifaddrs(ctypes.Structure):
    pass


_Ifaddrs._fields_ = [
    ("next", ctypes.POINTER(_Ifaddrs)),
    ("name", ctypes.c_char_p),
    ("flags", ctypes.c_uint),
    ("addr", ctypes.c_void_p),
    ("netmask", ctypes.c_void_p),
    ("broadaddr", ctypes.c_void_p),  # destination address on point-to-point links
    ("data", ctypes.c_void_p),
]

IFF_UP, IFF_BROADCAST, IFF_LOOPBACK = 0x1, 0x2, 0x8


def _sockaddr_ipv4(pointer, any_family=False):
    """IPv4 address in a struct sockaddr, or None for other families."""
    raw = ctypes.string_at(pointer, 8)
    if sys.platform.startswith("linux"):
        family, data = raw[0], raw[4:8]  # 2-byte sa_family
    else:
        # BSD/macOS: 1-byte sa_len, 1-byte sa_family. Netmasks may have no
        # family and a shortened sa_len (trailing zero bytes left out).
        family, data = raw[1], raw[4:max(4, min(raw[0], 8))].ljust(4, b"\0")
    return socket.inet_ntoa(data) if any_family or family == socket.AF_INET else None


def _walk_ifaddrs(visit):
    """Call visit(name, ifaddrs) for every getifaddrs entry (macOS, Linux)
    with an address, of an interface that is up, excluding loopback."""
    libc = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)
    head = ctypes.POINTER(_Ifaddrs)()
    if libc.getifaddrs(ctypes.byref(head)) != 0:
        raise OSError(ctypes.get_errno(), "getifaddrs failed")
    try:
        node = head
        while node:
            ifa = node.contents
            node = ifa.next
            if ifa.addr and ifa.flags & IFF_UP and not ifa.flags & IFF_LOOPBACK:
                visit(ifa.name.decode(errors="replace"), ifa)
    finally:
        libc.freeifaddrs(head)


def local_interfaces():
    """[(name, address, broadcast address or None, network or None), ...] for
    every IPv4 interface that is up, excluding loopback."""
    if sys.platform == "win32":
        # No getifaddrs; the host name resolves to every adapter's address.
        # Windows sends 255.255.255.255 out of the interface a socket is bound to.
        infos = socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET)
        addresses = dict.fromkeys(i[4][0] for i in infos)
        return [(None, a, None, None) for a in addresses if not a.startswith("127.")]

    interfaces = []

    def visit(name, ifa):
        address = _sockaddr_ipv4(ifa.addr)
        if address:
            broadcast = _sockaddr_ipv4(ifa.broadaddr) if ifa.flags & IFF_BROADCAST and ifa.broadaddr else None
            network = None
            if ifa.netmask:
                netmask = _sockaddr_ipv4(ifa.netmask, any_family=True)
                network = ipaddress.IPv4Interface(f"{address}/{netmask}").network
            interfaces.append((name, address, broadcast, network))

    _walk_ifaddrs(visit)
    return interfaces


def interface_macs():
    """{interface name: "AA:BB:CC:DD:EE:FF"} from getifaddrs: the link-layer
    entries (AF_LINK on macOS, AF_PACKET on Linux). Empty on Windows."""
    if sys.platform == "win32":
        return {}
    macs = {}

    def visit(name, ifa):
        raw = ctypes.string_at(ifa.addr, 20)
        if sys.platform.startswith("linux"):
            if int.from_bytes(raw[0:2], sys.byteorder) != 17:  # AF_PACKET: struct sockaddr_ll
                return
            length, mac = raw[11], raw[12:20]
        else:
            if raw[1] != 18:  # AF_LINK: struct sockaddr_dl, the address after the name
                return
            raw = ctypes.string_at(ifa.addr, max(raw[0], 8))
            length, mac = raw[6], raw[8 + raw[5]:]
        if length == 6 and any(mac[:6]):
            macs[name] = ":".join(f"{b:02X}" for b in mac[:6])

    _walk_ifaddrs(visit)
    return macs


def broadcast_interfaces():
    """local_interfaces(), or just the default interface if they can't be
    listed; none if there is no network at all."""
    try:
        interfaces = local_interfaces()
    except (OSError, AttributeError, ValueError) as exc:
        logging.warning("Cannot list network interfaces (%s); broadcasting on the default one", exc)
        interfaces = []
    if not interfaces:
        try:
            interfaces = [(None, local_ip_for((BROADCAST, HCONTROL_PORT)), None, None)]
        except OSError:  # no network: re-bound when one appears
            logging.info("No network interface to broadcast on")
    return interfaces


def network_state():
    """What the listeners depend on: the local interfaces and their addresses.
    Compared every round to notice interfaces connecting, disconnecting or
    changing address. None if they can't be listed."""
    try:
        return frozenset(local_interfaces())
    except (OSError, AttributeError, ValueError):
        return None


def describe_interface(name, address, broadcast, network):
    """e.g. "172.20.10.5 on en0 (172.20.10.0/28)"."""
    text = address + (f" on {name}" if name else "")
    if network is not None and network.prefixlen < 32:
        text += f" ({network})"
    return text


def open_listener(local_ip):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if hasattr(socket, "SO_REUSEPORT"):
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)

    # Devices always reply to port 4197 on the requester. Bind the specific
    # interface address rather than 0.0.0.0: another HControl tool bound to
    # <interface-ip>:4197 (e.g. the MUSE VS Code Extension) would otherwise receive
    # the replies instead of us.
    try:
        sock.bind((local_ip, HCONTROL_PORT))
    except OSError as exc:
        sock.close()
        raise RuntimeError(
            f"Cannot listen on UDP {local_ip}:{HCONTROL_PORT} ({exc}). "
            "Close other HControl tools (e.g. Packet Sender's UDP server) and retry."
        ) from exc

    return sock


class StartTLSUnsupported(ConnectionError):
    """The device doesn't support secure HControl (starttls)."""


def describe(key):
    """A device key, (ip, port) or (ip, port, name), as shown and logged: "ip",
    or "ip:port" off the standard port (e.g. the MUSE in a Soundweb OMNI)."""
    ip, port = key[:2]
    return ip if port == HCONTROL_PORT else f"{ip}:{port}"


def _read_line(sock):
    """One reply line, read a byte at a time: nothing past it may be buffered
    on a connection that may still switch to TLS."""
    line = b""
    while not line.endswith(b"\n"):
        data = sock.recv(1)
        if not data:
            raise ConnectionError("connection closed")
        line += data
    return line


def _start_tls(sock, ip):
    """Switch an HControl connection to TLS (secure HControl): starttls, then
    the TLS handshake on the same connection. Controllers use self-signed or
    privately issued certificates, so the certificate is not verified.

    Raises StartTLSUnsupported if the device answers starttls with anything
    but an empty @starttls, closes the connection or doesn't answer. Once
    starttls is accepted, a failed handshake is an ordinary error.
    """
    sock.sendall(STARTTLS_REQUEST)
    try:
        line = _read_line(sock)
    except OSError as exc:  # closed, reset or timed out
        raise StartTLSUnsupported(f"no reply to starttls ({exc})") from exc
    # MUSE replies "@starttls ", BSS OMNI "@starttls {}"; anything else is a refusal.
    prefix, _, body = line.strip().partition(b" ")
    try:
        accepted = prefix == b"@starttls" and (not body or "error" not in json.loads(body))
    except ValueError:
        accepted = False
    if not accepted:
        raise StartTLSUnsupported(f"starttls refused: {line.strip().decode(errors='replace')[:200]}")
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context.wrap_socket(sock, server_hostname=ip)


def hcontrol_list(ip, port=HCONTROL_PORT, secure=True):
    """A controller's list over HControl on TCP: ([{"ip", "realIP",
    "name", "classname", ...}, ...], secure), the devices it can see and the
    endpoints it hosts, and whether the connection used TLS.

    Secure HControl first: starttls, then everything over TLS. If the device
    doesn't support it (StartTLSUnsupported), it is asked again over plain
    HControl on a new connection. With secure=False, plain HControl straight away.

    disco is sent first: without it, hosted endpoints are usually listed
    without their network fields. HControl is lockstep, so each reply is
    awaited before the next request.
    """
    sock = socket.create_connection((ip, port), timeout=CONTROLLER_TIMEOUT_S)
    try:
        if secure:
            try:
                sock = _start_tls(sock, ip)
            except StartTLSUnsupported as exc:
                logging.info(
                    "Controller %s does not support secure HControl (%s): using plain HControl",
                    describe((ip, port)), exc,
                )
                sock.close()
                sock = socket.create_connection((ip, port), timeout=CONTROLLER_TIMEOUT_S)
                secure = False

        with sock.makefile("rb") as reader:
            def request(message, reply_prefix):
                sock.sendall(message)
                while True:
                    line = reader.readline()
                    if not line:
                        raise ConnectionError("connection closed")
                    if line.startswith(reply_prefix):
                        reply = json.loads(line[len(reply_prefix):])
                        if "error" in reply:  # e.g. "unsecure traffic not allowed"
                            raise ConnectionError(f"{reply_prefix.decode().strip()} refused: {reply['error']}")
                        return reply

            request(DISCO_REQUEST, b"@disco ")
            reply = request(LIST_REQUEST, b"@list ")
        return [e for e in reply.get("endpoints") or [] if isinstance(e, dict)], secure
    finally:
        sock.close()


# ----------------------------------------------------------------------
# Self-signed certificate (secure HControl for --proxy, standard library only)
# ----------------------------------------------------------------------


def _der(tag, content):
    n = len(content)
    if n < 0x80:
        length = bytes([n])
    else:
        size = n.to_bytes((n.bit_length() + 7) // 8, "big")
        length = bytes([0x80 | len(size)]) + size
    return bytes([tag]) + length + content


def _der_int(n):
    return _der(0x02, n.to_bytes(n.bit_length() // 8 + 1, "big"))  # a leading 0 keeps it positive


def _der_oid(dotted):
    first, second, *rest = map(int, dotted.split("."))
    body = bytes([40 * first + second])
    for n in rest:
        chunk = [n & 0x7F]
        while n > 0x7F:
            n >>= 7
            chunk.append(0x80 | (n & 0x7F))
        body += bytes(reversed(chunk))
    return _der(0x06, body)


def _der_seq(*parts):
    return _der(0x30, b"".join(parts))


def _probably_prime(n, rounds=40):
    """Miller-Rabin."""
    d, r = n - 1, 0
    while d % 2 == 0:
        d, r = d // 2, r + 1
    for _ in range(rounds):
        x = pow(secrets.randbelow(n - 3) + 2, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


_SMALL_PRIMES = [p for p in range(3, 2000, 2) if all(p % q for q in range(3, int(p ** 0.5) + 1, 2))]


def _random_prime(bits):
    while True:
        n = secrets.randbits(bits) | (3 << (bits - 2)) | 1  # top two bits: p*q has the full length
        if all(n % p for p in _SMALL_PRIMES) and _probably_prime(n):
            return n


def self_signed_certificate(common_name, days=3650):
    """A new 2048-bit RSA key and a self-signed certificate for it, both as
    PEM text: (certificate, key)."""
    e = 65537
    while True:
        p, q = _random_prime(1024), _random_prime(1024)
        phi = (p - 1) * (q - 1)
        if p != q and math.gcd(e, phi) == 1:
            break
    n, d = p * q, pow(e, -1, phi)

    sha256_rsa = _der_seq(_der_oid("1.2.840.113549.1.1.11"), _der(0x05, b""))
    name = _der_seq(_der(0x31, _der_seq(_der_oid("2.5.4.3"), _der(0x0C, common_name.encode()))))
    now = datetime.now(timezone.utc)
    validity = _der_seq(
        _der(0x17, (now - timedelta(days=1)).strftime("%y%m%d%H%M%SZ").encode()),
        _der(0x17, (now + timedelta(days=days)).strftime("%y%m%d%H%M%SZ").encode()),
    )
    public_key = _der_seq(
        _der_seq(_der_oid("1.2.840.113549.1.1.1"), _der(0x05, b"")),
        _der(0x03, b"\0" + _der_seq(_der_int(n), _der_int(e))),
    )
    tbs = _der_seq(
        _der(0xA0, _der_int(2)),  # version 3
        _der_int(secrets.randbits(63) | 1),  # serial number
        sha256_rsa, name, validity, name, public_key,
    )
    # PKCS #1 v1.5 signature over the SHA-256 digest.
    digest_info = bytes.fromhex("3031300d060960864801650304020105000420") + hashlib.sha256(tbs).digest()
    size = (n.bit_length() + 7) // 8
    padded = b"\0\1" + b"\xff" * (size - 3 - len(digest_info)) + b"\0" + digest_info
    signature = pow(int.from_bytes(padded, "big"), d, n).to_bytes(size, "big")
    certificate = _der_seq(tbs, sha256_rsa, _der(0x03, b"\0" + signature))
    key = _der_seq(*map(_der_int, (0, n, e, d, p, q, d % (p - 1), d % (q - 1), pow(q, -1, p))))

    def pem(label, der):
        text = base64.b64encode(der).decode()
        lines = "\n".join(text[i:i + 64] for i in range(0, len(text), 64))
        return f"-----BEGIN {label}-----\n{lines}\n-----END {label}-----\n"

    return pem("CERTIFICATE", certificate), pem("RSA PRIVATE KEY", key)


# ----------------------------------------------------------------------
# --proxy: answer HControl discovery as a router listing what was found
# ----------------------------------------------------------------------


class EncryptedKey(Exception):
    """A --proxy certificate's private key has a passphrase."""


def proxy_certificate(folder=None):
    """(cert_file, key_file) for --proxy without --proxy-cert: the first .pem
    file, by name, in this script's folder, and the first .key file there,
    if any (else the key must be in the .pem). (None, None) if there is no
    .pem: a self-signed certificate is made instead."""
    folder = Path(folder) if folder else Path(__file__).resolve().parent
    pems, keys = sorted(folder.glob("*.pem")), sorted(folder.glob("*.key"))
    if not pems:
        return None, None
    return str(pems[0]), (str(keys[0]) if keys else None)


class Proxy:
    """Makes this tool an HControl router, like a MUSE controller: it answers
    disco requests with its own @disco ("mode":"router"), and on its HControl
    port (TCP) answers disco and list {"command":"discovered"} with the
    devices discovery has found, so that clients that find routers by
    broadcast (AVX Manager) also find devices they can reach but not
    discover, e.g. on other subnets (--target). Clients then talk to the
    devices directly: no traffic passes through the proxy.

    Listed are the devices found, each at its own address and HControl port,
    as controllers list the devices they see. Not listed: the endpoints
    controllers host (a client finds those by asking the controller, which
    is listed) and this tool itself.

    Secure HControl (starttls, then TLS on the same connection) uses
    cert_file/key_file (see proxy_certificate()), or a self-signed
    certificate made at start. Plain
    HControl is accepted too, unless tls_only. Other commands are answered
    with an error.

    addresses limits the local addresses served on (default: all). The port
    is port, else 4197, or OMNI_MUSE_PORT if 4197 is taken on this computer;
    off 4197, UDP disco requests are taken on that port too.
    """

    def __init__(self, addresses=(), port=None, name=None, cert_file=None, key_file=None, tls_only=False,
                 on_client=None):
        self.addresses = list(addresses)
        self.requested_port = port
        self.port = None  # once started
        self.name = name or f"hcdiscover-{socket.gethostname().split('.')[0]}"
        self.cert_file, self.key_file = cert_file, key_file
        self.tls_only = tls_only
        self.on_client = on_client or (lambda line: None)
        self.certificate = None  # description, once started
        self.discovery = None  # set by Discovery
        # uuid.getnode() is the fallback (Windows): a made-up address when it
        # finds none (locally administered or multicast bit set), left out.
        node = uuid.getnode()
        self.mac = "" if node & 0x030000000000 else ":".join(f"{node:012X}"[i:i + 2] for i in range(0, 12, 2))
        self.guid = str(uuid.uuid5(uuid.NAMESPACE_DNS, f"{self.name}.hcdiscover"))
        self.version = tool_version()[0]  # shown as the proxy's firmware version
        self._tls = None
        self._servers = []  # listening TCP sockets
        self._udp = []      # UDP sockets on the port, when it isn't 4197
        self._clients = set()  # addresses whose first list request was reported
        self._answered = set()  # addresses whose first disco request was logged
        self._stop = threading.Event()

    def start(self):
        self._tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        if self.cert_file:
            files = self.cert_file + (f" with key {self.key_file}" if self.key_file else "")

            def no_passphrase():
                # Called only for an encrypted key; without it, OpenSSL asks
                # for the passphrase on the terminal.
                raise EncryptedKey()

            try:
                self._tls.load_cert_chain(self.cert_file, self.key_file, password=no_passphrase)
            except EncryptedKey:
                key = self.key_file or self.cert_file
                raise RuntimeError(
                    f"Cannot use certificate {files}: the private key is encrypted (has a passphrase). "
                    f"Save it unencrypted, e.g. with: openssl pkey -in {key} -out unencrypted.key"
                ) from None
            except (OSError, ssl.SSLError) as exc:
                raise RuntimeError(f"Cannot use certificate {files}: {exc}") from exc
            cert = Path(self.cert_file).resolve()
            shown = cert.name if cert.parent == Path(__file__).resolve().parent else self.cert_file
            self.certificate = f"certificate {shown}"
        else:
            certificate, key = self_signed_certificate(self.name)
            # load_cert_chain takes files only: written for a moment, then deleted.
            with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as f:
                f.write(certificate + key)
            try:
                self._tls.load_cert_chain(f.name)
            finally:
                os.unlink(f.name)
            self.certificate = "self-signed certificate"

        ports = [self.requested_port] if self.requested_port else [HCONTROL_PORT, OMNI_MUSE_PORT]
        for port in ports:
            try:
                self._servers = self._open(socket.SOCK_STREAM, port)
            except OSError as exc:
                in_use = exc.errno in (errno.EADDRINUSE, getattr(errno, "WSAEADDRINUSE", None))
                if port == ports[-1] or not in_use:
                    where = ", ".join(self.addresses) or "this computer"
                    raise RuntimeError(f"Cannot serve HControl on {where}, TCP port {port} ({exc})") from exc
                logging.info("Proxy: TCP port %d is in use (%s): trying %d", port, exc, ports[-1])
                continue
            self.port = port
            break
        if self.port != HCONTROL_PORT:
            try:
                self._udp = self._open(socket.SOCK_DGRAM, self.port)
            except OSError as exc:
                self.stop()
                raise RuntimeError(f"Cannot listen on UDP port {self.port} ({exc})") from exc
        for server in self._servers:
            server.listen(16)
            threading.Thread(target=self._accept, args=(server,), daemon=True).start()
        for sock in self._udp:
            threading.Thread(target=self._receive, args=(sock,), daemon=True).start()
        logging.info("Proxy: HControl router %r on %s port %d (%s%s)", self.name,
                     ", ".join(self.addresses) or "all addresses", self.port, self.certificate,
                     ", secure HControl only" if self.tls_only else "")

    def _open(self, kind, port):
        sockets = []
        try:
            for address in self.addresses or [""]:
                sock = socket.socket(socket.AF_INET, kind)
                sockets.append(sock)
                if kind == socket.SOCK_STREAM and sys.platform != "win32":
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)  # restart without waiting
                sock.bind((address, port))
        except OSError:
            for sock in sockets:
                sock.close()
            raise
        return sockets

    def stop(self):
        self._stop.set()
        for sock in self._servers + self._udp:
            sock.close()

    def describe(self):
        """For the header, e.g. "hcdiscover-mac on all addresses, port 4197 (self-signed certificate)"."""
        return (f"router \"{self.name}\" on {', '.join(self.addresses) or 'all addresses'}, port {self.port} "
                f"({'secure HControl only' if self.tls_only else 'secure or plain HControl'}, {self.certificate})")

    def serves(self, local_ip):
        return not self.addresses or local_ip in self.addresses

    def disco_info(self, local_ip):
        """This tool's @disco, as seen from local_ip."""
        info = {
            "ip": local_ip, "port": self.port, "name": self.name, "mode": "router",
            "classname": "hcdiscover.proxy", "manufacturer": "hcdiscover", "model": "hcdiscover",
            "family": "hcdiscover", "version": self.version, "devicestate": "Running", "mac": self.mac,
            "serialnumber": "", "guid": self.guid, "label": "", "location": "",
        }
        # The MAC address and subnet mask of the interface with that address.
        try:
            for name, address, _, network in local_interfaces():
                if address == local_ip:
                    if network is not None:
                        info["subnetmask"] = str(network.netmask)
                    info["mac"] = interface_macs().get(name) or self.mac
        except (OSError, AttributeError, ValueError):
            pass
        return info

    def endpoints(self):
        """The list: every device found, as the devices reported themselves,
        at its own address and HControl port."""
        entries = []
        for _, info in self.discovery.snapshot():
            if info.get("hosted"):
                continue
            entry = {k: v for k, v in info.items() if k not in ("via", "hosted")}
            entry["realIP"] = entry.get("ip")
            if self.discovery.is_self((entry.get("ip"), entry.get("port"))):
                continue
            entries.append(entry)
        return entries

    def answer(self, data, info, addr, reply_from=None):
        """Answer a UDP disco request with this tool's @disco, unless it is
        this tool's own request or came in on an address not served. The reply
        goes to the requester's replyport, else port 4197, as devices do.

        Own requests are told apart by address and content together: another
        HControl tool on this computer sends from the same address and port
        (with a request of its own), and AVX Manager sends the very same
        request as this tool (from another computer)."""
        own = self.discovery._own if self.discovery else ()
        if addr in own and data.strip() == DISCO_REQUEST.strip():
            return
        port = info.get("replyport") if isinstance(info.get("replyport"), int) else HCONTROL_PORT
        try:
            local_ip = local_ip_for((addr, port))
        except OSError:
            return
        if not self.serves(local_ip):
            return
        reply = ("@disco " + json.dumps(self.disco_info(local_ip), separators=(",", ":")) + "\n").encode()
        if self.port != HCONTROL_PORT:
            reply_from = next((s for s in self._udp if s.getsockname()[0] in (local_ip, "0.0.0.0")), None)
        if reply_from is None:
            return
        try:
            reply_from.sendto(reply, (addr, port))
        except OSError as exc:
            logging.debug("Proxy: disco reply to %s:%d failed: %s", addr, port, exc)
            return
        if addr not in self._answered:
            self._answered.add(addr)
            logging.info("Proxy: answering disco requests from %s", addr)

    def _receive(self, sock):
        """UDP disco requests on the proxy's own port (off 4197)."""
        while not self._stop.is_set():
            try:
                data, (addr, _) = sock.recvfrom(65535)
            except OSError:
                return
            command, _, body = data.decode("utf-8", errors="replace").strip().partition(" ")
            if command == "disco":
                try:
                    info = json.loads(body) if body else {}
                except ValueError:
                    continue
                if isinstance(info, dict):
                    self.answer(data, info, addr, sock)

    def _accept(self, server):
        while not self._stop.is_set():
            try:
                conn, (addr, _) = server.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(conn, addr), daemon=True).start()

    def _serve(self, conn, addr):
        """One HControl connection: an optional starttls first, then disco,
        list and anything else, one request per line."""
        conn.settimeout(PROXY_IDLE_S)
        local_ip = conn.getsockname()[0]
        secure = False
        try:
            line = _read_line(conn)  # unbuffered: the connection may switch to TLS
            if line.strip().partition(b" ")[0] == b"starttls":
                conn.sendall(b"@starttls {}\n")
                conn = self._tls.wrap_socket(conn, server_side=True)
                secure, line = True, None
            with conn.makefile("rb") as reader:
                while not self._stop.is_set():
                    if line is None:
                        line = reader.readline()
                        if not line:
                            return
                    reply = self._reply(line, secure, local_ip, addr)
                    if reply:
                        conn.sendall(reply)
                    line = None
        except (OSError, ValueError) as exc:  # closed, reset, idle, TLS failed
            logging.debug("Proxy: connection from %s ended: %s", addr, exc)
        finally:
            conn.close()

    def _reply(self, line, secure, local_ip, addr):
        command, _, body = line.decode("utf-8", errors="replace").strip().partition(" ")
        if not command:
            return None

        def reply(content):
            return f"@{command} {json.dumps(content, separators=(',', ':'))}\n".encode()

        try:
            request = json.loads(body) if body else {}
        except ValueError:
            return reply({"error": "invalid JSON"})
        if self.tls_only and not secure:
            return reply({"error": "unsecure traffic not allowed"})  # as controllers say it
        if command == "disco":
            return reply(self.disco_info(local_ip))
        if command == "list" and isinstance(request, dict) and request.get("command") == "discovered":
            endpoints = self.endpoints()
            if addr not in self._clients:
                self._clients.add(addr)
                self.on_client(f"Proxy: {addr} fetched the device list ({len(endpoints)} devices, "
                               f"{'secure' if secure else 'plain'} HControl)")
            logging.info("Proxy: list of %d devices sent to %s", len(endpoints), addr)
            return reply({"endpoints": endpoints, "command": "discovered"})
        if command == "starttls":
            return reply({"error": "starttls must be the first request"})
        return reply({"error": "unsupported command"})


class Discovery:
    """Sends disco requests in rounds, pausing between them, and tracks the replies.

    Each device keeps the number it was first given, so numbers never shift
    while someone is typing one. on_event(kind, number, info, changes) is
    called with kind "+" (discovered), "~" (changed) or "-" (disconnected:
    stopped responding). on_network() is called after the listeners were
    re-bound because the network changed (self.interfaces is then current).

    With local=True, discovery is broadcast on every local interface as well
    as sent to targets, [(ip, port), ...]. Devices listed by controllers are
    added as targets while running, and the endpoints controllers host are
    added as devices. Controllers are asked over secure HControl (starttls),
    else plain HControl if they don't support it. With children=False the
    endpoints controllers host are left out.

    Devices are keyed by (ip, port), the address discovery is sent to; the
    endpoints a controller hosts by its (ip, port) and their name.

    With a Proxy, this tool also answers discovery as an HControl router
    listing the devices found (see Proxy), and never lists itself.
    """

    def __init__(self, targets=(), on_event=None, interval_s=DISCOVERY_INTERVAL_S, local=True, children=True,
                 on_network=None, proxy=None):
        self.targets = list(targets)  # unicast/extra targets
        self.local = local            # broadcast on every local interface
        self.children = children      # show the endpoints controllers host
        self.interfaces = []          # local_interfaces() broadcast on, once started
        self.interval_s = interval_s  # pause between the end of one round and the next
        self.on_event = on_event or (lambda *args: None)
        self.on_network = on_network or (lambda: None)
        self._replies = 0       # replies received, to spot silent rounds
        self.lock = threading.Lock()
        self.devices = {}    # key -> merged reply
        self.last_seen = {}  # key -> monotonic time
        self.numbers = {}    # key -> number (kept when a device goes away)
        self.announced = set()  # keys reported with "+" and not yet "-"
        self.routers = set()    # keys of controllers currently replying
        self.rounds = 0         # rounds completed (sent and paused after)
        self._router_failing = set()  # controllers whose last device list request failed
        self._plain = set()           # controllers without secure HControl: asked over plain HControl
        self._querying = set()        # controllers whose device list is being fetched now
        self._sockets = []      # (socket, targets sent from it)
        self._by_local_ip = {}  # local ip -> (socket, targets sent from it)
        self._unicast = list(self.targets)    # targets and those added since, in order
        self._target_set = set(self.targets)  # every (ip, port) discovery is sent to
        self._network = None    # network_state() when last bound
        self._via = {}          # key -> key of the controller whose list added it as a target
        self._vouched = {}      # added target -> monotonic time it was last added, listed or announced
        self._targets_lock = threading.Lock()
        self._stop = threading.Event()
        self.proxy = proxy
        self._own = set()  # this computer's addresses, to recognise the proxy
        if proxy:
            proxy.discovery = self

    def start(self):
        self._network = network_state()
        if self.proxy:
            self.proxy.start()
        try:
            self._bind(initial=True)
        except RuntimeError:
            if self.proxy:
                self.proxy.stop()
            raise
        threading.Thread(target=self._poll, daemon=True).start()

    def is_self(self, key):
        """Whether a device key, (ip, port), is this tool's own proxy."""
        return bool(self.proxy and self.proxy.port and key[1] == self.proxy.port and key[0] in self._own)

    def _bind(self, initial=False):
        """Open the listeners for the network as it is now, replacing any open
        ones (each new one is bound before the old ones close, so no reply is
        missed). Re-run when the network changes, and when no device has
        replied for a while (see SILENT_ROUNDS).

        One listener on each local interface address, sending the broadcasts
        (with local=True) and the unicast targets routed through it: replies
        come back to the address that reached the device. 255.255.255.255 is
        sent from every interface, as the MUSE VS Code Extension does, plus the
        interface's own broadcast address where it has one: macOS and Linux
        route 255.255.255.255 by the default route, whichever address the
        socket is bound to. A target with no route now is tried again at the
        next re-bind.

        Devices also announce themselves with disco requests to their subnet's
        broadcast address (e.g. the MUSE in a Soundweb OMNI, from port 54197).
        On macOS and Linux a socket bound to the interface's own address
        doesn't receive those, so there is a listener on each broadcast address
        too; it receives broadcasts only, so replies still reach the others.
        Windows delivers broadcasts to those already.

        With a proxy, disco requests must be heard too, including those to
        255.255.255.255: on macOS and Linux only a socket bound to 0.0.0.0
        receives those, so one replaces the broadcast address listeners (it
        receives subnet broadcasts as well, and a socket bound to the
        interface's address still gets the replies sent to it). Windows
        delivers them to the interface listeners.

        A listener that can't be opened stops start() (initial=True); later it
        is logged and left out.
        """
        self._own = {address for _, address, _, _ in (self._network or ())}
        interfaces = broadcast_interfaces() if self.local else []
        plan = {}  # local ip -> targets sent from it
        for _, address, broadcast, _ in interfaces:
            targets = plan.setdefault(address, [(BROADCAST, HCONTROL_PORT)])
            if broadcast and broadcast != BROADCAST:
                targets.append((broadcast, HCONTROL_PORT))
            logging.info("Broadcasting on %s to %s", address, ", ".join(ip for ip, _ in targets))
        if self.proxy and sys.platform != "win32":
            plan.setdefault("0.0.0.0", [])
        elif self.proxy:
            for _, address, _, _ in interfaces or broadcast_interfaces():
                plan.setdefault(address, [])
        elif sys.platform != "win32":
            for _, _, broadcast, _ in interfaces:
                if broadcast and broadcast != BROADCAST:
                    plan.setdefault(broadcast, [])

        with self._targets_lock:
            routes = {}  # looked up once per /24, to keep it quick for large ranges
            for target in self._unicast:
                subnet = target[0].rsplit(".", 1)[0]
                if subnet not in routes:
                    try:
                        routes[subnet] = local_ip_for(target)
                    except OSError as exc:  # e.g. "Network is unreachable"
                        logging.info("No route to %s now (%s): tried again when the network changes", subnet, exc)
                        routes[subnet] = None
                if routes[subnet]:
                    plan.setdefault(routes[subnet], []).append(target)

            old, self._sockets, self._by_local_ip = self._sockets, [], {}
            for local_ip, targets in plan.items():
                self._target_set.update(targets)
                try:
                    self._listen(local_ip, targets)
                except RuntimeError as exc:
                    if initial:
                        raise
                    logging.warning("%s", exc)
            for sock, _ in old:
                sock.close()
        self.interfaces = interfaces

    def _listen(self, local_ip, targets):
        sock = open_listener(local_ip)
        self._sockets.append((sock, targets))
        self._by_local_ip[local_ip] = (sock, targets)
        threading.Thread(target=self._receive, args=(sock,), daemon=True).start()

    def stop(self):
        self._stop.set()
        if self.proxy:
            self.proxy.stop()
        with self._targets_lock:
            for sock, _ in self._sockets:
                sock.close()

    def snapshot(self):
        """[(number, info), ...] of announced devices, in number order."""
        with self.lock:
            rows = [(self.numbers[key], dict(self.devices[key])) for key in self.announced]
        return sorted(rows, key=lambda row: row[0])

    def find_mac(self, mac):
        for _, info in self.snapshot():
            if (info.get("mac") or "").upper() == mac.upper():
                return info
        return None

    def _poll(self):
        silent_rounds = 0
        while not self._stop.is_set():
            network = network_state()
            if network != self._network:
                self._network = network
                logging.info("Network changed: re-binding the listeners")
                self._bind()
                self.on_network()
            # Ask controllers for their device lists first, so devices that
            # came online behind them are sent discovery in this round.
            self._query_controllers()
            sent = 0
            for sock, targets in list(self._sockets):
                for target in targets:
                    if self._stop.is_set():
                        return
                    try:
                        sock.sendto(DISCO_REQUEST, target)
                    except OSError as exc:
                        # Common for unused addresses in a range ("host is down").
                        logging.debug("Discovery send to %s failed: %s", target, exc)
                    sent += 1
                    if sent % SEND_BURST == 0:
                        time.sleep(SEND_PAUSE_S)
            # Pause after the whole round has been sent.
            replies = self._replies
            self._stop.wait(self.interval_s)
            if self._stop.is_set():
                return  # quit: don't re-open listeners or report devices lost
            # Only count silence once a device has been seen, so that a network
            # without devices doesn't keep re-opening the listeners.
            with self.lock:
                expected = bool(self.devices)
            silent_rounds = silent_rounds + 1 if self._replies == replies and expected else 0
            if silent_rounds == SILENT_ROUNDS:
                # Done silently: devices restarting or going offline also cause
                # it, and re-binding is harmless then.
                logging.info("No replies from any device for %d rounds: re-binding the listeners", SILENT_ROUNDS)
                self._bind()
            self._expire()
            self.rounds += 1

    def _receive(self, sock):
        while not self._stop.is_set():
            try:
                data, (addr, source_port) = sock.recvfrom(65535)
            except OSError:
                return  # socket closed by stop()

            text = data.decode("utf-8", errors="replace").strip()
            command, _, body = text.partition(" ")
            if command not in ("disco", "@disco"):
                continue  # other traffic
            try:
                info = json.loads(body)
                if not isinstance(info, dict):
                    raise ValueError("not an object")
            except ValueError:
                logging.warning("Unparseable discovery message from %s: %s", addr, text)
                continue

            if command == "disco" and self.proxy:
                self.proxy.answer(data, info, addr, sock)
            if command == "disco":
                # A controller's own disco request, sent from its HControl
                # port with "replyport" naming that port, e.g. broadcast by
                # the MUSE in a Soundweb OMNI from port 54197. One off the
                # standard port is sent discovery there; those on it already
                # reply to the broadcast. Requests from HControl clients
                # (AVX Manager, other tools) have no replyport, or one that
                # isn't the port they came from: left alone.
                port = info.get("replyport")
                if port == source_port != HCONTROL_PORT:
                    self._add_target((addr, port), reason="from its own announcement")
                continue

            logging.debug("Discovery <- %s:%s: %s", addr, source_port, text)
            self._replies += 1
            # The HControl port the device reports, else the one it replied from.
            if not isinstance(info.get("port"), int):
                info["port"] = source_port
            self._update((info.get("ip") or addr, info["port"]), info)

    def _update(self, key, info):
        # Every device is announced on its first reply; fields it doesn't
        # report are shown as "-". Other HControl tools on this machine share
        # the port, so replies to their (shorter) requests arrive too: merge
        # rather than overwrite. A field that was missing or empty and is now
        # filled in counts as a change, as does a changed value; a reply that
        # leaves a field out changes nothing. Nothing is reported once
        # stopped: replies and controller lists still in flight when the user
        # quits are dropped quietly.
        if self.is_self(key[:2]):
            return  # this tool's proxy, e.g. listed by a controller that found it
        with self.lock:
            if self._stop.is_set():
                return
            self.last_seen[key] = time.monotonic()
            old = self.devices.setdefault(key, {})
            changes = {
                k: (old.get(k), info[k])
                for k in WATCHED_FIELDS
                if k in info and (old.get(k) or "") != (info[k] or "")
            }
            old.update(info)
            if key in self._via:
                old["via"] = self._via[key]
            number = self.numbers.setdefault(key, len(self.numbers) + 1)

            if key not in self.announced:
                self.announced.add(key)
                event = ("+", number, dict(old), None)
            elif changes:
                event = ("~", number, dict(old), changes)
            else:
                event = None

            new_router = (
                old.get("mode") in CONTROLLER_MODES and not old.get("hosted") and key not in self.routers
            )
            if new_router:
                self.routers.add(key)

        if event:
            # The log file keeps the full row, timestamped by the logger.
            logging.info("Discovery %s%s", format_line(*event[:3]), f"  changes: {event[3]}" if event[3] else "")
            self.on_event(*event)
        if new_router:
            logging.info("Controller %s discovered", describe(key))
            # Don't wait for the next round to fetch its list.
            threading.Thread(target=self._query_controller, args=(key,), daemon=True).start()
        if info.get("mode") == "controller" and not info.get("hosted"):
            # A Soundweb OMNI: look for its MUSE for as long as the OMNI replies
            # (the OMNI doesn't list its MUSE, so nothing else keeps it a target).
            self._add_target((key[0], OMNI_MUSE_PORT), via=key,
                             reason=f"for the MUSE in Soundweb OMNI {describe(key)}")

    def _query_controllers(self):
        """Fetch every known controller's device list, in parallel. The round
        waits at most CONTROLLER_TIMEOUT_S for them: a controller that is slow
        to answer finishes in the background (and isn't asked again until it
        has), so it doesn't hold up discovery, nor make the child devices of
        the others, last listed at the start of the round, expire meanwhile."""
        with self.lock:
            routers = list(self.routers)
        threads = [threading.Thread(target=self._query_controller, args=(key,), daemon=True) for key in routers]
        for thread in threads:
            thread.start()
        deadline = time.monotonic() + CONTROLLER_TIMEOUT_S
        for thread in threads:
            thread.join(max(0, deadline - time.monotonic()))

    def _query_controller(self, key):
        """Add the devices a controller lists as targets, and the endpoints it
        hosts (those at its own address and port) as devices, from its
        HControl list: secure HControl, else plain. A Soundweb OMNI and its
        MUSE share an address, on different ports; the MUSE lists the OMNI,
        but the OMNI doesn't list its MUSE.

        A controller remembered as plain whose plain request fails is asked
        over secure HControl again next time: it may have been taken as plain
        after a timeout, or have had insecure HControl disabled since."""
        with self.lock:
            if key in self._querying:
                return  # the last request is still running
            self._querying.add(key)
        plain = key in self._plain
        try:
            entries, secure = hcontrol_list(*key, secure=not plain)
            if not secure:
                self._plain.add(key)  # logged by hcontrol_list
            for entry in entries:
                port = entry.get("port")
                entry_key = (entry.get("realIP") or entry.get("ip"), port if isinstance(port, int) else HCONTROL_PORT)
                if entry_key != key:
                    self._add_target(entry_key, via=key)
                elif self.children and entry.get("name"):
                    self._update_hosted(key, entry)
            self._router_failing.discard(key)
        except (OSError, ValueError, RuntimeError) as exc:
            if plain:
                self._plain.discard(key)
            if key not in self._router_failing:  # log once until it works again
                logging.info("Device list from controller %s failed: %s", describe(key), exc)
            self._router_failing.add(key)
        finally:
            with self.lock:
                self._querying.discard(key)

    def _update_hosted(self, controller_key, entry):
        """Show an endpoint a controller hosts as a device. It shares the
        controller's address and port and doesn't answer discovery, so it is
        seen whenever the controller lists it, and disconnected when it stops doing so."""
        info = dict(entry, ip=controller_key[0], mac="", via=controller_key, hosted=True)
        # Hosted endpoints report "model":"model", a placeholder: leave it
        # empty. Their classname (Class column) says what they are.
        if info.get("model") == "model":
            info["model"] = ""
        self._update((*controller_key, entry["name"]), info)

    def _add_target(self, target, via=None, reason=None):
        """Send discovery to target, (ip, port), unless it's already a target
        or already replying (devices on the local subnet reply to the
        broadcast). via is the key of the controller whose list named it (or
        the OMNI whose MUSE it is); reason, if given, says for the log why it is
        added. Naming a target again (still listed, announced again) keeps it
        a target: see _expire."""
        ip, port = target
        try:
            address = ipaddress.IPv4Address(ip)
        except ValueError:
            return
        if address.is_unspecified or address.is_loopback or address.is_multicast or address.is_reserved:
            return  # e.g. "0.0.0.0": nothing to send discovery to
        if not isinstance(port, int) or not 0 < port < 65536 or self.is_self(target):
            return
        with self._targets_lock:
            with self.lock:
                if self._stop.is_set():
                    return
                if target in self._target_set:
                    if target in self._vouched:  # added earlier, not a --target or broadcast address
                        self._vouched[target] = time.monotonic()
                    return
                if target in self.devices:
                    return
                self._target_set.add(target)
                self._unicast.append(target)
                self._vouched[target] = time.monotonic()
                if via:
                    self._via[target] = via
            logging.info("Discovery target %s added %s", describe(target), reason or f"from controller {describe(via)}")
            try:
                local_ip = local_ip_for(target)
                if local_ip not in self._by_local_ip:
                    self._listen(local_ip, [])
            except (OSError, RuntimeError) as exc:
                logging.info("Discovery target %s not reachable now: %s", describe(target), exc)
                return  # sent from the next re-bind on
            sock, targets = self._by_local_ip[local_ip]
            targets.append(target)
        sock.sendto(DISCO_REQUEST, target)  # don't wait for the next round

    def _expire(self):
        """Report devices that stopped replying as disconnected, and stop
        sending discovery to targets nothing vouches for any more.

        A device is gone after EXPIRE_ROUNDS rounds without a reply (a child
        device: without its controller listing it). A target added since the
        start (not a --target address) is dropped once it has gone as long
        without a reply, a controller listing it or an announcement of its
        own; one whose controller still replies but can't be asked for its
        list is kept until that controller is gone too. A dropped target is
        added again as soon as it is listed or announced again."""
        expire_s = EXPIRE_ROUNDS * self.interval_s + EXPIRE_GRACE_S
        cutoff = time.monotonic() - expire_s
        gone, dropped = [], []
        with self._targets_lock, self.lock:
            if self._stop.is_set():
                return
            for key, seen in list(self.last_seen.items()):
                if seen < cutoff:
                    info = self.devices.pop(key)
                    del self.last_seen[key]
                    self.routers.discard(key)  # stop querying a lost controller
                    if key in self.announced:
                        self.announced.discard(key)
                        gone.append((self.numbers[key], info))
            for target, vouched in list(self._vouched.items()):
                via = self._via.get(target)
                if vouched >= cutoff or target in self.devices or (via in self.routers and via in self._router_failing):
                    continue
                del self._vouched[target]
                self._via.pop(target, None)
                self._target_set.discard(target)
                self._unicast.remove(target)
                for _, targets in self._sockets:
                    if target in targets:
                        targets.remove(target)
                dropped.append(target)

        for target in dropped:
            logging.info("Discovery target %s dropped: no reply, and not listed or announced, for %g s",
                         describe(target), expire_s)
        for number, info in gone:
            logging.info("Discovery %s", format_line("-", number, info))
            self.on_event("-", number, info, None)


# ----------------------------------------------------------------------
# Console output
# ----------------------------------------------------------------------


class Console:
    """Prints discovery log lines on their own line, even while input is pending.

    With readline (macOS/Linux) the line being typed is restored underneath;
    without it (Windows) the log line simply starts on a new line.
    Lines are held back until set_quiet(False), so devices discovered while
    the header is being printed come after it.
    """

    def __init__(self):
        self.lock = threading.Lock()
        self.prompt = None  # set while input() is pending
        self.quiet = True
        self.held = []
        self.closed = False  # set on quit: nothing more is printed

    def notice(self, line):
        with self.lock:
            if self.closed:
                return
            if self.quiet:
                self.held.append(line)
            elif self.prompt is None or not (sys.stdin.isatty() and sys.stdout.isatty()):
                print(line, flush=True)
            else:
                # Input is pending in a terminal: write the log line over the
                # input line, then show the prompt
                # and, where readline is available, the text typed so far.
                typed = readline.get_line_buffer() if readline is not None else ""
                sys.stdout.write(f"\r{line}\n{self.prompt}{typed}")
                sys.stdout.flush()

    def input(self, prompt=""):
        with self.lock:
            self.prompt = prompt
        try:
            return input(prompt)
        finally:
            with self.lock:
                self.prompt = None

    def set_quiet(self, quiet):
        with self.lock:
            self.quiet = quiet
            if not quiet:
                for line in self.held:
                    print(line)
                self.held.clear()


# The device columns, in their default order: the name --columns takes, then
# the heading, the width and the info field shown. A longer value isn't cut:
# it pushes the rest of its line along. Name is wide enough for the longest
# HControl device name a Dante device allows (31 characters).
COLUMNS = {
    "ip": ("IP Address", 15, "ip"),
    "name": ("Name", 31, "name"),
    "model": ("Model", 23, "model"),
    "class": ("Class", 28, "classname"),
    "mac": ("MAC Address", 17, "mac"),
    "serial": ("Serial Number", 17, "serialnumber"),
    "firmware": ("Firmware", 12, "version"),
    "status": ("Status", 12, "devicestate"),
}
# On screen Class and Status are left out unless --columns asks for them
# (Status is nearly always "Running"), to save width; the log file has every
# column.
SCREEN_COLUMNS = tuple(c for c in COLUMNS if c not in ("class", "status"))


def _row(mark, number, values, columns, notes=""):
    cells = [f"{mark} {number:>3} "]
    cells += [f"{value:<{COLUMNS[c][1]}}" for c, value in zip(columns, values)]
    return " ".join(cells + [notes]).rstrip()


def format_header(columns=tuple(COLUMNS)):
    """The heading line for format_line()'s columns. The last column (notes)
    has no heading."""
    return _row(" ", "#", [COLUMNS[c][0] for c in columns], columns)


# The heading of the log file's lines (every column). With --timestamps,
# TIME_HEADER goes in front (see format_event).
LOG_HEADER = format_header()


def format_line(mark, number, d, columns=tuple(COLUMNS)):
    """One output line: + (discovered) / ~ (changed) / - (disconnected), then the
    device's columns (all by default; see COLUMNS). No time: format_event() adds
    it with --timestamps, and the log file timestamps every line.

    Missing or empty fields (e.g. MAC address and serial number of an
    uninitialised unit) show as "-". Status is the device's devicestate.
    The last column holds notes, empty if there are none: "port <port>" for a
    device whose HControl port isn't the standard one (e.g. the MUSE in a
    Soundweb OMNI), "via <controller>" for a device found through that
    controller's device list, "child of <controller>" for an endpoint the
    controller hosts (a child device; left out with --no-children). The
    controller is given as describe() shows it.
    """
    notes = []
    if not d.get("hosted") and d.get("port", HCONTROL_PORT) != HCONTROL_PORT:
        notes.append(f"port {d['port']}")
    if d.get("via"):
        notes.append(f"{'child of' if d.get('hosted') else 'via'} {describe(d['via'])}")
    values = [d.get(COLUMNS[c][2]) or "-" for c in columns]
    return _row(mark, number, values, columns, ", ".join(notes))


def fit(line, wrap=False):
    """line cut at the terminal's width, so it doesn't wrap, ending in "…"
    where it was cut. Unchanged with wrap, or when output isn't a terminal."""
    if wrap or not sys.stdout.isatty():
        return line
    width = shutil.get_terminal_size().columns - 1  # a full line wraps on some consoles
    return line if len(line) <= width else line[:width - 1] + "…"


# --timestamps: live event lines start with the date and time, in the log
# file's format (logging's default asctime, e.g. 2026-12-11 23:10:32,123); the
# header and listed rows get a matching column so everything stays aligned.
TIME_WIDTH = len("2026-12-11 23:10:32,123")
TIME_HEADER = f"{'Time':<{TIME_WIDTH}} "
TIME_BLANK = " " * len(TIME_HEADER)


def timestamp():
    """The current time as the log file shows it."""
    now = datetime.now()
    return f"{now:%Y-%m-%d %H:%M:%S},{now.microsecond // 1000:03d}"


def format_event(kind, number, info, changes, timestamps=False, columns=tuple(COLUMNS)):
    line = format_line(kind, number, info, columns)
    return f"{timestamp()} {line}" if timestamps else line


def print_list(rows, timestamps=False, columns=SCREEN_COLUMNS, wrap=False):
    """Current devices, without a +/- mark."""
    time_header, time_blank = (TIME_HEADER, TIME_BLANK) if timestamps else ("", "")
    print("\n" + fit(time_header + format_header(columns), wrap))
    for number, d in rows:
        print(fit(time_blank + format_line(" ", number, d, columns), wrap))


# ----------------------------------------------------------------------
# Entry points
# ----------------------------------------------------------------------


def expand_addresses(spec):
    """Expand one --target value into IPv4 addresses.

    Accepts comma-separated entries of:
      172.16.2.12                  single address (or a broadcast address)
      172.16.3.1-254               last-octet range
      172.16.3.1-172.16.4.254      full range
      172.16.3.0/24                subnet (host addresses only)
    """
    addresses = []
    for entry in filter(None, (e.strip() for e in spec.split(","))):
        try:
            if "/" in entry:
                addresses += [str(ip) for ip in ipaddress.IPv4Network(entry, strict=False).hosts()]
            elif "-" in entry:
                start_text, end_text = entry.split("-", 1)
                start = ipaddress.IPv4Address(start_text)
                if "." not in end_text:  # last-octet range, e.g. 172.16.3.1-254
                    end_text = start_text.rsplit(".", 1)[0] + "." + end_text
                end = ipaddress.IPv4Address(end_text)
                if end < start:
                    raise ValueError("range end is before its start")
                addresses += [str(ipaddress.IPv4Address(i)) for i in range(int(start), int(end) + 1)]
            else:
                addresses.append(str(ipaddress.IPv4Address(entry)))
        except ValueError as exc:
            raise ValueError(f"Invalid --target {entry!r}: {exc}") from None
    return addresses


def scope_lines(discovery, target_specs=()):
    """What is being discovered: local interfaces, --target addresses, interval."""
    if discovery.local:
        local = ", ".join(describe_interface(*i) for i in discovery.interfaces)
    else:
        local = "off (--no-local)"
    lines = ["Discovering HControl devices...", f"  Local:     {local}"]
    if target_specs:
        count = len(discovery.targets)
        lines.append(f"  Targets:   {', '.join(target_specs)} ({count:,} address{'es' if count != 1 else ''})")
    lines.append(f"  Interval:  {discovery.interval_s:g}s between rounds")
    if not discovery.children:
        lines.append("  Children:  excluded (--no-children)")
    if discovery.proxy:
        lines.append(f"  Proxy:     {discovery.proxy.describe()}")
    return lines


def print_header(console, discovery, target_specs=(), timestamps=False, columns=SCREEN_COLUMNS, wrap=False):
    with console.lock:
        print("\n".join(scope_lines(discovery, target_specs)))
        print("Enter to list devices, Ctrl+C to quit")
        print_list([], timestamps, columns, wrap)
        sys.stdout.flush()


def interactive(targets=(), interval_s=DISCOVERY_INTERVAL_S, target_specs=(), local=True, children=True,
                timestamps=False, columns=SCREEN_COLUMNS, wrap=False, proxy=None):
    """Discover in the background, logging devices as they are discovered (+),
    change (~) or are disconnected (-). Enter lists the devices currently responding.
    With timestamps, each event line starts with the time. columns are the
    device columns shown; long lines are cut at the window edge unless wrap.
    With a Proxy, also answers discovery as an HControl router (see Proxy).
    Returns on Ctrl+C; returns 1 at once if discovery can't start.
    """
    console = Console()

    def notice(line):
        console.notice(f"{timestamp()} {line}" if timestamps else line)

    def network_changed():
        notice("Network changed: " + scope_lines(discovery)[1].strip())

    if proxy:
        proxy.on_client = notice

    discovery = Discovery(
        targets,
        on_event=lambda *event: console.notice(fit(format_event(*event, timestamps, columns), wrap)),
        interval_s=interval_s,
        local=local,
        children=children,
        on_network=network_changed,
        proxy=proxy,
    )

    try:
        discovery.start()
    except (OSError, RuntimeError) as exc:
        logging.exception("Discovery failed to start")
        print(f"\nERROR: {exc}", file=sys.stderr)
        return 1

    try:
        print_header(console, discovery, target_specs, timestamps, columns, wrap)
        console.set_quiet(False)  # prints anything discovered meanwhile

        while True:
            console.input()
            with console.lock:
                print_list(discovery.snapshot(), timestamps, columns, wrap)

    except (KeyboardInterrupt, EOFError):
        # Stop first, so no device line can follow "Quit.".
        discovery.stop()
        with console.lock:
            console.closed = True
        logging.info("Discovery quit by user")
        print("\nQuit.")
    finally:
        discovery.stop()


def discover_once(targets=(), interval_s=DISCOVERY_INTERVAL_S, local=True, on_start=None, until=None,
                  children=True):
    """Discover for LIST_ROUNDS rounds, or until until(discovery) is true, and
    return the devices found: [(number, info), ...]. on_start(discovery) is
    called once discovery has started."""
    discovery = Discovery(
        targets, interval_s=interval_s, local=local, children=children,
    )
    discovery.start()
    try:
        if on_start:
            on_start(discovery)
        while discovery.rounds < LIST_ROUNDS and not (until and until(discovery)):
            time.sleep(0.1)
        return discovery.snapshot()
    finally:
        discovery.stop()


def list_once(targets=(), interval_s=DISCOVERY_INTERVAL_S, target_specs=(), local=True, children=True,
              columns=SCREEN_COLUMNS, wrap=False):
    """--list: print what is being discovered, then the devices found. Returns them."""
    rows = discover_once(
        targets, interval_s, local,
        on_start=lambda discovery: print("\n".join(scope_lines(discovery, target_specs)), flush=True),
        children=children,
    )
    print_list(rows, columns=columns, wrap=wrap)
    return rows


class LogFileHandler(logging.FileHandler):
    """A log file that survives its volume becoming unavailable (e.g. a network
    or removable drive): records that can't be written are dropped without
    an error, the file is reopened with the next record, and a warning then
    says from when records are missing. Closing it at exit never raises."""

    def __init__(self, path):
        super().__init__(path, encoding="utf-8", delay=True)
        self.unavailable = None  # when writing first failed, until it works again

    def emit(self, record):
        try:
            super().emit(record)  # write errors go to handleError; opening errors raise
        except Exception:
            self.handleError(record)
            return
        if self.unavailable is not None and self.stream is not None:
            since, self.unavailable = self.unavailable, None
            self.emit(logging.makeLogRecord({
                "levelno": logging.WARNING, "levelname": "WARNING",
                "msg": f"Log file was unavailable from {since:%Y-%m-%d %H:%M:%S}: records until now are missing",
            }))

    def handleError(self, record):
        if self.unavailable is None:
            self.unavailable = datetime.now()
        stream, self.stream = self.stream, None  # reopened by the next record
        if stream is not None:
            try:
                stream.close()
            except OSError:
                pass

    def close(self):
        try:
            super().close()
        except (OSError, KeyboardInterrupt):  # unavailable, or Ctrl+C while a write hangs
            pass


def setup_logging(name="hcdiscover", log_dir=LOG_DIR):
    """Log to a new file in log_dir (default logs/ next to this script). Returns its path."""
    log_dir = Path(log_dir)
    log_dir.mkdir(parents=True, exist_ok=True)
    log_file = log_dir / f"{name}-{datetime.now():%Y%m%d-%H%M%S}.log"
    handler = LogFileHandler(log_file)
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    logging.basicConfig(level=logging.INFO, handlers=[handler])
    return log_file


# ----------------------------------------------------------------------
# --install / --uninstall: run the tool by name from any terminal
# ----------------------------------------------------------------------


def bin_dir():
    """Where --install puts the command: $XDG_BIN_HOME if set, else
    ~/.local/bin (%USERPROFILE%\\.local\\bin on Windows), as pipx and uv do."""
    return Path(os.environ.get("XDG_BIN_HOME") or Path.home() / ".local" / "bin")


def _on_path(folder):
    def norm(path):
        return os.path.normcase(os.path.normpath(os.path.expandvars(os.path.expanduser(path))))
    return norm(str(folder)) in {norm(p) for p in os.environ.get("PATH", "").split(os.pathsep) if p}


def _command_file(script, folder):
    """The command --install makes, and whether a file there is one it made:
    a .cmd file on Windows, a link to the script elsewhere."""
    if sys.platform == "win32":
        command = folder / f"{script.stem}.cmd"
        ours = command.is_file() and command.read_text(errors="replace").startswith(f"@rem {script.name} --install")
    else:
        command = folder / script.stem
        ours = command.is_symlink() and Path(os.readlink(command)).name == script.name
    return command, ours


def _add_to_user_path(folder):
    """Windows: add folder to the user's PATH (HKCU\\Environment), for
    terminals opened from now on."""
    import winreg
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment", 0,
                        winreg.KEY_READ | winreg.KEY_WRITE) as key:
        try:
            value, kind = winreg.QueryValueEx(key, "Path")
        except FileNotFoundError:
            value, kind = "", winreg.REG_EXPAND_SZ
        entries = [e for e in value.split(";") if e]
        winreg.SetValueEx(key, "Path", 0, kind, ";".join(entries + [str(folder)]))
    # Tell Explorer, so terminals it starts get the new PATH.
    result = ctypes.c_ulong()
    ctypes.windll.user32.SendMessageTimeoutW(0xFFFF, 0x001A, 0, "Environment", 0x0002, 5000, ctypes.byref(result))


def install():
    """--install: make the tool a command, run by its name (and completed by
    Tab) in any terminal. The command runs this script where it is now: after
    moving it, run --install again."""
    script = Path(__file__).resolve()
    folder = bin_dir()
    command, ours = _command_file(script, folder)
    if (command.exists() or command.is_symlink()) and not ours:
        print(f"{command} already exists and wasn't made by --install: left as it is")
        return 1
    folder.mkdir(parents=True, exist_ok=True)
    if command.is_symlink() or command.exists():
        command.unlink()
    if sys.platform == "win32":
        # The py launcher runs the newest Python 3; without it, the Python
        # running this. (Ctrl+C in a .cmd command asks "Terminate batch job
        # (Y/N)?" once the tool has quit: either answer is fine.)
        python = "py -3" if shutil.which("py") else f'"{sys.executable}"'
        command.write_text(f'@rem {script.name} --install\r\n@{python} "{script}" %*\r\n', encoding="oem")
    else:
        script.chmod(script.stat().st_mode | 0o111)  # e.g. lost when downloaded as a zip
        command.symlink_to(script)
    print(f"Installed {script.stem}: {command} runs {script}")

    if _on_path(folder):
        print(f"Open a new terminal and type {script.stem}.")
    elif sys.platform == "win32":
        _add_to_user_path(folder)
        print(f"Added {folder} to your PATH. Open a new terminal and type {script.stem}.")
    else:
        startup = {"zsh": "~/.zshrc", "bash": "~/.bash_profile" if sys.platform == "darwin" else "~/.bashrc"}
        shell = Path(os.environ.get("SHELL", "")).name
        shown = str(folder).replace(str(Path.home()), "$HOME", 1)
        print(f"{folder} is not on your PATH yet. Add it, then open a new terminal and type {script.stem}:")
        print(f"  echo 'export PATH=\"{shown}:$PATH\"' >> {startup.get(shell, '<your shell startup file>')}")
    return 0


def uninstall():
    """--uninstall: remove the command --install made. PATH is left as it is."""
    script = Path(__file__).resolve()
    command, ours = _command_file(script, bin_dir())
    if not ours:
        print(f"{command}: no command made by --install")
        return 1
    command.unlink()
    print(f"Removed {command}")
    return 0


def main():
    p = argparse.ArgumentParser(
        description="HControl discovery tool"
    )
    p.add_argument(
        "--list", action="store_true",
        help=f"discover for {LIST_ROUNDS} rounds (about {LIST_ROUNDS * DISCOVERY_INTERVAL_S} s by default), "
             "list the HControl devices found, then exit",
    )
    p.add_argument(
        "--target",
        action="append",
        default=[],
        metavar="ADDRS",
        help="additional addresses to send discovery to, besides the local broadcasts (like AVX Manager's "
             "Managing Subnet Devices: the IP address of an OMNI or MUSE also finds the devices it lists): "
             "an IP (172.16.2.12), a broadcast address (172.16.3.255), a range "
             "(172.16.3.1-254 or 172.16.3.1-172.16.4.254) or a subnet (172.16.3.0/24). "
             "Comma-separated and/or repeatable.",
    )
    p.add_argument(
        "--no-local",
        action="store_true",
        help="don't broadcast on the local networks; only discover --target addresses "
             "(and devices listed by controllers found there)",
    )
    p.add_argument(
        "--interval",
        type=float,
        default=DISCOVERY_INTERVAL_S,
        metavar="SECONDS",
        help=f"pause in seconds after each discovery round has been sent (default "
             f"{DISCOVERY_INTERVAL_S}); devices are reported disconnected after {EXPIRE_ROUNDS} "
             f"rounds without a reply",
    )
    p.add_argument(
        "--no-children",
        action="store_true",
        help="leave out child devices: the endpoints a controller hosts (shown as \"child of <ip>\")",
    )
    p.add_argument(
        "--timestamps",
        action="store_true",
        help="start each live event line (+, ~, -) with the date and time, as in the log file",
    )
    p.add_argument(
        "--columns",
        default=",".join(SCREEN_COLUMNS),
        metavar="LIST",
        help=f"the device columns to show, comma-separated, in that order: any of {', '.join(COLUMNS)} "
             f"(default: all but class and status). The log file always has every column.",
    )
    p.add_argument(
        "--wrap",
        action="store_true",
        help="let lines wider than the window wrap, instead of cutting them at its edge",
    )
    p.add_argument(
        "--log",
        nargs="?",
        const=Path(__file__).resolve().parent / "logs",  # the script's own folder, also when run through a link
        metavar="DIR",
        help="also write a log file, with every event and what discovery did, in DIR "
             "(default: logs/ next to hcdiscover.py); without --log nothing is written",
    )
    p.add_argument(
        "--proxy",
        nargs="?",
        const="",
        metavar="ADDRS",
        help="also act as an HControl router, as a MUSE controller does: answer discovery, and list the "
             "devices found to clients such as AVX Manager. Served on every local address, or only on "
             "ADDRS (comma-separated local addresses). Not with --list",
    )
    p.add_argument(
        "--proxy-port",
        type=int,
        metavar="PORT",
        help=f"HControl port for --proxy (default {HCONTROL_PORT}, or {OMNI_MUSE_PORT} if {HCONTROL_PORT} "
             "is in use on this computer)",
    )
    p.add_argument("--proxy-name", metavar="NAME", help="device name for --proxy (default hcdiscover-<computer name>)")
    p.add_argument(
        "--proxy-cert",
        metavar="FILE",
        help="certificate (PEM) for --proxy's secure HControl, followed by any intermediate certificates; "
             "may include the key. Default: the first .pem file in this script's folder (with the first "
             ".key file there), else a self-signed certificate made at start",
    )
    p.add_argument("--proxy-key", metavar="FILE", help="private key (PEM) for --proxy-cert, if not in it")
    p.add_argument(
        "--proxy-tls-only",
        action="store_true",
        help="--proxy refuses plain HControl, as controllers with insecure HControl disabled do",
    )
    p.add_argument(
        "--install",
        action="store_true",
        help=f"make hcdiscover a command you can run by name from any terminal: adds it to {bin_dir()}, "
             "then exits",
    )
    p.add_argument("--uninstall", action="store_true", help="remove the command --install made, then exit")
    version, commit = tool_version()
    p.add_argument("--version", action="version",
                   version=f"%(prog)s {version}" + (f" (commit {commit})" if commit else ""))
    args = p.parse_args()

    if args.install:
        return install()
    if args.uninstall:
        return uninstall()

    if args.list and args.timestamps:
        p.error("--timestamps applies to live output, not --list")
    if args.interval < 1:
        p.error("--interval must be at least 1 second")
    columns = tuple(filter(None, (c.strip().lower() for c in args.columns.split(","))))
    unknown = [c for c in columns if c not in COLUMNS]
    if unknown or not columns:
        p.error(f"--columns: unknown {', '.join(unknown) or 'empty list'}; choose from {', '.join(COLUMNS)}")

    try:
        extra = list(dict.fromkeys(a for spec in args.target for a in expand_addresses(spec)))
    except ValueError as exc:
        p.error(str(exc))
    if len(extra) > MAX_TARGETS:
        p.error(f"--target expands to {len(extra):,} addresses (limit {MAX_TARGETS:,})")
    if args.no_local and not extra:
        p.error("--no-local needs --target")

    proxy_options = [o for o, v in (("--proxy-port", args.proxy_port), ("--proxy-name", args.proxy_name),
                                    ("--proxy-cert", args.proxy_cert), ("--proxy-key", args.proxy_key),
                                    ("--proxy-tls-only", args.proxy_tls_only)) if v]
    proxy = None
    if args.proxy is None:
        if proxy_options:
            p.error(f"{', '.join(proxy_options)} needs --proxy")
    else:
        if args.list:
            p.error("--proxy runs until you quit: not with --list")
        if args.proxy_key and not args.proxy_cert:
            p.error("--proxy-key needs --proxy-cert")
        if args.proxy_port is not None and not 0 < args.proxy_port < 65536:
            p.error("--proxy-port must be 1-65535")
        addresses = [a.strip() for a in args.proxy.split(",") if a.strip()]
        for address in addresses:
            try:
                ipaddress.IPv4Address(address)
            except ValueError:
                p.error(f"--proxy: {address!r} is not an IPv4 address")
        cert_file, key_file = (args.proxy_cert, args.proxy_key) if args.proxy_cert else proxy_certificate()
        proxy = Proxy(addresses, args.proxy_port, args.proxy_name, cert_file, key_file, args.proxy_tls_only)

    targets = [(addr, HCONTROL_PORT) for addr in extra]
    local = not args.no_local

    if args.log:
        log_file = setup_logging(log_dir=args.log)
    else:
        log_file = None
        logging.getLogger().addHandler(logging.NullHandler())  # nothing logged, not even to the screen
    logging.info(
        "Discovery targets: %s%d addresses, interval %gs",
        "broadcast + " if local else "", len(extra), args.interval,
    )

    if args.list:
        list_once(targets, args.interval, args.target, local, children=not args.no_children,
                  columns=columns, wrap=args.wrap)
    else:
        status = interactive(
            targets, interval_s=args.interval, target_specs=args.target, local=local,
            children=not args.no_children, timestamps=args.timestamps, columns=columns, wrap=args.wrap,
            proxy=proxy,
        )
        if status:
            return status  # failed to start
    if log_file:
        print(f"Log: {log_file}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (KeyboardInterrupt, EOFError):
        print("\nQuit.")
        sys.exit(0)
    except Exception as exc:
        logging.exception("Failed")
        print(f"\nERROR: {exc}", file=sys.stderr)
        sys.exit(1)
