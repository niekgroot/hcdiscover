#!/usr/bin/env python3
"""
hcdiscover_proxy: the --proxy layer of hcdiscover.

With --proxy, hcdiscover is also an HControl router, as a MUSE controller is:
it answers disco requests with its own @disco ("mode":"router"), and on its
HControl port (TCP 4197, or 54197 if 4197 is in use here) answers disco and
list {"command":"discovered"}, over secure HControl (starttls) or plain,
with the devices found. Clients such as AVX Manager fetch the list of every
router they find, so they also find devices they can reach but not discover
themselves, such as those on other subnets. See Proxy.

hcdiscover.py loads this file only for --proxy: keep it next to
hcdiscover.py. Discovery itself needs only hcdiscover.py.
"""

import base64
import ctypes
import errno
import hashlib
import ipaddress
import json
import logging
import math
import os
import secrets
import socket
import ssl
import sys
import tempfile
import threading
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

from hcdiscover import (
    DISCO_REQUEST, HCONTROL_PORT, OMNI_MUSE_PORT, _read_line, _walk_ifaddrs, local_interfaces, local_ip_for,
    tool_version,
)

# An HControl connection with no request for this long is closed.
PROXY_IDLE_S = 120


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


# ----------------------------------------------------------------------
# Self-signed certificate (secure HControl, standard library only)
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
# The proxy: answer HControl discovery as a router listing what was found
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

    def __init__(self, addresses=(), port=None, name=None, cert_file=None, key_file=None, tls_only=False):
        self.addresses = list(addresses)
        self.requested_port = port
        self.port = None  # once started
        self.name = name or f"hcdiscover-{socket.gethostname().split('.')[0]}"
        self.cert_file, self.key_file = cert_file, key_file
        self.tls_only = tls_only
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

            if not self.key_file:
                try:
                    has_key = b"PRIVATE KEY-----" in Path(self.cert_file).read_bytes()
                except OSError as exc:
                    raise RuntimeError(f"Cannot use certificate {files}: {exc}") from exc
                if not has_key:  # else OpenSSL says only "[SSL] PEM lib"
                    raise RuntimeError(
                        f"Cannot use certificate {files}: it has no private key. Put the key in the same file, "
                        "or give its file with --proxy-key"
                    )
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

    def own_addresses(self):
        """This computer's addresses, as discovery last saw them."""
        return self.discovery.local_addresses() if self.discovery else set()

    def is_self(self, key):
        """Whether a device key, (ip, port), is this proxy: discovery leaves
        it out, e.g. when a controller lists it."""
        return bool(self.port) and key[1] == self.port and key[0] in self.own_addresses()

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
            if self.is_self((entry.get("ip"), entry.get("port"))):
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
        if addr in self.own_addresses() and data.strip() == DISCO_REQUEST.strip():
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
            logging.info("Proxy: list of %d devices sent to %s (%s HControl)", len(endpoints), addr,
                         "secure" if secure else "plain")
            return reply({"endpoints": endpoints, "command": "discovered"})
        if command == "starttls":
            return reply({"error": "starttls must be the first request"})
        return reply({"error": "unsupported command"})


def from_args(parser, args):
    """The Proxy hcdiscover's --proxy options ask for, or None without
    --proxy. Invalid options are reported through parser.error."""
    options = [o for o, v in (("--proxy-port", args.proxy_port), ("--proxy-name", args.proxy_name),
                              ("--proxy-cert", args.proxy_cert), ("--proxy-key", args.proxy_key),
                              ("--proxy-tls-only", args.proxy_tls_only)) if v]
    if args.proxy is None:
        if options:
            parser.error(f"{', '.join(options)} needs --proxy")
        return None
    if args.list:
        parser.error("--proxy runs until you quit: not with --list")
    if args.proxy_key and not args.proxy_cert:
        parser.error("--proxy-key needs --proxy-cert")
    if args.proxy_port is not None and not 0 < args.proxy_port < 65536:
        parser.error("--proxy-port must be 1-65535")
    addresses = [a.strip() for a in args.proxy.split(",") if a.strip()]
    for address in addresses:
        try:
            ipaddress.IPv4Address(address)
        except ValueError:
            parser.error(f"--proxy: {address!r} is not an IPv4 address")
    cert_file, key_file = (args.proxy_cert, args.proxy_key) if args.proxy_cert else proxy_certificate()
    return Proxy(addresses, args.proxy_port, args.proxy_name, cert_file, key_file, args.proxy_tls_only)
