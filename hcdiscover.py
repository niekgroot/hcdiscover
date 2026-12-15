#!/usr/bin/env python3
"""
hcdiscover: HControl discovery tool.

Discovers HControl devices (Harman) continuously in the background and
logs them as they are discovered (+), change (~) or are
disconnected (-, no longer replying). Press Enter to list the devices
currently responding. With --timestamps, each live event line starts with
the date and time, as in the log file.
Every event is also written, with a timestamp, to a log file under logs/.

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
Listed devices that don't already reply are sent discovery directly. The
endpoints a controller hosts (child devices) share the controller's address
and don't answer discovery, so they are shown straight from the list, keyed
internally as <controller ip>&<name>, unless --no-children.

Controllers with insecure HControl disabled are asked instead over their
JSON-RPC API on a WebSocket (wss://<ip>/api/rpc, else ws://<ip>:80/api/rpc, as
used by the MUSE VS Code Extension), after logging in: "discovered" for the
devices they can see, "devices" for the endpoints they host. The login is
--user/$HCONTROL_USER, else admin, with --password/$HCONTROL_PASSWORD, else
the factory default password. A failed login is
logged once and not retried; "discovered" is still asked. With --no-children
there is no login: only "discovered" is asked.

Usage:
  python3 hcdiscover.py                 # discover continuously
  python3 hcdiscover.py --list          # discover and list once, then exit
  python3 hcdiscover.py --target 172.16.3.1-254,172.16.2.12   # also other subnets/units
  python3 hcdiscover.py --target 172.16.3.0/24 --interval 30  # larger systems
  python3 hcdiscover.py --target 172.16.3.0/24 --no-local     # remote site only
  python3 hcdiscover.py --no-children --timestamps            # no child devices; time each event

--target addresses are sent discovery in addition to the local broadcasts
(unless --no-local); devices on other subnets reply to this machine's address.
--timestamps applies to live output only, not --list.
"""

import argparse
import base64
import ctypes
import ctypes.util
import ipaddress
import json
import logging
import os
import socket
import ssl
import struct
import sys
import threading
import time
from datetime import datetime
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

# Controller JSON-RPC API, for controllers that refuse the HControl list.
API_PATH = "/api/rpc"
API_PORTS = ((443, True), (80, False))  # (port, TLS), in the order tried
DEFAULT_USER = "admin"
DEFAULT_PASSWORD = "password"  # factory default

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
WATCHED_FIELDS = ("name", "model", "mac", "serialnumber", "version", "devicestate", "loginfailed")

LOG_DIR = Path(__file__).parent / "logs"


# ----------------------------------------------------------------------
# HControl discovery (UDP, background)
# ----------------------------------------------------------------------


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


def local_interfaces():
    """[(name, address, broadcast address or None, network or None), ...] for
    every IPv4 interface that is up, excluding loopback."""
    if sys.platform == "win32":
        # No getifaddrs; the host name resolves to every adapter's address.
        # Windows sends 255.255.255.255 out of the interface a socket is bound to.
        infos = socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET)
        addresses = dict.fromkeys(i[4][0] for i in infos)
        return [(None, a, None, None) for a in addresses if not a.startswith("127.")]

    libc = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)
    head = ctypes.POINTER(_Ifaddrs)()
    if libc.getifaddrs(ctypes.byref(head)) != 0:
        raise OSError(ctypes.get_errno(), "getifaddrs failed")
    try:
        interfaces, node = [], head
        while node:
            ifa = node.contents
            node = ifa.next
            if not ifa.addr or not ifa.flags & IFF_UP or ifa.flags & IFF_LOOPBACK:
                continue
            address = _sockaddr_ipv4(ifa.addr)
            if address:
                broadcast = _sockaddr_ipv4(ifa.broadaddr) if ifa.flags & IFF_BROADCAST and ifa.broadaddr else None
                network = None
                if ifa.netmask:
                    netmask = _sockaddr_ipv4(ifa.netmask, any_family=True)
                    network = ipaddress.IPv4Interface(f"{address}/{netmask}").network
                interfaces.append((ifa.name.decode(errors="replace"), address, broadcast, network))
        return interfaces
    finally:
        libc.freeifaddrs(head)


def broadcast_interfaces():
    """local_interfaces(), or just the default interface if they can't be listed."""
    try:
        interfaces = local_interfaces()
    except (OSError, AttributeError, ValueError) as exc:
        logging.warning("Cannot list network interfaces (%s); broadcasting on the default one", exc)
        interfaces = []
    return interfaces or [(None, local_ip_for((BROADCAST, HCONTROL_PORT)), None, None)]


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


def env_credentials():
    """(user, password) from $HCONTROL_USER and $HCONTROL_PASSWORD, else the defaults."""
    return (
        os.environ.get("HCONTROL_USER") or DEFAULT_USER,
        os.environ.get("HCONTROL_PASSWORD") or DEFAULT_PASSWORD,
    )


def hcontrol_list(ip):
    """A controller's list over HControl on TCP 4197: [{"ip", "realIP", "name",
    "classname", ...}, ...], the devices it can see and the endpoints it hosts.

    disco is sent first: without it, hosted endpoints are
    usually listed without their network fields. HControl is lockstep, so each
    reply is awaited before the next request.
    """
    with socket.create_connection((ip, HCONTROL_PORT), timeout=CONTROLLER_TIMEOUT_S) as sock, \
            sock.makefile("rb") as reader:
        def request(message, reply_prefix):
            sock.sendall(message)
            while True:
                line = reader.readline()
                if not line:
                    raise ConnectionError("connection closed")
                if line.startswith(reply_prefix):
                    return json.loads(line[len(reply_prefix):])

        request(DISCO_REQUEST, b"@disco ")
        reply = request(LIST_REQUEST, b"@list ")
        if "error" in reply:  # e.g. "unsecure traffic not allowed"
            raise ConnectionError(f"list refused: {reply['error']}")
        return [e for e in reply.get("endpoints") or [] if isinstance(e, dict)]


class ControllerAPI:
    """JSON-RPC on a controller's WebSocket (wss://<ip>/api/rpc, else
    ws://<ip>:80/api/rpc), as used by the MUSE VS Code Extension."""

    def __init__(self, ip):
        self.ip = ip
        self._id = 0
        self.sock, self.reader = self._connect()

    def _connect(self):
        errors = []
        for port, tls in API_PORTS:
            sock = None
            try:
                sock = socket.create_connection((self.ip, port), timeout=CONTROLLER_TIMEOUT_S)
                if tls:
                    context = ssl.create_default_context()
                    context.check_hostname = False
                    context.verify_mode = ssl.CERT_NONE  # controllers use a self-signed certificate
                    sock = context.wrap_socket(sock, server_hostname=self.ip)
                reader = sock.makefile("rb")
                key = base64.b64encode(os.urandom(16)).decode()
                sock.sendall((
                    f"GET {API_PATH} HTTP/1.1\r\nHost: {self.ip}\r\n"
                    "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                    f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
                ).encode())
                status = reader.readline().decode(errors="replace").strip()
                if " 101 " not in f"{status} ":
                    raise ConnectionError(f"WebSocket refused: {status!r}")
                while reader.readline() not in (b"\r\n", b""):
                    pass  # skip the rest of the response headers
                return sock, reader
            except OSError as exc:
                errors.append(f"port {port}: {exc}")
                if sock is not None:
                    sock.close()
        raise ConnectionError("; ".join(errors))

    def close(self):
        self.reader.close()
        self.sock.close()

    def call(self, method, params=()):
        """The result of one JSON-RPC call."""
        self._id += 1
        request = {"jsonrpc": "2.0", "method": method, "id": self._id, "params": list(params)}
        ws_send(self.sock, json.dumps(request).encode())
        while True:
            reply = json.loads(ws_receive(self.reader))
            if reply.get("id") in (self._id, str(self._id)):
                if "error" in reply:
                    raise ConnectionError(f"{method} failed: {reply['error']}")
                return reply.get("result")


def ws_send(sock, payload):
    """Send one WebSocket text frame (client frames must be masked)."""
    mask = os.urandom(4)
    length = len(payload)
    if length < 126:
        header = struct.pack("!BB", 0x81, 0x80 | length)
    elif length < 0x10000:
        header = struct.pack("!BBH", 0x81, 0x80 | 126, length)
    else:
        header = struct.pack("!BBQ", 0x81, 0x80 | 127, length)
    sock.sendall(header + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(payload)))


def ws_receive(reader):
    """Read one WebSocket message (text or binary, possibly fragmented)."""
    def read(n):
        data = reader.read(n)
        if len(data) < n:
            raise ConnectionError("connection closed")
        return data

    message = b""
    while True:
        first, second = read(2)
        length = second & 0x7F
        if length == 126:
            length = struct.unpack("!H", read(2))[0]
        elif length == 127:
            length = struct.unpack("!Q", read(8))[0]
        payload = read(length)
        opcode = first & 0x0F
        if opcode == 8:
            raise ConnectionError("connection closed by controller")
        if opcode in (0, 1, 2):  # continuation, text, binary (MUSE sends binary)
            message += payload
            if first & 0x80:  # final fragment
                return message
        # Ping/pong frames are ignored.


class Discovery:
    """Sends disco requests in rounds, pausing between them, and tracks the replies.

    Each device keeps the number it was first given, so numbers never shift
    while someone is typing one. on_event(kind, number, info, changes) is
    called with kind "+" (discovered), "~" (changed) or "-" (disconnected:
    stopped responding).

    With local=True, discovery is broadcast on every local interface as well
    as sent to targets. Devices listed by controllers are added as targets
    while running, and the endpoints controllers host are added as devices.
    credentials (user, password) log in to controllers that refuse the
    HControl list, by default from $HCONTROL_USER and $HCONTROL_PASSWORD, else
    admin with the factory default password. With children=False the
    endpoints controllers host are left out, and controllers are not logged in to.
    """

    def __init__(self, targets=(), on_event=None, interval_s=DISCOVERY_INTERVAL_S, local=True, credentials=None,
                 children=True):
        self.targets = list(targets)  # unicast/extra targets
        self.local = local            # broadcast on every local interface
        self.children = children      # show the endpoints controllers host
        self.interfaces = []          # local_interfaces() broadcast on, once started
        self.interval_s = interval_s  # pause between the end of one round and the next
        self.on_event = on_event or (lambda *args: None)
        self._replies = 0       # replies received, to spot silent rounds
        self.lock = threading.Lock()
        self.devices = {}    # ip -> merged reply
        self.last_seen = {}  # ip -> monotonic time
        self.numbers = {}    # ip -> number (kept when a device goes away)
        self.announced = set()  # ips reported with "+" and not yet "-"
        self.routers = set()    # controllers currently replying
        self.rounds = 0         # rounds completed (sent and paused after)
        self._router_failing = set()  # controllers whose last device list request failed
        self.credentials = credentials or env_credentials()
        self._login_failed = set()    # controllers that refused the credentials: not tried again
        self._sockets = []      # (socket, targets sent from it)
        self._by_local_ip = {}  # local ip -> (socket, targets sent from it)
        self._target_ips = {ip for ip, _ in targets}
        self._via = {}          # ip -> controller ip whose list added it as a target
        self._targets_lock = threading.Lock()
        self._stop = threading.Event()

    def start(self):
        # 255.255.255.255 from every interface, as the MUSE VS Code Extension
        # does, plus the interface's own broadcast address where it has one:
        # macOS and Linux route 255.255.255.255 by the default route, whichever
        # address the socket is bound to.
        by_local_ip = {}
        self.interfaces = broadcast_interfaces() if self.local else []
        for _, address, broadcast, _ in self.interfaces:
            targets = [(BROADCAST, HCONTROL_PORT)]
            if broadcast and broadcast != BROADCAST:
                targets.append((broadcast, HCONTROL_PORT))
            by_local_ip[address] = targets
            self._target_ips.update(ip for ip, _ in targets)
            logging.info("Broadcasting on %s to %s", address, ", ".join(ip for ip, _ in targets))

        # Replies come back to this machine's address on the interface used to
        # reach each target, so listen there. Look it up once per /24 to keep
        # start-up quick for large ranges.
        route_cache = {}
        for target in self.targets:
            subnet = target[0].rsplit(".", 1)[0]
            if subnet not in route_cache:
                route_cache[subnet] = local_ip_for(target)
            by_local_ip.setdefault(route_cache[subnet], []).append(target)

        for local_ip, targets in by_local_ip.items():
            self._listen(local_ip, targets)

        threading.Thread(target=self._poll, daemon=True).start()

    def _listen(self, local_ip, targets):
        sock = open_listener(local_ip)
        self._sockets.append((sock, targets))
        self._by_local_ip[local_ip] = (sock, targets)
        threading.Thread(target=self._receive, args=(sock,), daemon=True).start()

    def stop(self):
        self._stop.set()
        with self._targets_lock:
            for sock, _ in self._sockets:
                sock.close()

    def snapshot(self):
        """[(number, info), ...] of announced devices, in number order."""
        with self.lock:
            rows = [(self.numbers[ip], dict(self.devices[ip])) for ip in self.announced]
        return sorted(rows, key=lambda row: row[0])

    def find_mac(self, mac):
        for _, info in self.snapshot():
            if (info.get("mac") or "").upper() == mac.upper():
                return info
        return None

    def _poll(self):
        silent_rounds = 0
        while not self._stop.is_set():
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
                self._reopen_listeners()
            self._expire()
            self.rounds += 1

    def _receive(self, sock):
        while not self._stop.is_set():
            try:
                data, (addr, _) = sock.recvfrom(65535)
            except OSError:
                return  # socket closed by stop()

            text = data.decode("utf-8", errors="replace").strip()
            if not text.startswith("@disco "):
                continue  # our own broadcast echoed back, or other traffic

            try:
                info = json.loads(text[len("@disco "):])
            except json.JSONDecodeError:
                logging.warning("Unparseable discovery reply from %s: %s", addr, text)
                continue

            logging.debug("Discovery <- %s: %s", addr, text)
            self._replies += 1
            self._update(info.get("ip") or addr, info)

    def _reopen_listeners(self):
        """Bind every listener afresh, making it the most recent bind again.
        Done silently: devices restarting or going offline also cause it, and
        re-opening is harmless then."""
        logging.info("No replies from any device for %d rounds: re-opening the listeners", SILENT_ROUNDS)
        with self._targets_lock:
            for i, (old, targets) in enumerate(self._sockets):
                local_ip = old.getsockname()[0]
                try:
                    new = open_listener(local_ip)  # bound before the old one closes
                except RuntimeError as exc:
                    logging.warning("Re-opening listener on %s failed: %s", local_ip, exc)
                    continue
                self._sockets[i] = (new, targets)
                self._by_local_ip[local_ip] = (new, targets)
                threading.Thread(target=self._receive, args=(new,), daemon=True).start()
                old.close()

    def _update(self, ip, info):
        # Every device is announced on its first reply; fields it doesn't
        # report are shown as "-". Other HControl tools on this machine share
        # the port, so replies to their (shorter) requests arrive too: merge
        # rather than overwrite. A field that was missing or empty and is now
        # filled in counts as a change, as does a changed value; a reply that
        # leaves a field out changes nothing. Nothing is reported once
        # stopped: replies and controller lists still in flight when the user
        # quits are dropped quietly.
        with self.lock:
            if self._stop.is_set():
                return
            self.last_seen[ip] = time.monotonic()
            old = self.devices.setdefault(ip, {})
            changes = {
                k: (old.get(k), info[k])
                for k in WATCHED_FIELDS
                if k in info and (old.get(k) or "") != (info[k] or "")
            }
            old.update(info)
            if ip in self._via:
                old["via"] = self._via[ip]
            if ip in self._login_failed:
                old["loginfailed"] = True
            number = self.numbers.setdefault(ip, len(self.numbers) + 1)

            if ip not in self.announced:
                self.announced.add(ip)
                event = ("+", number, dict(old), None)
            elif changes:
                event = ("~", number, dict(old), changes)
            else:
                event = None

            new_router = (
                old.get("mode") in CONTROLLER_MODES and not old.get("hosted") and ip not in self.routers
            )
            if new_router:
                self.routers.add(ip)

        if event:
            # The log file keeps the full row, timestamped by the logger.
            logging.info("Discovery %s%s", format_line(*event[:3]), f"  changes: {event[3]}" if event[3] else "")
            self.on_event(*event)
        if new_router:
            logging.info("Controller %s discovered", ip)
            # Don't wait for the next round to fetch its list.
            threading.Thread(target=self._query_controller, args=(ip,), daemon=True).start()

    def _query_controllers(self):
        """Fetch every known controller's device list, in parallel."""
        with self.lock:
            routers = list(self.routers)
        threads = [threading.Thread(target=self._query_controller, args=(ip,), daemon=True) for ip in routers]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

    def _query_controller(self, ip):
        """Add the devices a controller lists as targets, and the endpoints it
        hosts as devices: from its HControl list, else from its API."""
        try:
            try:
                entries = hcontrol_list(ip)
                hosted = [e for e in entries if ip in (e.get("ip"), e.get("realIP"))]
                addresses = [e.get("realIP") or e.get("ip") for e in entries if e not in hosted]
            except (OSError, ValueError) as exc:
                try:
                    addresses, hosted = self._query_api(ip)
                except (OSError, ValueError) as api_exc:
                    raise ConnectionError(f"HControl: {exc}; API: {api_exc}") from api_exc
            for address in addresses:
                self._add_target(address, ip)
            if self.children:
                for entry in hosted:
                    self._update_hosted(ip, entry)
            self._router_failing.discard(ip)
        except (OSError, ValueError, RuntimeError) as exc:
            if ip not in self._router_failing:  # log once until it works again
                logging.info("Device list from controller %s failed: %s", ip, exc)
            self._router_failing.add(ip)

    def _query_api(self, ip):
        """([addresses], [hosted endpoints]) from a controller's API, for
        controllers that refuse the HControl list. Logs in first; "devices"
        (hosted endpoints) needs the login, "discovered" doesn't (yet)."""
        api = ControllerAPI(ip)
        try:
            logged_in = False
            if self.children and ip not in self._login_failed:
                result = api.call("system_auth", self.credentials) or {}
                logged_in = result.get("status") == 0
                if not logged_in:
                    self._login_failed.add(ip)  # don't risk locking the account
                    logging.warning(
                        "Login to controller %s as %r failed (%s): its child devices are not listed",
                        ip, self.credentials[0], result.get("reason") or result,
                    )
                    self._mark_login_failed(ip)

            discovered = api.call("discovered") or []
            addresses = [e.get("realIP") for e in discovered if isinstance(e, dict)]

            hosted = []
            if logged_in:
                result = api.call("devices", [False]) or {}
                if result.get("code") == 0:
                    # Only these fields: an instance's "config" can hold passwords.
                    hosted = [
                        {
                            "name": d.get("instanceId"),
                            "classname": d.get("driverId") or "",
                            "devicestate": "Running" if d.get("online") else "Offline",
                        }
                        for d in result.get("value") or [] if isinstance(d, dict)
                    ]
                else:
                    logging.info("Child devices from controller %s failed: %s", ip, result.get("reason") or result)
            return addresses, hosted
        finally:
            api.close()

    def _mark_login_failed(self, ip):
        """Show "login failed" on a controller's line (a "~" change)."""
        with self.lock:
            if ip not in self.devices:
                return  # lost meanwhile: marked when it is discovered again
        self._update(ip, {"loginfailed": True})

    def _update_hosted(self, controller_ip, entry):
        """Show an endpoint a controller hosts as a device, <controller ip>&<name>.
        It shares the controller's address and doesn't answer discovery, so it is
        seen whenever the controller lists it, and disconnected when it stops doing so."""
        name = entry.get("name")
        if not name:
            return
        info = dict(entry)
        info.update(ip=controller_ip, name=name, mac="", via=controller_ip, hosted=True)
        # Hosted endpoints report "model":"model", a placeholder: leave it
        # empty. Their classname (Class column) says what they are.
        if info.get("model") == "model":
            info["model"] = ""
        self._update(f"{controller_ip}&{name}", info)

    def _add_target(self, ip, controller_ip):
        """Add a unicast target, unless it's already a target or already replying
        (devices on the local subnet reply to the broadcast)."""
        try:
            address = ipaddress.IPv4Address(ip)
        except ValueError:
            return
        if address.is_unspecified or address.is_loopback or address.is_multicast or address.is_reserved:
            return  # e.g. "0.0.0.0": nothing to send discovery to
        with self._targets_lock:
            with self.lock:
                if self._stop.is_set() or ip in self._target_ips or ip in self.devices:
                    return
                self._target_ips.add(ip)
                self._via[ip] = controller_ip
            target = (ip, HCONTROL_PORT)
            local_ip = local_ip_for(target)
            if local_ip not in self._by_local_ip:
                self._listen(local_ip, [])
            sock, targets = self._by_local_ip[local_ip]
            targets.append(target)
        logging.info("Discovery target %s added from controller %s", ip, controller_ip)
        sock.sendto(DISCO_REQUEST, target)  # don't wait for the next round

    def _expire(self):
        expire_s = EXPIRE_ROUNDS * self.interval_s + EXPIRE_GRACE_S
        cutoff = time.monotonic() - expire_s
        gone = []
        with self.lock:
            if self._stop.is_set():
                return
            for ip, seen in list(self.last_seen.items()):
                if seen < cutoff:
                    info = self.devices.pop(ip)
                    del self.last_seen[ip]
                    self.routers.discard(ip)  # stop querying a lost controller
                    if ip in self.announced:
                        self.announced.discard(ip)
                        gone.append((self.numbers[ip], info))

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


# Same layout as format_line(): mark, number, then the device columns
# (Firmware is the firmware version). With --timestamps, TIME_HEADER goes in
# front (see format_event). Name is wide enough for the longest
# HControl device name a Dante device allows (31 characters). The last column
# (notes, see format_line) has no heading.
LOG_HEADER = (
    f"{' '} {'#':>3}  {'IP Address':<15} "
    f"{'Name':<31} {'Model':<15} {'Class':<28} {'MAC Address':<17} {'Serial Number':<17} "
    f"{'Firmware':<12} Status"
)


def format_line(mark, number, d):
    """One output line: + (discovered) / ~ (changed) / - (disconnected), then the
    device. No time: format_event() adds it with --timestamps, and the log file
    timestamps every line.

    Missing or empty fields (e.g. MAC address and serial number of an
    uninitialised unit) show as "-". Status is the device's devicestate.
    The last column holds notes, empty if there are none: "via <ip>" for a
    device found through that controller's device list, "child of <ip>" for
    an endpoint the controller hosts (a child device; left out with
    --no-children), and "login failed" for a controller that refused the
    credentials.
    """
    def field(key):
        return d.get(key) or "-"

    if d.get("via"):
        notes = f"child of {d['via']}" if d.get("hosted") else f"via {d['via']}"
    else:
        notes = ""
    if d.get("loginfailed"):
        notes = f"{notes}, login failed" if notes else "login failed"
    return (
        f"{mark} {number:>3}  {field('ip'):<15} "
        f"{field('name'):<31.31} {field('model'):<15.15} {field('classname'):<28.28} "
        f"{field('mac'):<17} {field('serialnumber'):<17} {field('version'):<12} "
        f"{field('devicestate'):<12.12} {notes}"
    ).rstrip()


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


def format_event(kind, number, info, changes, timestamps=False):
    line = format_line(kind, number, info)
    return f"{timestamp()} {line}" if timestamps else line


def print_list(rows, timestamps=False):
    """Current devices, without a +/- mark."""
    print(f"\n{TIME_HEADER if timestamps else ''}{LOG_HEADER}")
    for number, d in rows:
        print(f"{TIME_BLANK if timestamps else ''}{format_line(' ', number, d)}")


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
    return lines


def print_header(console, discovery, target_specs=(), timestamps=False):
    with console.lock:
        print("\n".join(scope_lines(discovery, target_specs)))
        print("Enter to list devices, Ctrl+C to quit")
        print_list([], timestamps)
        sys.stdout.flush()


def interactive(targets=(), interval_s=DISCOVERY_INTERVAL_S, target_specs=(), local=True, credentials=None,
                children=True, timestamps=False):
    """Discover in the background, logging devices as they are discovered (+),
    change (~) or are disconnected (-). Enter lists the devices currently responding.
    With timestamps, each event line starts with the time. Returns on Ctrl+C.
    """
    console = Console()
    discovery = Discovery(
        targets,
        on_event=lambda *event: console.notice(format_event(*event, timestamps=timestamps)),
        interval_s=interval_s,
        local=local,
        credentials=credentials,
        children=children,
    )

    try:
        discovery.start()
    except (OSError, RuntimeError) as exc:
        logging.exception("Discovery failed to start")
        print(f"\nERROR: {exc}")
        return

    try:
        print_header(console, discovery, target_specs, timestamps)
        console.set_quiet(False)  # prints anything discovered meanwhile

        while True:
            console.input()
            with console.lock:
                print_list(discovery.snapshot(), timestamps)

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
                  credentials=None, children=True):
    """Discover for LIST_ROUNDS rounds, or until until(discovery) is true, and
    return the devices found: [(number, info), ...]. on_start(discovery) is
    called once discovery has started."""
    discovery = Discovery(
        targets, interval_s=interval_s, local=local, credentials=credentials, children=children,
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


def list_once(targets=(), interval_s=DISCOVERY_INTERVAL_S, target_specs=(), local=True, credentials=None,
              children=True):
    """--list: print what is being discovered, then the devices found. Returns them."""
    rows = discover_once(
        targets, interval_s, local,
        on_start=lambda discovery: print("\n".join(scope_lines(discovery, target_specs)), flush=True),
        credentials=credentials,
        children=children,
    )
    print_list(rows)
    return rows


def setup_logging(name="hcdiscover"):
    LOG_DIR.mkdir(exist_ok=True)
    log_file = LOG_DIR / f"{name}-{datetime.now():%Y%m%d-%H%M%S}.log"
    logging.basicConfig(
        filename=log_file,
        encoding="utf-8",
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
    )
    return log_file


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
        help="leave out child devices: the endpoints a controller hosts (shown as \"child of <ip>\"); "
             "controllers are then not logged in to",
    )
    p.add_argument(
        "--timestamps",
        action="store_true",
        help="start each live event line (+, ~, -) with the date and time, as in the log file",
    )
    p.add_argument(
        "--user",
        metavar="USER",
        help=f"user to log in to controllers with (default $HCONTROL_USER, else {DEFAULT_USER})",
    )
    p.add_argument(
        "--password",
        metavar="PASSWORD",
        help="password to log in to controllers that refuse the HControl device list (insecure HControl "
             "disabled), to list them through their web API (default $HCONTROL_PASSWORD, which keeps it "
             "out of the shell history, else the factory default)",
    )
    args = p.parse_args()

    env_user, env_password = env_credentials()
    credentials = (args.user or env_user, args.password or env_password)

    if args.list and args.timestamps:
        p.error("--timestamps applies to live output, not --list")
    if args.interval < 1:
        p.error("--interval must be at least 1 second")

    try:
        extra = list(dict.fromkeys(a for spec in args.target for a in expand_addresses(spec)))
    except ValueError as exc:
        p.error(str(exc))
    if len(extra) > MAX_TARGETS:
        p.error(f"--target expands to {len(extra):,} addresses (limit {MAX_TARGETS:,})")
    if args.no_local and not extra:
        p.error("--no-local needs --target")

    targets = [(addr, HCONTROL_PORT) for addr in extra]
    local = not args.no_local

    log_file = setup_logging()
    logging.info(
        "Discovery targets: %s%d addresses, interval %gs",
        "broadcast + " if local else "", len(extra), args.interval,
    )

    if args.list:
        list_once(targets, args.interval, args.target, local, credentials, children=not args.no_children)
        return 0

    interactive(
        targets, interval_s=args.interval, target_specs=args.target, local=local, credentials=credentials,
        children=not args.no_children, timestamps=args.timestamps,
    )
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
