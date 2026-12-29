"""Tests for hcdiscover.py: no network needed (fake devices on 127.0.0.1).

Run from the repository folder:  python3 -m unittest discover -s tests
"""

import json
import logging
import socket
import ssl
import subprocess
import sys
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import hcdiscover as h  # noqa: E402

C1, C2 = ("10.0.0.1", 4197), ("10.0.0.2", 4197)

# For the fake controllers' secure HControl only: a self-signed certificate
# and its key, made for these tests (openssl req -x509 -newkey rsa:2048 -nodes
# -days 36500 -subj /CN=hcdiscover-test) and used for nothing else.
TEST_CERTIFICATE_AND_KEY = """\
-----BEGIN CERTIFICATE-----
MIIC9jCCAd6gAwIBAgIUIK196T6xAAO0Qp/DwJdRMWaW3kEwDQYJKoZIhvcNAQEL
BQAwGjEYMBYGA1UEAwwPaGNkaXNjb3Zlci10ZXN0MCAXDTI2MTIyOTEyNTAyOVoY
DzIxMjYxMjA1MTI1MDI5WjAaMRgwFgYDVQQDDA9oY2Rpc2NvdmVyLXRlc3QwggEi
MA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCS2t6D3HnXD+YyXAFXfjphnbpG
Ki8Qoxs8+0oV2+YmT+Qj/LUMop63Wb8KgyG5rdPgdpht/qnaEXZ8ckiTiPaJk/6Y
bPDgmwQPynpa/v/THGNRcNl+3fc1es3O89ZrShlo3y24mYiRttwOy1AmtxuIhcHl
kwiRHaVFyL46DUtv8j98vKJnRPYSjvnZpDlrDf6ipmKpeeoy/6R7u9+2oN3VEMcN
8JpokzMfhGxkIUbPGlXfKBv7k4173XfLkCIVDmb4SveiR6pJP8Ic6HiHuhHbpX06
YYwZIN+2Pq5JycF4oxY+AJqE7YJKf9Cd3Rkbb2zotnBa4MbOh3Z5SOLdcC2tAgMB
AAGjMjAwMB0GA1UdDgQWBBSTz65mGndXwhZZUAxSMhXU3d/cdTAPBgNVHRMBAf8E
BTADAQH/MA0GCSqGSIb3DQEBCwUAA4IBAQAiP2e/cUw7WMk6xWjDnUDFImG3KgTe
9YKsACv/8mBgWGyKa6DO/4m6nMnEuH2s01Jzm9Q2NH5rXvlglLzdslLEwjdTDCxf
qImDE8c9sLoG2hGfkGVVULDYhuWx8CES8wVlPdDU/N9IfG/s3xP9qEbH6FCXESPr
OrcD21B7eEiMcYoR7OPpaWA6/O8D+7EKAHOp9xYZzmaV+/4PhU9TWQm05kKKNyhl
Ex476v3i5sIhr+4NZfNAzZBYRI6TLTFpuAodg/dtgwelA5jb8D4SdhJFH20LL4Lm
EQktobuswEEAyPPF30QPwrYDDQXnUAUZw6RUc00A9VDE8ChyMYrLzoLN
-----END CERTIFICATE-----
-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQCS2t6D3HnXD+Yy
XAFXfjphnbpGKi8Qoxs8+0oV2+YmT+Qj/LUMop63Wb8KgyG5rdPgdpht/qnaEXZ8
ckiTiPaJk/6YbPDgmwQPynpa/v/THGNRcNl+3fc1es3O89ZrShlo3y24mYiRttwO
y1AmtxuIhcHlkwiRHaVFyL46DUtv8j98vKJnRPYSjvnZpDlrDf6ipmKpeeoy/6R7
u9+2oN3VEMcN8JpokzMfhGxkIUbPGlXfKBv7k4173XfLkCIVDmb4SveiR6pJP8Ic
6HiHuhHbpX06YYwZIN+2Pq5JycF4oxY+AJqE7YJKf9Cd3Rkbb2zotnBa4MbOh3Z5
SOLdcC2tAgMBAAECggEAHWwU4znHvmcM0X+d9DPRyg9yC881TUHEeggFnJIJTxk4
Bd7CPkURg/4K2LYTinIxbjoMiZMZYBuaD85MzKRG8qLwQgUnkHR2UJyaPYNz6U25
d05jAPhDKFeRhtpTFf1LUHfQXvkBw+HtPliNFyid71EPGyoFcB+OpofU1uglekiy
qPVnLTlzyuDZbj6J9JLwhUcuHoGitrYhXjSizdArfKwqFiPE3uG1Oqi6+DPxxQAv
SDpgheVxHYrJaTeqIYycaMxj2RDYmLjWwUNYKAktZG2KlCPO5OtGp1d20DxnuUar
UG3hyWL7hNPfzO1z1q5x6fsml58zYkJWaesvCXO/sQKBgQDGfHKcyvskf+pSnWVn
chRcnPHnBD/Au8IqtI49G3eDvOpUy3G/FHf/7SDwLGeqMV4lS+Cep1RTLX6HNpES
tt5hHyLR0UmQzUatCtQzQYItm2nSVM1oBy9a76I/T8YymBCaUmuFC/JMT+5JTis1
PMEZEzwr58KD36jkm89MCybInQKBgQC9aHXPOKMJUqRB3ml3Rn4CtBd4mGrnq+AP
L7xLVXSdNfkDayAJtrhpXeqXgAa+B7d0ysE4BZURWmNE3gfNcIyL5sKG1YlVfV5G
4OVqhUyTDIOIgqc+DNx0pQj118weiX25ENAXk/C6a6SoTxSm074Vg2dklIpACd+O
TouypBVEUQKBgQDBs29SbpC65Q5zQ2FTm7QdUZiNX8srttBdRslM/0IaUUHKMKS3
2izlmK+9U0hzgiwjb7IsgpW7erlxESJwxf+tfmpHotwNMRdZBiliP/rfsTyLY/D1
JZXkQ9ntuVdtxpLlV6vQMoFqUdL0vRFTqg+z/d6J5mogsiOrvhaGWpelzQKBgQCU
4haww4lMW7yn1ic6zZthjqRgdBaccrsV1OUCpnKa3QEXEc7GM+2zTVKIseca2r/3
OyU0Xxb05ALh8FFbyFuB4OsJx7JDE9/WgRN0bsFpWU3PMTw7BysHOW7YqD9XxaWg
ojmgPvbb4p80eaz3Ebv59yd/pU8i1V/34X/n9RiOcQKBgFdkK3QQeXMi1FyUPlLC
sJL9DsIATXrht3AiDIupYGY3/JHl6eJuwgsDjOR2N6ElcgippJ4E+wfj9FKyLv+y
V06l1mI2ubUaHLl02jP0A2Z5EYwm7PBk067EPPAPZfXgScz9sPNyTqscYISJqlpT
tPF2m8FALDzGad8/DMDf5QRI
-----END PRIVATE KEY-----
"""


def no_route(target):
    raise OSError("no route (test)")


class FakeSocket:
    """A UDP socket: recvfrom() returns the given datagrams, then fails as a
    closed socket does; sendto() is recorded."""

    def __init__(self, datagrams=()):
        self.datagrams = list(datagrams)
        self.sent = []

    def recvfrom(self, size):
        if not self.datagrams:
            raise OSError("closed")
        return self.datagrams.pop(0)

    def sendto(self, data, target):
        self.sent.append((data, target))

    def close(self):
        pass


def make_discovery(**kwargs):
    """A Discovery that isn't started: no sockets, no threads. Targets have no
    route, so nothing is sent."""
    kwargs.setdefault("interval_s", 1)  # expiry after 3 * 1 + 2 = 5 s
    d = h.Discovery(**kwargs)
    return d


class Quiet(unittest.TestCase):
    """No route to anything, and no log output."""

    def setUp(self):
        patcher = mock.patch.object(h, "local_ip_for", no_route)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.logs = Captured()
        root = logging.getLogger()
        handlers, level = root.handlers[:], root.level
        root.handlers[:] = [self.logs]
        root.setLevel(logging.DEBUG)
        self.addCleanup(root.setLevel, level)
        self.addCleanup(root.handlers.__setitem__, slice(None), handlers)


class Captured(logging.Handler):
    """Log records, kept instead of shown: .output, as assertLogs gives it."""

    def __init__(self):
        super().__init__()
        self.output = []

    def emit(self, record):
        self.output.append(record.getMessage())


# ----------------------------------------------------------------------
# Helpers
# ----------------------------------------------------------------------


class TestHelpers(unittest.TestCase):
    def test_describe(self):
        self.assertEqual(h.describe(("10.0.0.1", 4197)), "10.0.0.1")
        self.assertEqual(h.describe(("10.0.0.1", 54197)), "10.0.0.1:54197")
        self.assertEqual(h.describe(("10.0.0.1", 4197, "Mixer")), "10.0.0.1")

    def test_expand_addresses(self):
        self.assertEqual(h.expand_addresses("10.0.0.1"), ["10.0.0.1"])
        self.assertEqual(h.expand_addresses("10.0.0.1-3"), ["10.0.0.1", "10.0.0.2", "10.0.0.3"])
        self.assertEqual(h.expand_addresses("10.0.0.254-10.0.1.1"), ["10.0.0.254", "10.0.0.255", "10.0.1.0", "10.0.1.1"])
        self.assertEqual(h.expand_addresses("10.0.0.0/30"), ["10.0.0.1", "10.0.0.2"])
        self.assertEqual(h.expand_addresses(" 10.0.0.1 , ,10.0.0.9"), ["10.0.0.1", "10.0.0.9"])
        for bad in ("10.0.0", "10.0.0.5-1", "10.0.0.1-x", "10.0.0.0/33"):
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, "Invalid --target"):
                h.expand_addresses(bad)

    def test_format_line_notes(self):
        line = h.format_line("+", 1, {"name": "MUSE", "port": 54197, "via": ("10.0.0.1", 4197)})
        self.assertTrue(line.startswith("+   1 "))
        self.assertTrue(line.endswith("port 54197, via 10.0.0.1"))
        child = h.format_line("+", 2, {"name": "Mixer", "port": 4197, "hosted": True, "via": ("10.0.0.1", 54197)})
        self.assertTrue(child.endswith("child of 10.0.0.1:54197"))
        self.assertIn(" - ", h.format_line(" ", 3, {"name": "X", "mac": ""}))  # empty fields show "-"

    def test_header_matches_columns(self):
        header = h.format_header(h.SCREEN_COLUMNS)
        self.assertNotIn("Status", header)
        self.assertIn("Status", h.LOG_HEADER)

    def test_tool_version(self):
        version, commit = h.tool_version()
        self.assertRegex(version, r"^\d{4}\.\d{1,2}\.\d{1,2}$")
        self.assertRegex(commit, r"^([0-9a-f]{4,})?$")

    def test_disco_request(self):
        self.assertTrue(h.DISCO_REQUEST.startswith(b"disco {"))
        self.assertTrue(h.DISCO_REQUEST.endswith(b"\n"))
        json.loads(h.DISCO_REQUEST[len("disco "):])


# ----------------------------------------------------------------------
# Replies, devices and expiry
# ----------------------------------------------------------------------


class TestDevices(Quiet):
    def setUp(self):
        super().setUp()
        self.events = []
        self.d = make_discovery(on_event=lambda *e: self.events.append(e))

    def test_first_reply_announces_then_changes_are_reported(self):
        key = ("10.1.1.1", 4197)
        self.d._update(key, {"name": "A", "model": "MU-1300", "version": "1"})
        self.d._update(key, {"name": "A", "model": "MU-1300"})  # leaves version out: no change
        self.d._update(key, {"name": "A", "version": "2"})
        self.assertEqual([e[0] for e in self.events], ["+", "~"])
        self.assertEqual(self.events[1][3], {"version": ("1", "2")})
        self.assertEqual(self.d.devices[key]["model"], "MU-1300")  # merged, not overwritten

    def test_numbers_are_kept(self):
        a, b = ("10.1.1.1", 4197), ("10.1.1.2", 4197)
        self.d._update(a, {"name": "A"})
        self.d._update(b, {"name": "B"})
        self.d.last_seen[a] = time.monotonic() - 100
        self.d._expire()
        self.d._update(a, {"name": "A"})
        self.assertEqual([(e[0], e[1]) for e in self.events], [("+", 1), ("+", 2), ("-", 1), ("+", 1)])

    def test_controller_is_recorded_and_queried(self):
        with mock.patch.object(h.Discovery, "_query_controller") as query:
            self.d._update(C1, {"name": "MUSE", "mode": "router"})
            time.sleep(0.05)
        self.assertIn(C1, self.d.routers)
        query.assert_called_once_with(C1)

    def test_expiry_forgets_the_controller(self):
        with mock.patch.object(h.Discovery, "_query_controller"):
            self.d._update(C1, {"name": "MUSE", "mode": "router"})
        self.d.last_seen[C1] = time.monotonic() - 100
        self.d._expire()
        self.assertNotIn(C1, self.d.routers)
        self.assertEqual(self.events[-1][0], "-")

    def test_nothing_reported_once_stopped(self):
        self.d.stop()
        self.d._update(("10.1.1.1", 4197), {"name": "A"})
        self.assertEqual(self.events, [])


class TestReceive(Quiet):
    """_receive: what each kind of UDP message does."""

    def receive(self, *datagrams, **kwargs):
        d = make_discovery(**kwargs)
        d._add_target = mock.Mock()
        d._update = mock.Mock()
        d._receive(FakeSocket(datagrams))
        return d

    def test_reply_is_a_device_keyed_by_its_ip_and_port(self):
        reply = b'@disco {"ip":"10.1.1.5","port":54197,"name":"MUSE"}'
        d = self.receive((reply, ("10.1.1.5", 54197)))
        d._update.assert_called_once()
        self.assertEqual(d._update.call_args[0][0], ("10.1.1.5", 54197))

    def test_reply_without_port_uses_the_source_port(self):
        d = self.receive((b'@disco {"name":"X"}', ("10.1.1.5", 4197)))
        self.assertEqual(d._update.call_args[0][0], ("10.1.1.5", 4197))

    def test_announcement_off_the_standard_port_adds_a_target(self):
        d = self.receive((b'disco {"replyport":54197}', ("10.1.1.5", 54197)))
        d._add_target.assert_called_once_with(("10.1.1.5", 54197), reason="from its own announcement")
        d._update.assert_not_called()

    def test_other_disco_requests_are_ignored(self):
        d = self.receive(
            (b'disco {"replyport":4197}', ("10.1.1.5", 4197)),      # answers the broadcast already
            (b'disco {"replyport":50000}', ("10.1.1.5", 61234)),    # a client: replyport isn't its port
            (b'disco {"params":["name"]}', ("10.1.1.6", 4197)),     # a client without replyport
            (b"something else", ("10.1.1.7", 4197)),
            (b"@disco [1]", ("10.1.1.8", 4197)),                    # not an object: logged only
        )
        d._add_target.assert_not_called()
        d._update.assert_not_called()


class TestTargets(Quiet):
    """The target rule: an added target is dropped once nothing has vouched for it
    (a reply, a controller listing it, its own announcement) for the expiry time."""

    def setUp(self):
        super().setUp()
        self.d = make_discovery(targets=[("10.9.9.9", 4197)])
        self.d.routers |= {C1, C2}

    def age(self, target):
        self.d._vouched[target] = time.monotonic() - 100

    def is_target(self, target):
        return target in self.d._target_set

    def test_added_target_is_dropped_when_nothing_vouches(self):
        t = ("10.1.1.1", 4197)
        self.d._add_target(t, via=C1)
        self.assertTrue(self.is_target(t))
        self.age(t)
        self.d._expire()
        self.assertFalse(self.is_target(t))
        self.assertNotIn(t, self.d._unicast)
        self.assertNotIn(t, self.d._via)

    def test_listing_again_keeps_it(self):
        t = ("10.1.1.1", 4197)
        self.d._add_target(t, via=C1)
        self.age(t)
        self.d._add_target(t, via=C1)
        self.d._expire()
        self.assertTrue(self.is_target(t))

    def test_a_replying_target_is_kept(self):
        t = ("10.1.1.2", 4197)
        self.d._add_target(t, via=C1)
        self.age(t)
        self.d.devices[t], self.d.last_seen[t] = {}, time.monotonic()
        self.d._expire()
        self.assertTrue(self.is_target(t))

    def test_kept_while_its_controller_replies_but_its_list_fails(self):
        t = ("10.1.1.3", 4197)
        self.d._add_target(t, via=C2)
        self.age(t)
        self.d._router_failing.add(C2)
        self.d._expire()
        self.assertTrue(self.is_target(t))
        self.d.routers.discard(C2)  # the controller expired too
        self.d._expire()
        self.assertFalse(self.is_target(t))

    def test_announced_target_is_dropped_too(self):
        t = ("10.1.1.4", 54197)
        self.d._add_target(t, reason="from its own announcement")
        self.age(t)
        self.d._expire()
        self.assertFalse(self.is_target(t))

    def test_command_line_targets_are_never_dropped(self):
        t = ("10.9.9.9", 4197)
        self.d._add_target(t, via=C1)  # listed by a controller too
        self.assertNotIn(t, self.d._vouched)
        self.d._expire()
        self.assertTrue(self.is_target(t))

    def test_dropped_target_comes_back_when_listed_again(self):
        t = ("10.1.1.1", 4197)
        self.d._add_target(t, via=C1)
        self.age(t)
        self.d._expire()
        self.d._add_target(t, via=C2)
        self.assertTrue(self.is_target(t))
        self.assertEqual(self.d._via[t], C2)

    def test_the_first_lister_is_kept(self):
        t = ("10.1.1.1", 4197)
        self.d._add_target(t, via=C1)
        self.d._add_target(t, via=C2)
        self.assertEqual(self.d._via[t], C1)

    def test_invalid_targets_are_refused(self):
        for t in (("0.0.0.0", 4197), ("127.0.0.1", 4197), ("224.0.0.1", 4197), ("240.0.0.1", 4197),
                  ("not an ip", 4197), ("10.1.1.1", 0), ("10.1.1.1", 70000), ("10.1.1.1", "4197")):
            with self.subTest(target=t):
                self.d._add_target(t, via=C1)
                self.assertFalse(self.is_target(t))

    def test_a_device_already_replying_isnt_added(self):
        t = ("10.1.1.6", 4197)
        self.d.devices[t] = {}
        self.d._add_target(t, via=C1)
        self.assertFalse(self.is_target(t))

    def test_omni_keeps_its_muse_a_target(self):
        omni, muse = ("10.1.1.7", 4197), ("10.1.1.7", h.OMNI_MUSE_PORT)
        with mock.patch.object(h.Discovery, "_query_controller"):
            self.d._update(omni, {"name": "OMNI", "mode": "controller"})
        self.assertTrue(self.is_target(muse))
        self.assertEqual(self.d._via[muse], omni)
        self.age(muse)
        with mock.patch.object(h.Discovery, "_query_controller"):
            self.d._update(omni, {"name": "OMNI", "mode": "controller"})  # every reply refreshes it
        self.d._expire()
        self.assertTrue(self.is_target(muse))

    def test_target_is_sent_discovery_at_once(self):
        sock = FakeSocket()
        self.d._by_local_ip["10.0.0.250"] = (sock, [])
        with mock.patch.object(h, "local_ip_for", lambda t: "10.0.0.250"):
            self.d._add_target(("10.1.1.8", 4197), via=C1)
        self.assertEqual(sock.sent, [(h.DISCO_REQUEST, ("10.1.1.8", 4197))])
        self.assertIn(("10.1.1.8", 4197), self.d._by_local_ip["10.0.0.250"][1])


# ----------------------------------------------------------------------
# Controller lists
# ----------------------------------------------------------------------


class TestQueryController(Quiet):
    def setUp(self):
        super().setUp()
        self.d = make_discovery()
        self.d.routers.add(C1)
        self.d._add_target = mock.Mock()
        self.d._update_hosted = mock.Mock()

    def test_listed_devices_become_targets_and_hosted_endpoints_devices(self):
        entries = [
            {"ip": "10.1.1.1", "port": 4197, "name": "Amp"},
            {"ip": "192.168.0.5", "realIP": "10.1.1.2", "name": "NATed"},  # realIP wins; no port: 4197
            {"ip": "10.0.0.1", "port": 4197, "name": "Mixer"},             # hosted by the controller
            {"ip": "10.0.0.1", "port": 4197},                              # hosted, no name: left out
        ]
        with mock.patch.object(h, "hcontrol_list", return_value=(entries, True)):
            self.d._query_controller(C1)
        self.assertEqual([c.args[0] for c in self.d._add_target.call_args_list],
                         [("10.1.1.1", 4197), ("10.1.1.2", 4197)])
        self.d._update_hosted.assert_called_once_with(C1, entries[2])

    def test_children_off(self):
        self.d.children = False
        with mock.patch.object(h, "hcontrol_list", return_value=([{"ip": "10.0.0.1", "port": 4197, "name": "M"}], True)):
            self.d._query_controller(C1)
        self.d._update_hosted.assert_not_called()

    def test_plain_is_remembered_and_secure_tried_again_after_a_failure(self):
        calls = []

        def fake(ip, port, secure):
            calls.append(secure)
            if len(calls) == 2:
                raise OSError("timed out")
            return [], secure and len(calls) != 1  # the first: no starttls, plain

        with mock.patch.object(h, "hcontrol_list", side_effect=fake):
            for _ in range(3):
                self.d._query_controller(C1)
        self.assertEqual(calls, [True, False, True])

    def test_failure_is_recorded_and_logged_once(self):
        with mock.patch.object(h, "hcontrol_list", side_effect=OSError("refused")):
            self.d._query_controller(C1)
            self.d._query_controller(C1)
        self.assertIn(C1, self.d._router_failing)
        self.assertEqual(sum("Device list from controller" in m for m in self.logs.output), 1)
        with mock.patch.object(h, "hcontrol_list", return_value=([], True)):
            self.d._query_controller(C1)
        self.assertNotIn(C1, self.d._router_failing)

    def test_no_second_request_while_one_runs(self):
        release, calls = threading.Event(), []

        def slow(*args, **kwargs):
            calls.append(1)
            release.wait(5)
            return [], True

        with mock.patch.object(h, "hcontrol_list", side_effect=slow):
            first = threading.Thread(target=self.d._query_controller, args=(C1,))
            first.start()
            time.sleep(0.05)
            self.d._query_controller(C1)  # returns at once
            release.set()
            first.join()
        self.assertEqual(len(calls), 1)
        self.assertNotIn(C1, self.d._querying)

    def test_a_slow_controller_doesnt_hold_up_the_round(self):
        self.d.routers.add(C2)
        release = threading.Event()
        try:
            with mock.patch.object(h, "CONTROLLER_TIMEOUT_S", 0.3), \
                 mock.patch.object(h, "hcontrol_list", side_effect=lambda *a, **k: (release.wait(5), ([], True))[1]):
                start = time.monotonic()
                self.d._query_controllers()
                waited = time.monotonic() - start
        finally:
            release.set()
        self.assertGreaterEqual(waited, 0.29)
        self.assertLess(waited, 2)

    def test_hosted_endpoint_is_a_child_device(self):
        d = make_discovery()
        d._update_hosted(C1, {"name": "Mixer", "model": "model", "classname": "x", "ip": "1.2.3.4"})
        key = (*C1, "Mixer")
        self.assertEqual(d.devices[key]["ip"], "10.0.0.1")
        self.assertEqual(d.devices[key]["model"], "")  # the "model" placeholder
        self.assertTrue(d.devices[key]["hosted"])
        self.assertEqual(d.devices[key]["via"], C1)


# ----------------------------------------------------------------------
# HControl over TCP: hcontrol_list against fake controllers
# ----------------------------------------------------------------------


class FakeController:
    """An HControl controller on 127.0.0.1: answers starttls (accepting it with
    the test certificate, or refusing it), disco and list."""

    _cert = None

    def __init__(self, starttls="accept", endpoints=(), list_error=None):
        self.starttls, self.endpoints, self.list_error = starttls, list(endpoints), list_error
        self.server = socket.socket()
        self.server.bind(("127.0.0.1", 0))
        self.server.listen(4)
        self.port = self.server.getsockname()[1]
        self.requests = []
        if starttls == "accept":
            self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            self.context.load_cert_chain(self.certificate_file())
        threading.Thread(target=self._accept, daemon=True).start()

    @classmethod
    def certificate_file(cls):
        """TEST_CERTIFICATE_AND_KEY in a file, as load_cert_chain needs one."""
        if cls._cert is None:
            import atexit
            import os
            import tempfile
            with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as f:
                f.write(TEST_CERTIFICATE_AND_KEY)
            cls._cert = f.name
            atexit.register(os.unlink, f.name)
        return cls._cert

    def close(self):
        self.server.close()

    def _accept(self):
        while True:
            try:
                conn, _ = self.server.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn):
        try:
            conn.settimeout(5)
            while True:
                line = h._read_line(conn).strip()
                command = line.partition(b" ")[0].decode()
                self.requests.append(command)
                if command == "starttls":
                    if self.starttls == "accept":
                        conn.sendall(b"@starttls {}\n")
                        conn = self.context.wrap_socket(conn, server_side=True)
                    elif self.starttls == "refuse":
                        conn.sendall(b'@starttls {"error":"unknown command"}\n')
                    else:  # "close"
                        return
                elif command == "disco":
                    conn.sendall(b'@disco {"name":"fake"}\n')
                elif command == "list":
                    reply = {"error": self.list_error} if self.list_error else {"endpoints": self.endpoints}
                    conn.sendall(b"@list " + json.dumps(reply).encode() + b"\n")
        except (OSError, ssl.SSLError):
            pass
        finally:
            conn.close()


class TestHControlList(unittest.TestCase):
    def controller(self, **kwargs):
        c = FakeController(**kwargs)
        self.addCleanup(c.close)
        return c

    def test_secure(self):
        c = self.controller(endpoints=[{"ip": "10.1.1.1"}, "junk"])
        entries, secure = h.hcontrol_list("127.0.0.1", c.port)
        self.assertTrue(secure)
        self.assertEqual(entries, [{"ip": "10.1.1.1"}])
        self.assertEqual(c.requests, ["starttls", "disco", "list"])

    def test_plain_fallback_when_starttls_is_refused(self):
        c = self.controller(starttls="refuse", endpoints=[{"ip": "10.1.1.1"}])
        with self.assertLogs(level="INFO") as logs:
            entries, secure = h.hcontrol_list("127.0.0.1", c.port)
        self.assertFalse(secure)
        self.assertEqual(entries, [{"ip": "10.1.1.1"}])
        self.assertIn("does not support secure HControl", logs.output[0])

    def test_plain_fallback_when_the_connection_closes(self):
        c = self.controller(starttls="close")
        self.assertEqual(h.hcontrol_list("127.0.0.1", c.port), ([], False))

    def test_plain_straight_away(self):
        c = self.controller(starttls="refuse")
        h.hcontrol_list("127.0.0.1", c.port, secure=False)
        self.assertEqual(c.requests, ["disco", "list"])

    def test_refused_list_is_an_error(self):
        c = self.controller(list_error="unsecure traffic not allowed")
        with self.assertRaisesRegex(ConnectionError, "unsecure traffic not allowed"):
            h.hcontrol_list("127.0.0.1", c.port)


# ----------------------------------------------------------------------
# The command line
# ----------------------------------------------------------------------


class TestCommandLine(unittest.TestCase):
    def run_tool(self, *args, script="hcdiscover.py", cwd=ROOT):
        return subprocess.run([sys.executable, str(Path(cwd) / script), *args],
                              capture_output=True, text=True, timeout=30)

    def test_version(self):
        result = self.run_tool("--version")
        self.assertEqual(result.returncode, 0)
        self.assertRegex(result.stdout, r"^hcdiscover\.py \d{4}\.\d+\.\d+")

    def test_option_errors(self):
        for args, message in ((["--target", "10.0.0"], "Invalid --target"),
                              (["--no-local"], "--no-local needs --target"),
                              (["--interval", "0"], "at least 1"),
                              (["--columns", "ip,bogus"], "unknown bogus"),
                              (["--list", "--timestamps"], "not --list")):
            with self.subTest(args=args):
                result = self.run_tool(*args)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn(message, result.stderr)


if __name__ == "__main__":
    unittest.main()
