"""Tests for hcdiscover_proxy.py: no network needed (127.0.0.1 only).

Run from the repository folder:  python3 -m unittest discover -s tests
"""

import argparse
import json
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import hcdiscover as h  # noqa: E402
import hcdiscover_proxy as hp  # noqa: E402

ME = "10.0.0.250"  # this computer, as the fake discovery reports it


class FakeDiscovery:
    def __init__(self, rows=()):
        self.rows = list(rows)

    def snapshot(self):
        return list(enumerate(self.rows, 1))

    def local_addresses(self):
        return {ME, "127.0.0.1"}


class FakeSocket:
    def __init__(self, address="0.0.0.0"):
        self.address, self.sent = address, []

    def sendto(self, data, target):
        self.sent.append((data, target))

    def getsockname(self):
        return (self.address, 4197)


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


_certificate = None


def certificate():
    """One self-signed certificate for the tests (making one takes a moment)."""
    global _certificate
    if _certificate is None:
        _certificate = hp.self_signed_certificate("hcdiscover-test")
    return _certificate


class TestCertificate(unittest.TestCase):
    def test_der_lengths(self):
        self.assertEqual(hp._der(0x04, b"x" * 5)[:2], b"\x04\x05")
        self.assertEqual(hp._der(0x04, b"x" * 200)[:3], b"\x04\x81\xc8")
        self.assertEqual(hp._der(0x04, b"x" * 300)[:4], b"\x04\x82\x01\x2c")
        self.assertEqual(hp._der_int(128), b"\x02\x02\x00\x80")  # kept positive
        self.assertEqual(hp._der_oid("1.2.840.113549.1.1.11").hex(), "06092a864886f70d01010b")

    def test_primes(self):
        self.assertTrue(all(hp._probably_prime(p) for p in (7919, 2 ** 127 - 1)))
        self.assertFalse(any(hp._probably_prime(n) for n in (7917, 561, 2 ** 128 + 1)))  # 561: Carmichael

    def test_certificate_loads_and_its_signature_verifies(self):
        cert, key = certificate()
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "both.pem"
            path.write_text(cert + key)
            server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server.load_cert_chain(str(path))  # fails if the key doesn't match
        # Trusting the certificate itself: the handshake checks its signature.
        client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        client.check_hostname = False
        client.load_verify_locations(cadata=cert)
        a, b = socket.socketpair()
        with a, b:
            import threading
            accepted = []
            t = threading.Thread(target=lambda: accepted.append(server.wrap_socket(b, server_side=True)))
            t.start()
            with client.wrap_socket(a) as tls:
                self.assertEqual(dict(x[0] for x in tls.getpeercert()["subject"])["commonName"], "hcdiscover-test")
            t.join(5)
            for s in accepted:
                s.close()


class TestProxyCertificateFiles(unittest.TestCase):
    def test_first_pem_and_key_in_the_folder(self):
        with tempfile.TemporaryDirectory() as folder:
            self.assertEqual(hp.proxy_certificate(folder), (None, None))
            for name in ("b.pem", "a.pem", "z.key", "c.key"):
                (Path(folder) / name).write_text("")
            self.assertEqual(hp.proxy_certificate(folder), (str(Path(folder) / "a.pem"), str(Path(folder) / "c.key")))
            for name in ("z.key", "c.key"):
                (Path(folder) / name).unlink()
            self.assertEqual(hp.proxy_certificate(folder), (str(Path(folder) / "a.pem"), None))

    def start_with(self, files):
        """Start a proxy with the given {name: text} files as its certificate (and key)."""
        with tempfile.TemporaryDirectory() as folder:
            paths = {}
            for name, text in files.items():
                paths[name] = Path(folder) / name
                paths[name].write_text(text)
            names = list(paths)
            proxy = hp.Proxy(["127.0.0.1"], free_port(), "t", str(paths[names[0]]),
                             str(paths[names[1]]) if len(names) > 1 else None)
            try:
                proxy.start()
            finally:
                proxy.stop()
            return proxy

    def test_certificate_without_its_key(self):
        cert, _ = certificate()
        with self.assertRaisesRegex(RuntimeError, "has no private key"):
            self.start_with({"cert.pem": cert})

    def test_certificate_with_a_key_file(self):
        cert, key = certificate()
        proxy = self.start_with({"cert.pem": cert, "cert.key": key})
        self.assertEqual(proxy.certificate, f"certificate {proxy.cert_file}")

    def test_missing_file(self):
        proxy = hp.Proxy(["127.0.0.1"], free_port(), "t", "/nonexistent/x.pem")
        with self.assertRaisesRegex(RuntimeError, "Cannot use certificate /nonexistent/x.pem"):
            proxy.start()

    @unittest.skipUnless(shutil.which("openssl"), "needs the openssl command")
    def test_encrypted_key_is_refused_without_a_prompt(self):
        _, key = certificate()
        with tempfile.TemporaryDirectory() as folder:
            plain, encrypted = Path(folder) / "plain.key", Path(folder) / "enc.key"
            plain.write_text(key)
            subprocess.run(["openssl", "pkey", "-in", str(plain), "-out", str(encrypted), "-aes256",
                            "-passout", "pass:secret"], check=True, capture_output=True, stdin=subprocess.DEVNULL)
            cert_file = Path(folder) / "cert.pem"
            cert_file.write_text(certificate()[0])
            proxy = hp.Proxy(["127.0.0.1"], free_port(), "t", str(cert_file), str(encrypted))
            with self.assertRaisesRegex(RuntimeError, "encrypted"):
                proxy.start()


class TestAnswer(unittest.TestCase):
    """Answering UDP disco requests."""

    def setUp(self):
        self.proxy = hp.Proxy(name="hcdiscover-test")
        self.proxy.port = 4197
        self.proxy.discovery = FakeDiscovery()
        self.sock = FakeSocket()
        patcher = mock.patch.object(hp, "local_ip_for", lambda target: ME)
        patcher.start()
        self.addCleanup(patcher.stop)

    def answer(self, data, addr):
        body = data.decode().partition(" ")[2]
        self.proxy.answer(data, json.loads(body) if body.strip() else {}, addr, self.sock)
        return self.sock.sent

    def test_own_request_is_ignored(self):
        self.assertEqual(self.answer(h.DISCO_REQUEST, ME), [])

    def test_same_request_from_another_computer_is_answered(self):  # AVX Manager sends it
        with self.assertLogs(level="INFO"):
            sent = self.answer(h.DISCO_REQUEST, "10.0.0.10")
        self.assertEqual(len(sent), 1)
        data, target = sent[0]
        self.assertEqual(target, ("10.0.0.10", 4197))
        info = json.loads(data.decode().partition(" ")[2])
        self.assertEqual((info["ip"], info["port"], info["mode"], info["name"]), (ME, 4197, "router", "hcdiscover-test"))
        self.assertRegex(info["version"], r"^\d{4}\.\d+\.\d+$")

    def test_another_tool_here_is_answered(self):
        with self.assertLogs(level="INFO"):
            sent = self.answer(b'disco {"params":["name"]}\n', ME)
        self.assertEqual(len(sent), 1)

    def test_reply_goes_to_the_replyport(self):
        with self.assertLogs(level="INFO"):
            sent = self.answer(b'disco {"replyport":50123}\n', "10.0.0.10")
        self.assertEqual(sent[0][1], ("10.0.0.10", 50123))

    def test_not_on_an_address_not_served(self):
        self.proxy.addresses = ["10.9.9.9"]
        self.assertEqual(self.answer(h.DISCO_REQUEST, "10.0.0.10"), [])


class TestList(unittest.TestCase):
    def setUp(self):
        self.proxy = hp.Proxy(name="t")
        self.proxy.port = 4197
        self.proxy.discovery = FakeDiscovery([
            {"ip": "10.1.1.1", "port": 4197, "name": "Amp", "via": ("10.0.0.1", 4197)},
            {"ip": "10.0.0.1", "port": 4197, "name": "Mixer", "hosted": True, "via": ("10.0.0.1", 4197)},
            {"ip": ME, "port": 4197, "name": "this proxy, listed by a controller"},
            {"ip": ME, "port": 54197, "name": "another tool here, on another port"},
        ])

    def test_endpoints(self):
        entries = self.proxy.endpoints()
        self.assertEqual([e["name"] for e in entries], ["Amp", "another tool here, on another port"])
        self.assertEqual(entries[0], {"ip": "10.1.1.1", "realIP": "10.1.1.1", "port": 4197, "name": "Amp"})

    def test_is_self(self):
        self.assertTrue(self.proxy.is_self((ME, 4197)))
        self.assertFalse(self.proxy.is_self((ME, 54197)))
        self.assertFalse(self.proxy.is_self(("10.1.1.1", 4197)))
        self.proxy.port = None  # not started
        self.assertFalse(self.proxy.is_self((ME, 4197)))

    def reply(self, line, secure=False):
        with self.assertLogs(level="INFO") if b"list" in line else _nothing():
            data = self.proxy._reply(line, secure, ME, "10.0.0.10")
        command, _, body = data.decode().strip().partition(" ")
        return command, json.loads(body)

    def test_requests(self):
        self.assertEqual(self.reply(b"disco {}\n")[1]["mode"], "router")
        self.assertEqual(len(self.reply(b'list {"command":"discovered"}\n')[1]["endpoints"]), 2)
        self.assertEqual(self.reply(b"bogus {}\n"), ("@bogus", {"error": "unsupported command"}))
        self.assertEqual(self.reply(b"disco {\n"), ("@disco", {"error": "invalid JSON"}))
        self.assertIn("error", self.reply(b"starttls {}\n")[1])
        self.assertIsNone(self.proxy._reply(b"\n", False, ME, "x"))

    def test_tls_only(self):
        self.proxy.tls_only = True
        self.assertEqual(self.reply(b"disco {}\n")[1], {"error": "unsecure traffic not allowed"})
        self.assertEqual(self.reply(b"disco {}\n", secure=True)[1]["mode"], "router")


class _nothing:
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class TestOverTCP(unittest.TestCase):
    """The proxy as hcdiscover sees a controller: hcontrol_list against it."""

    def start(self, **kwargs):
        cert, key = certificate()
        folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, folder)
        (Path(folder) / "c.pem").write_text(cert + key)
        proxy = hp.Proxy(["127.0.0.1"], free_port(), "t", str(Path(folder) / "c.pem"), **kwargs)
        proxy.discovery = FakeDiscovery([{"ip": "10.1.1.1", "port": 4197, "name": "Amp"}])
        with self.assertLogs(level="INFO"):
            proxy.start()
        self.addCleanup(proxy.stop)
        return proxy

    def test_secure_and_plain(self):
        proxy = self.start()
        for secure in (True, False):
            with self.subTest(secure=secure), self.assertLogs(level="INFO"):
                entries, used = h.hcontrol_list("127.0.0.1", proxy.port, secure=secure)
                self.assertEqual(used, secure)
                self.assertEqual([e["name"] for e in entries], ["Amp"])

    def test_tls_only_refuses_plain(self):
        proxy = self.start(tls_only=True)
        with self.assertRaisesRegex(ConnectionError, "unsecure traffic not allowed"):
            h.hcontrol_list("127.0.0.1", proxy.port, secure=False)

    def test_udp_on_its_own_port(self):
        proxy = self.start()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.bind(("127.0.0.1", 0))
            client.settimeout(5)
            request = ('disco {"replyport":%d}\n' % client.getsockname()[1]).encode()
            with mock.patch.object(hp, "local_ip_for", lambda target: "127.0.0.1"), self.assertLogs(level="INFO"):
                client.sendto(request, ("127.0.0.1", proxy.port))
                data, _ = client.recvfrom(65535)
        self.assertEqual(json.loads(data.decode().partition(" ")[2])["port"], proxy.port)


class TestFromArgs(unittest.TestCase):
    class Parser:
        def error(self, message):
            raise SystemExit(message)

    def from_args(self, **kwargs):
        args = dict(proxy=None, proxy_port=None, proxy_name=None, proxy_cert=None, proxy_key=None,
                    proxy_tls_only=False, list=False)
        args.update(kwargs)
        return hp.from_args(self.Parser(), argparse.Namespace(**args))

    def test_no_proxy(self):
        self.assertIsNone(self.from_args())

    def test_errors(self):
        for kwargs, message in ((dict(proxy_name="x"), "--proxy-name needs --proxy"),
                                (dict(proxy="", list=True), "not with --list"),
                                (dict(proxy="", proxy_key="k"), "--proxy-key needs --proxy-cert"),
                                (dict(proxy="", proxy_port=70000), "1-65535"),
                                (dict(proxy="10.0.0.1,bad"), "'bad' is not an IPv4 address")):
            with self.subTest(**kwargs), self.assertRaisesRegex(SystemExit, message):
                self.from_args(**kwargs)

    def test_proxy(self):
        proxy = self.from_args(proxy="10.0.0.1, 10.0.0.2", proxy_port=5000, proxy_name="n",
                               proxy_cert="c.pem", proxy_tls_only=True)
        self.assertEqual((proxy.addresses, proxy.requested_port, proxy.name, proxy.cert_file, proxy.tls_only),
                         (["10.0.0.1", "10.0.0.2"], 5000, "n", "c.pem", True))


if __name__ == "__main__":
    unittest.main()
