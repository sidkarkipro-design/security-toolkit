"""Runs a tiny fake DNS server (UDP) and a local HTTP server so takeover_check
can be tested fully offline. Run: python3 -m unittest discover -s tests"""
import http.server
import os
import socket
import socketserver
import struct
import sys
import threading
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import takeover_check as tc  # noqa: E402

# name -> list of CNAME hops; final hop resolves to IP unless in NX set
ZONE = {
    "docs.target.test": ["target-docs.github.io"],
    "blog.target.test": ["claimed.github.io"],
    "app.target.test": ["old-app.azurewebsites.net"],
    "cdn.target.test": ["gone.example-dead.test"],
    "shop.target.test": ["target.myshopify.com"],
    "www.target.test": [],
    "multi.target.test": ["hop1.target.test", "files.s3.amazonaws.com"],
}
NX = {"old-app.azurewebsites.net", "gone.example-dead.test", "nope.target.test"}
SERVFAIL = {"broken.target.test"}


def enc(name):
    return b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"


class FakeDNS(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        qid = struct.unpack(">H", data[:2])[0]
        name, off = tc._read_name(data, 12)
        question = data[12:off + 4]
        answers, rcode = [], 0
        if name in SERVFAIL:
            rcode = 2
        elif name in NX:
            rcode = 3
        else:
            owner_ptr = b"\xc0\x0c"            # compression pointer to the question name
            owner = owner_ptr
            hops = ZONE.get(name)
            if hops is None:
                rcode = 3
            else:
                for target in hops:
                    rdata = enc(target)
                    answers.append(owner + struct.pack(">HHIH", 5, 1, 60, len(rdata)) + rdata)
                    owner = rdata
                if hops and hops[-1] in NX:
                    rcode = 3
                else:
                    answers.append(owner + struct.pack(">HHIH", 1, 1, 60, 4) + socket.inet_aton("127.0.0.1"))
        hdr = struct.pack(">HHHHHH", qid, 0x8180 | rcode, 1, len(answers), 0, 0)
        sock.sendto(hdr + question + b"".join(answers), self.client_address)


BODIES = {
    "docs.target.test": (404, "<h1>404</h1><p>There isn't a GitHub Pages site here.</p>"),
    "blog.target.test": (200, "<h1>My blog</h1>"),
    "shop.target.test": (404, "Sorry, this shop is currently unavailable."),
    "multi.target.test": (404, "<Error><Code>NoSuchBucket</Code></Error>"),
}


class FakeHTTP(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        status, body = BODIES.get(self.headers.get("X-Test-Host", ""), (200, "ok"))
        self.send_response(status)
        self.end_headers()
        self.wfile.write(body.encode())


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dns = socketserver.ThreadingUDPServer(("127.0.0.1", 0), FakeDNS)
        cls.http = http.server.ThreadingHTTPServer(("127.0.0.1", 0), FakeHTTP)
        for srv in (cls.dns, cls.http):
            threading.Thread(target=srv.serve_forever, daemon=True).start()
        cls.dport = cls.dns.server_address[1]
        hport = cls.http.server_address[1]

        def fetch(host, timeout):
            import urllib.request
            req = urllib.request.Request(f"http://127.0.0.1:{hport}/", headers={"X-Test-Host": host})
            try:
                r = urllib.request.urlopen(req, timeout=timeout)
                return r.status, r.read().decode()
            except urllib.error.HTTPError as e:
                return e.code, e.read().decode()
        cls.fetch = staticmethod(fetch)

    @classmethod
    def tearDownClass(cls):
        cls.dns.shutdown()
        cls.http.shutdown()
        cls.dns.server_close()
        cls.http.server_close()

    def check(self, host):
        return tc.check_host(host, "127.0.0.1", self.dport, 2, 2, fetch=self.fetch)


class TestDNS(Base):
    def test_chain_and_compression(self):
        rcode, chain, ips = tc.resolve_chain("multi.target.test", "127.0.0.1", self.dport)
        self.assertEqual(rcode, "NOERROR")
        self.assertEqual(chain, ["hop1.target.test", "files.s3.amazonaws.com"])
        self.assertEqual(ips, ["127.0.0.1"])

    def test_dangling_cname_visible_on_nxdomain(self):
        rcode, chain, _ = tc.resolve_chain("app.target.test", "127.0.0.1", self.dport)
        self.assertEqual(rcode, "NXDOMAIN")
        self.assertEqual(chain, ["old-app.azurewebsites.net"])

    def test_build_query_roundtrip(self):
        q = tc.build_query("a.b.test", 1, 0x1234)
        self.assertEqual(tc._read_name(q, 12)[0], "a.b.test")


class TestClassify(Base):
    def test_github_pages_fingerprint(self):
        r = self.check("docs.target.test")
        self.assertEqual((r["severity"], r["service"]), ("HIGH", "GitHub Pages"))

    def test_claimed_github_pages_is_info(self):
        self.assertEqual(self.check("blog.target.test")["severity"], "INFO")

    def test_azure_nxdomain(self):
        r = self.check("app.target.test")
        self.assertEqual((r["severity"], r["service"]), ("HIGH", "Azure"))

    def test_generic_dangling(self):
        r = self.check("cdn.target.test")
        self.assertEqual(r["severity"], "MEDIUM")
        self.assertIn("registrable", r["reason"])

    def test_edge_service_is_medium(self):
        r = self.check("shop.target.test")
        self.assertEqual((r["severity"], r["service"]), ("MEDIUM", "Shopify"))

    def test_s3_through_multi_hop(self):
        self.assertEqual(self.check("multi.target.test")["severity"], "HIGH")

    def test_plain_host_ok(self):
        self.assertEqual(self.check("www.target.test")["severity"], "OK")

    def test_nxdomain_without_cname_ok(self):
        self.assertEqual(self.check("nope.target.test")["severity"], "OK")

    def test_servfail_flagged_low(self):
        self.assertEqual(self.check("broken.target.test")["severity"], "LOW")


class TestCLI(Base):
    def test_url_inputs_are_cleaned(self):
        class A:
            host = ["https://Docs.target.test/path", "docs.target.test:443"]
            list = None
        self.assertEqual(tc.read_targets(A), ["docs.target.test"])

    def test_fetch_body_against_local_server(self):
        port = self.http.server_address[1]
        status, body = tc.fetch_body(f"http://127.0.0.1:{port}/", 2)
        self.assertEqual((status, body), (200, "ok"))

    def test_main_exit_code(self):
        # no HTTP needed for the Azure NXDOMAIN case -> HIGH -> exit 1
        rc = tc.main(["app.target.test", "www.target.test", "-r", "127.0.0.1",
                      "--resolver-port", str(self.dport), "--no-color"])
        self.assertEqual(rc, 1)


if __name__ == "__main__":
    unittest.main()
