"""Spins up a tiny local server with intentionally broken CORS rules and checks
that cors_probe flags them. Run: python3 -m unittest discover -s tests"""
import http.server
import os
import sys
import threading
import types
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import cors_probe  # noqa: E402


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        origin = self.headers.get("Origin", "")
        self.send_response(200)
        if self.path == "/reflect":            # reflects anything + creds
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
        elif self.path == "/null":             # trusts null only
            if origin == "null":
                self.send_header("Access-Control-Allow-Origin", "null")
        elif self.path == "/wildcard":
            self.send_header("Access-Control-Allow-Origin", "*")
        # /safe sends nothing
        self.end_headers()
        self.wfile.write(b"ok")


class CorsProbeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        cls.base = f"http://127.0.0.1:{cls.srv.server_port}"
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.args = types.SimpleNamespace(attacker="evil.example", timeout=3,
                                         insecure=False, method="GET")

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def scan(self, path):
        return cors_probe.scan_url(self.base + path, self.args)

    def test_reflect_is_high(self):
        sevs = {f["severity"] for f in self.scan("/reflect")}
        self.assertIn("HIGH", sevs)

    def test_null_origin(self):
        f = self.scan("/null")
        self.assertEqual([x["test"] for x in f], ["null origin"])
        self.assertEqual(f[0]["severity"], "MEDIUM")

    def test_wildcard_reported_once(self):
        f = self.scan("/wildcard")
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0]["severity"], "INFO")

    def test_safe_endpoint_clean(self):
        self.assertEqual(self.scan("/safe"), [])

    def test_unreachable_host(self):
        f = cors_probe.scan_url("http://127.0.0.1:1/", self.args)
        self.assertEqual(f[0]["severity"], "ERROR")


if __name__ == "__main__":
    unittest.main()
