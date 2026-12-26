import contextlib
import io
import json
import os
import sys
import tempfile
import threading
import unittest
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import cookie_lint as cl

SITE = "https://app.example.com/"


def check(text, origin=SITE, now=None):
    return cl.lint(cl.parse_cookie(text), origin, now)


def severity(findings, fragment):
    return next((s for s, m in findings if fragment in m), None)


class ParseTests(unittest.TestCase):
    def test_attributes(self):
        c = cl.parse_cookie("sid=a=b; Path=/; HTTPONLY; SameSite=Lax; samesite=None")
        self.assertEqual((c["name"], c["value"]), ("sid", "a=b"))
        self.assertIn("httponly", c["attrs"])
        self.assertEqual(c["attrs"]["samesite"], "None")

    def test_max_age_beats_expires(self):
        attrs = {"max-age": "86400", "expires": "Thu, 01 Jan 1970 00:00:00 GMT"}
        self.assertEqual(cl.lifetime_days(attrs), 1)

    def test_expires(self):
        now = datetime(2026, 1, 1, tzinfo=timezone.utc)
        self.assertEqual(cl.lifetime_days({"expires": "Sun, 11 Jan 2026 00:00:00 GMT"}, now), 10)
        self.assertIsNone(cl.lifetime_days({"expires": "garbage"}, now))

    def test_header_dumps(self):
        text = "HTTP/2 200\r\nset-cookie: a=1; Secure\r\n< Set-Cookie: b=2\r\nX-Note: set-cookie: c=3\r\n"
        self.assertEqual(cl.from_headers(text), ["a=1; Secure", "b=2"])

    def test_session_names(self):
        for name in ("PHPSESSID", "JSESSIONID", "connect.sid", "sid", "access_token", "remember_me"):
            self.assertTrue(cl.is_session({"name": name, "value": "x"}), name)
        for name in ("theme", "csrf_token", "XSRF-TOKEN", "inside", "sidebar"):
            self.assertFalse(cl.is_session({"name": name, "value": "x"}), name)
        self.assertTrue(cl.is_session({"name": "u", "value": "eyJhbGciOi"}))


class LintTests(unittest.TestCase):
    def test_bare_session_cookie(self):
        found = check("sid=x")
        self.assertEqual(severity(found, "no Secure"), "HIGH")
        self.assertEqual(severity(found, "no HttpOnly"), "MEDIUM")
        self.assertEqual(severity(found, "no SameSite"), "LOW")

    def test_good_cookie_is_clean(self):
        self.assertEqual(check("__Host-sid=x; Secure; HttpOnly; Path=/; SameSite=Lax"), [])

    def test_ordinary_cookie_is_low(self):
        self.assertEqual(severity(check("theme=dark"), "no Secure"), "LOW")

    def test_csrf_cookie_not_flagged_for_httponly(self):
        self.assertEqual(severity(check("XSRF-TOKEN=x; Secure"), "normal for a CSRF"), "INFO")

    def test_prefix_rules(self):
        self.assertTrue(severity(check("__Secure-a=1"), "__Secure- prefix"))
        for bad in ("Path=/", "Secure; Path=/x", "Secure", "Secure; Path=/; Domain=example.com"):
            self.assertTrue(severity(check("__Host-a=1; " + bad), "__Host- prefix"), bad)

    def test_samesite_none(self):
        self.assertTrue(severity(check("sid=x; SameSite=None"), "Chrome rejects"))
        found = check("sid=x; SameSite=None; Secure")
        self.assertIsNone(severity(found, "Chrome rejects"))
        self.assertEqual(severity(found, "cross-site"), "MEDIUM")

    def test_domain(self):
        self.assertTrue(severity(check("sid=x; Domain=.example.com"), "every subdomain"))
        self.assertIsNone(severity(check("sid=x; Domain=.example.com"), "does not cover"))
        self.assertTrue(severity(check("a=x; Domain=ample.com"), "does not cover"))

    def test_deletion_and_lifetime(self):
        self.assertEqual(len(check("sid=; Max-Age=0")), 1)
        self.assertTrue(severity(check("sid=x; Max-Age=31536000"), "365 days"))


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.paths.append(self.path)
        if self.path == "/login":
            self.send_response(302)
            self.send_header("Set-Cookie", "sid=topsecret; Path=/")
            self.send_header("Location", "/home")
        elif self.path == "/away":
            self.send_response(302)
            self.send_header("Location", f"http://localhost:{self.server.server_port}/home")
        else:
            self.send_response(403)
            self.send_header("Set-Cookie", "theme=dark")
            self.send_header("Set-Cookie", "lang=en")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *args):
        pass


class LiveTests(unittest.TestCase):
    def setUp(self):
        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.server.paths = []
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.server.server_port}"

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cl.main(list(args))
        return code, out.getvalue(), err.getvalue()

    def test_redirect_hops_and_error_pages(self):
        names = [c.split("=")[0] for _, c in cl.fetch(self.base + "/login")]
        self.assertEqual(names, ["sid", "theme", "lang"])

    def test_other_host_not_followed(self):
        self.assertEqual(cl.fetch(self.base + "/away"), [])
        self.assertEqual(self.server.paths, ["/away"])

    def test_cli_json_hides_values(self):
        code, out, _ = self.run_cli("--json", self.base + "/login")
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out.splitlines()[0])["cookie"], "sid")
        self.assertNotIn("topsecret", out)

    def test_cli_headers_file(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "h.txt")
            with open(path, "w") as handle:
                handle.write("Set-Cookie: __Host-sid=x; Secure; HttpOnly; Path=/; SameSite=Lax\n")
            code, out, _ = self.run_cli("-f", path)
        self.assertEqual(code, 0)
        self.assertIn("nothing to report", out)
        self.assertEqual(self.server.paths, [])

    def test_cli_unreachable(self):
        code, _, err = self.run_cli("--timeout", "2", "http://127.0.0.1:1/")
        self.assertEqual(code, 2)
        self.assertIn("[!]", err)


if __name__ == "__main__":
    unittest.main()
