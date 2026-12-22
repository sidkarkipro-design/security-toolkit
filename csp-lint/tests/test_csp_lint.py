import io
import json
import os
import sys
import threading
import unittest
from contextlib import redirect_stdout
from http.server import BaseHTTPRequestHandler, HTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import csp_lint as cl  # noqa: E402

GOOD = ("default-src 'self'; script-src 'nonce-abc'; object-src 'none'; base-uri 'none'; "
        "form-action 'self'; frame-ancestors 'none'; report-to csp")
CSP = "Content-Security-Policy"


class Handler(BaseHTTPRequestHandler):
    pages = {
        "/weak": (200, [(CSP, "script-src 'unsafe-inline'")], ""),
        "/none": (200, [], "hello"),
        "/observe": (200, [(CSP + "-Report-Only", "script-src *")], ""),
        "/meta": (200, [], f'<meta http-equiv="{CSP}" content="default-src \'self\'; '
                           'frame-ancestors \'none\'">'),
        "/two": (200, [(CSP, "default-src 'self', script-src 'none'")], ""),
        "/denied": (403, [(CSP, GOOD)], ""),
    }

    def do_GET(self):
        status, headers, body = self.pages[self.path]
        self.send_response(status)
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body.encode())

    def log_message(self, *args):
        pass


def pairs(policy, source="header"):
    return {(s, d) for s, d, _ in cl.lint(policy, source)}


class LintTests(unittest.TestCase):
    def test_good_policy_is_clean(self):
        self.assertEqual(cl.lint(GOOD), [])

    def test_first_duplicate_wins(self):
        self.assertEqual(cl.parse_policy("IMG-SRC a; img-src b"), {"img-src": ["a"]})

    def test_unsafe_inline(self):
        self.assertIn(("HIGH", "script-src"), pairs("script-src 'unsafe-inline'"))

    def test_nonce_neutralises_unsafe_inline(self):
        found = pairs("script-src 'nonce-x' 'unsafe-inline'")
        self.assertNotIn(("HIGH", "script-src"), found)
        self.assertIn(("MEDIUM", "base-uri"), found)

    def test_strict_dynamic_ignores_hosts(self):
        self.assertNotIn(("HIGH", "script-src"),
                         pairs("script-src 'nonce-x' 'strict-dynamic' https:"))

    def test_default_src_fallback(self):
        self.assertIn(("HIGH", "script-src"), pairs("default-src *"))
        self.assertNotIn(("MEDIUM", "object-src"), pairs("default-src 'self'"))

    def test_missing_script_rules(self):
        self.assertIn(("HIGH", "script-src"), pairs("img-src 'self'"))

    def test_meta_ignored_directives(self):
        self.assertIn(("MEDIUM", "frame-ancestors"), pairs(GOOD, "meta"))


class LiveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = HTTPServer(("127.0.0.1", 0), Handler)
        cls.base = f"http://127.0.0.1:{cls.srv.server_port}"
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def run_cli(self, *args):
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = cl.main(list(args))
        return code, buf.getvalue()

    def test_weak_header_exit_code_and_json(self):
        code, out = self.run_cli("--json", self.base + "/weak")
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out)["policies"][0]["findings"][0]["severity"], "HIGH")

    def test_no_policy(self):
        self.assertEqual(cl.check_url(self.base + "/none")["notes"], ["no enforced CSP"])

    def test_report_only_is_not_enforced(self):
        code, out = self.run_cli(self.base + "/observe")
        self.assertEqual(code, 0)
        self.assertIn("report-only blocks nothing", out)

    def test_meta_policy(self):
        self.assertEqual(cl.check_url(self.base + "/meta")["policies"][0]["source"], "meta")

    def test_comma_separated_policies(self):
        self.assertEqual(len(cl.check_url(self.base + "/two")["policies"]), 2)

    def test_error_page_is_still_checked(self):
        r = cl.check_url(self.base + "/denied")
        self.assertEqual((r["status"], r["policies"][0]["findings"]), (403, []))

    def test_connection_error_is_reported(self):
        self.assertIn("error", cl.check_url("http://127.0.0.1:1/", timeout=2))


if __name__ == "__main__":
    unittest.main()
