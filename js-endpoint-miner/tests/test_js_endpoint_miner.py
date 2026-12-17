"""Offline tests: fixture JS strings plus a tiny local HTTP server serving an
HTML page with script tags. Run: python3 -m unittest discover -s tests"""
import http.server
import io
import json
import os
import sys
import threading
import unittest
from contextlib import redirect_stdout

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import js_endpoint_miner as jem  # noqa: E402

# Fake tokens are assembled at runtime so secret scanners don't trip on the repo.
FAKE_GH = "gh" + "p_" + "A" * 36
FAKE_GOOGLE = "AI" + "za" + "B" * 35
FAKE_AWS = "AKIA" + "IOSFODNN7EXAMPLE"
FAKE_JWT = "eyJ" + "hbGciOiJIUzI1NiJ9" + ".eyJ" + "zdWIiOiIxMjM0NTY3ODkwIn0" + ".c2lnbmF0dXJlX2Zha2VfdGVzdA"

APP_JS = f"""
const API = "https://api.target.test/v2";
fetch("/api/v1/users/" + id);
axios.post('/api/v1/admin/reset', data);
const cfg = {{ apiKey: "{FAKE_GOOGLE}" }};
const gh = '{FAKE_GH}';
var aws = "{FAKE_AWS}";
const t = "{FAKE_JWT}";
var logo = "/static/logo.png";
var ns = "http://www.w3.org/2000/svg";
var other = "https://cdn.thirdparty.test/lib.js";
client_secret = "s3cr3tValue_12345678";
//# sourceMappingURL=app.js.map
"""

INDEX_HTML = """<!doctype html><html><head>
<script src="/static/app.js"></script>
<script src="/static/missing.js"></script>
<script>window.__CONF = {graphql: "/graphql"};</script>
</head><body></body></html>"""


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.path == "/":
            body, ctype = INDEX_HTML.encode(), "text/html"
        elif self.path == "/static/app.js":
            body, ctype = APP_JS.encode(), "application/javascript"
        else:
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class MineTests(unittest.TestCase):
    def setUp(self):
        self.r = jem.mine(APP_JS, source="app.js", base="https://x.test/static/app.js")

    def test_paths(self):
        self.assertIn("/api/v1/users/", self.r["paths"])
        self.assertIn("/api/v1/admin/reset", self.r["paths"])
        self.assertNotIn("/static/logo.png", self.r["paths"])  # image noise filtered

    def test_urls_filter_noise(self):
        self.assertIn("https://api.target.test/v2", self.r["urls"])
        self.assertFalse(any("w3.org" in u for u in self.r["urls"]))

    def test_sourcemap_resolved(self):
        self.assertEqual(self.r["sourcemaps"], {"https://x.test/static/app.js.map"})

    def test_secrets(self):
        types = {s["type"]: s["value"] for s in self.r["secrets"]}
        self.assertEqual(types["GitHub token"], FAKE_GH)
        self.assertEqual(types["Google API key"], FAKE_GOOGLE)
        self.assertEqual(types["AWS access key"], FAKE_AWS)
        self.assertEqual(types["JWT"], FAKE_JWT)
        self.assertEqual(types["Generic secret assignment"], "s3cr3tValue_12345678")

    def test_secret_line_numbers(self):
        gh = next(s for s in self.r["secrets"] if s["type"] == "GitHub token")
        self.assertEqual(gh["line"], 6)

    def test_clean_file(self):
        r = jem.mine("function add(a,b){return a+b}")
        self.assertFalse(r["secrets"] or r["paths"] or r["urls"])

    def test_scope(self):
        self.assertTrue(jem.in_scope("https://api.target.test/x", ["target.test"]))
        self.assertFalse(jem.in_scope("https://cdn.thirdparty.test/x", ["target.test"]))
        self.assertFalse(jem.in_scope("https://eviltarget.test/x", ["target.test"]))


class ServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.base = f"http://127.0.0.1:{cls.srv.server_address[1]}"
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def run_cli(self, *argv):
        buf = io.StringIO()
        with redirect_stdout(buf):
            stderr, sys.stderr = sys.stderr, io.StringIO()
            try:
                code = jem.main(list(argv))
            finally:
                sys.stderr = stderr
        return code, buf.getvalue()

    def test_html_page_follows_scripts(self):
        code, out = self.run_cli(self.base + "/", "--json", "-s", "target.test")
        data = json.loads(out.strip())
        self.assertEqual(code, 1)  # secrets found -> exit 1
        self.assertIn(self.base + "/static/app.js", data["files"])
        self.assertIn("/graphql", data["paths"])            # from inline script
        self.assertIn("/api/v1/admin/reset", data["paths"])
        self.assertEqual(data["urls"], ["https://api.target.test/v2"])
        self.assertIn(self.base + "/static/app.js.map", data["sourcemaps"])

    def test_paths_only(self):
        code, out = self.run_cli(self.base + "/static/app.js", "--paths-only", "-s", "target.test")
        lines = out.split()
        self.assertIn("/api/v1/users/", lines)
        self.assertNotIn("https://cdn.thirdparty.test/lib.js", lines)

    def test_local_file_no_secrets(self):
        import tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False) as fh:
            fh.write('fetch("/api/health")')
        try:
            code, out = self.run_cli(fh.name, "--no-color")
        finally:
            os.unlink(fh.name)
        self.assertEqual(code, 0)
        self.assertIn("/api/health", out)


if __name__ == "__main__":
    unittest.main()
