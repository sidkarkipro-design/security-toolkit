import io
import json
import os
import sys
import threading
import unittest
from contextlib import redirect_stdout
from http.server import BaseHTTPRequestHandler, HTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import openapi_recon as oar  # noqa: E402

FIX = os.path.join(HERE, "fixtures")


def load(name):
    with open(os.path.join(FIX, name)) as f:
        return json.load(f)


def by_key(ops):
    return {(o.method, o.path): o for o in ops}


class TestAnalyzeOpenAPI3(unittest.TestCase):
    def setUp(self):
        self.ops = by_key(oar.analyze(load("petstore3.json")))

    def test_operation_count(self):
        self.assertEqual(len(self.ops), 7)

    def test_global_vs_override_security(self):
        self.assertTrue(self.ops[("GET", "/health")].public)
        self.assertEqual(self.ops[("GET", "/users/{userId}")].auth, ["bearerAuth"])
        # [{}] alternative means auth is optional -> treated as public
        self.assertTrue(self.ops[("POST", "/fetch")].public)

    def test_shared_ref_param_and_idor(self):
        p = self.ops[("GET", "/users/{userId}")].params[0]
        self.assertEqual((p.name, p.location, p.required), ("userId", "path", True))
        self.assertIn("IDOR", p.hints)

    def test_request_body_allof_and_nested(self):
        names = {p.name: p.hints for p in self.ops[("PATCH", "/users/{userId}")].params}
        self.assertIn("email", names)
        self.assertIn("MASS-ASSIGN", names["role"])
        self.assertIn("SSRF", names["profile.avatarUrl"])

    def test_hints(self):
        self.assertIn("SSRF", self.ops[("POST", "/fetch")].params[0].hints)
        self.assertIn("REDIRECT", self.ops[("GET", "/login")].params[0].hints)
        self.assertIn("INJECTION", self.ops[("GET", "/search")].params[0].hints)

    def test_path_flags_and_deprecated(self):
        self.assertIn("sensitive path", self.ops[("GET", "/admin/export")].flags)
        self.assertIn("bulk data / file handling", self.ops[("GET", "/admin/export")].flags)
        self.assertTrue(any("deprecated" in f for f in self.ops[("GET", "/search")].flags))

    def test_server_variables(self):
        self.assertEqual(oar.base_urls(load("petstore3.json")), ["http://127.0.0.1:8080/api"])


class TestAnalyzeSwagger2(unittest.TestCase):
    def test_swagger2(self):
        spec = load("swagger2.json")
        ops = by_key(oar.analyze(spec))
        self.assertTrue(ops[("GET", "/files/download")].public)
        self.assertIn("PATH", ops[("GET", "/files/download")].params[0].hints)
        body = {p.name: p.hints for p in ops[("POST", "/orders")].params}
        self.assertIn("IDOR", body["orderId"])
        self.assertIn("MASS-ASSIGN", body["isAdmin"])
        self.assertEqual(oar.base_urls(spec), ["https://legacy.example.com/v1"])

    def test_rejects_non_spec(self):
        with self.assertRaises(ValueError):
            oar.parse_spec(b'{"hello": 1}')


class Handler(BaseHTTPRequestHandler):
    spec = b""

    def do_GET(self):
        routes = {
            "/v3/api-docs": (200, Handler.spec),
            "/api/health": (200, b'{"ok":true}'),
            "/api/users/1": (200, b'{"id":1,"email":"a@b.c"}'),  # auth bypass
            "/api/admin/export": (401, b"unauthorized"),
            "/api/login": (302, b""),
        }
        code, body = routes.get(self.path.split("?")[0], (404, b"nope"))
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


class TestNetwork(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = HTTPServer(("127.0.0.1", 0), Handler)
        cls.port = cls.srv.server_address[1]
        spec = load("petstore3.json")
        spec["servers"][0]["variables"]["port"]["default"] = str(cls.port)
        Handler.spec = json.dumps(spec).encode()
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.port}"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def test_discover(self):
        url, spec = oar.discover(self.base, 3, oar.make_ctx(False))
        self.assertEqual(url, self.base + "/v3/api-docs")
        self.assertEqual(spec["info"]["title"], "Shop API")

    def test_probe_via_cli(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = oar.main([self.base, "--discover", "--probe", "--json", "--delay", "0"])
        self.assertEqual(rc, 0)
        rows = {(r["method"], r["path"]): r for r in map(json.loads, buf.getvalue().splitlines())}
        user = rows[("GET", "/users/{userId}")]
        self.assertEqual(user["probe"]["status"], 200)
        self.assertFalse(user["public"])
        # declared auth but answered 200 -> ranked highest
        self.assertEqual(max(rows.values(), key=lambda r: r["score"])["path"], "/users/{userId}")
        self.assertEqual(rows[("GET", "/admin/export")]["probe"]["status"], 401)
        self.assertIn("skipped", rows[("GET", "/search")]["probe"])
        self.assertEqual(rows[("POST", "/fetch")]["probe"], {})  # never sends non-GET

    def test_paths_output(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            oar.main([os.path.join(FIX, "swagger2.json"), "--paths"])
        self.assertEqual(buf.getvalue().split(),
                         ["https://legacy.example.com/v1/files/download",
                          "https://legacy.example.com/v1/orders"])


if __name__ == "__main__":
    unittest.main()
