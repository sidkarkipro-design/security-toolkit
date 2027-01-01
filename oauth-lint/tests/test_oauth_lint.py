import base64
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from urllib.parse import urlencode

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import oauth_lint as ol

GOOD = {
    "client_id": "web", "response_type": "code", "scope": "openid",
    "redirect_uri": "https://app.example.com/cb", "state": "s" * 32,
    "nonce": "n" * 32, "code_challenge": "c" * 43, "code_challenge_method": "S256",
}


def url(base="https://login.example.com/authorize", **changes):
    params = {k: v for k, v in {**GOOD, **changes}.items() if v is not None}
    return base + "?" + urlencode(params)


def jwt(header, claims):
    def enc(data):
        return base64.urlsafe_b64encode(json.dumps(data).encode()).decode().rstrip("=")
    return f"{enc(header)}.{enc(claims)}.sig"


class RequestTests(unittest.TestCase):
    def check(self, target):
        return ol.check_request(ol.Request(target))

    def assertFinding(self, findings, severity, text):
        self.assertTrue(any(s == severity and text in m for s, m in findings), findings)

    def test_good_request_is_clean(self):
        self.assertEqual(self.check(url()), [])

    def test_missing_pkce(self):
        self.assertFinding(self.check(url(code_challenge=None, code_challenge_method=None)),
                           "MEDIUM", "no PKCE")

    def test_pkce_defaults_to_plain(self):
        self.assertFinding(self.check(url(code_challenge_method=None)), "MEDIUM", "plain")

    def test_malformed_s256(self):
        self.assertFinding(self.check(url(code_challenge="abc")), "LOW", "43 characters")

    def test_state_severity_depends_on_other_protection(self):
        self.assertFinding(self.check(url(state=None)), "INFO", "no state")
        bare = url(state=None, nonce=None, code_challenge=None, code_challenge_method=None)
        self.assertFinding(self.check(bare), "MEDIUM", "login CSRF")

    def test_short_state(self):
        self.assertFinding(self.check(url(state="1234")), "LOW", "4 characters")

    def test_implicit_flow(self):
        found = self.check(url(response_type="id_token token", nonce=None, response_mode="query"))
        self.assertFinding(found, "MEDIUM", "access token")
        self.assertFinding(found, "MEDIUM", "nonce is missing")
        self.assertFinding(found, "HIGH", "query string")

    def test_redirects(self):
        self.assertFinding(self.check(url(redirect_uri="http://app.example.com/cb")), "HIGH", "redirect_uri")
        self.assertEqual(self.check(url(redirect_uri="http://127.0.0.1:8080/cb")), [])
        self.assertEqual(self.check(url(redirect_uri="http://[::1]:8080/cb")), [])
        self.assertFinding(self.check(url(redirect_uri="com.example.app:/cb")), "INFO", "custom scheme")
        self.assertFinding(self.check(url(redirect_uri="http://[bad")), "LOW", "absolute")

    def test_secret_http_endpoint_and_repeats(self):
        found = self.check(url("http://login.example.com/authorize", client_secret="x") + "&scope=email")
        self.assertFinding(found, "HIGH", "client_secret")
        self.assertFinding(found, "HIGH", "endpoint is plain http")
        self.assertFinding(found, "LOW", "scope")
        self.assertEqual(self.check(url() + "&resource=a&resource=b"), [])

    def test_request_object_is_merged(self):
        base = "https://login.example.com/authorize?client_id=web&request="
        self.assertEqual(self.check(base + jwt({"alg": "RS256"}, GOOD)), [])
        self.assertFinding(self.check(base + jwt({"alg": "none"}, GOOD)), "MEDIUM", "alg=none")

    def test_opaque_requests_do_not_guess(self):
        base = "https://login.example.com/authorize?client_id=web&"
        for tail in ("request_uri=urn:example:1", "request=a.b.c.d.e"):
            self.assertEqual([s for s, _ in self.check(base + tail)], ["INFO"])


class InputTests(unittest.TestCase):
    def run_cli(self, *args, files=None):
        out, err = io.StringIO(), io.StringIO()
        with tempfile.TemporaryDirectory() as folder:
            paths = []
            for name, text in (files or {}).items():
                paths.append(os.path.join(folder, name))
                with open(paths[-1], "w", encoding="utf-8") as handle:
                    handle.write(text)
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = ol.main([*args, *paths])
        return code, out.getvalue(), err.getvalue()

    def test_extract_from_har_and_html(self):
        target = url()
        har = json.dumps({"url": target, "redirectURL": target}).replace("&", "\\u0026")
        self.assertEqual(ol.extract_requests(har), [target])
        page = '<a href="%s">' % target.replace("&", "&amp;")
        self.assertEqual(ol.extract_requests(page), [target])
        self.assertEqual(ol.extract_requests("https://example.com/?client_id=1 http://[bad"), [])

    def test_reused_state_across_logins(self):
        second = url(nonce="m" * 32, code_challenge="d" * 43)
        code, out, _ = self.run_cli("--json", files={"a.txt": url() + "\n" + second})
        rows = [json.loads(line) for line in out.splitlines()]
        self.assertEqual(code, 0)
        self.assertEqual(len(rows), 2)
        for row in rows:
            self.assertEqual(len(row["findings"]), 1)
            self.assertIn("state is identical in 2", row["findings"][0]["message"])

    def test_same_url_twice_is_not_reuse(self):
        _, out, _ = self.run_cli(url(), url())
        self.assertEqual(out.count("[request]"), 1)
        self.assertIn("nothing to report", out)

    def test_values_are_not_printed(self):
        code, out, _ = self.run_cli(url(client_secret="TOPSECRET", state="abc12"))
        self.assertEqual(code, 1)
        self.assertNotIn("TOPSECRET", out)
        self.assertNotIn("abc12", out)

    def test_metadata(self):
        weak = {"issuer": "https://id.example.com", "token_endpoint": "http://id.example.com/token",
                "grant_types_supported": ["password"], "response_types_supported": ["code", "token"],
                "code_challenge_methods_supported": ["plain"],
                "id_token_signing_alg_values_supported": ["RS256", "none"]}
        code, out, _ = self.run_cli(files={"d.json": json.dumps(weak)})
        self.assertEqual(code, 1)
        for text in ("token_endpoint is plain http", "password grant", "does not offer S256",
                     "alg=none", "through the browser"):
            self.assertIn(text, out)

    def test_good_metadata(self):
        good = {"issuer": "https://id.example.com", "token_endpoint": "https://id.example.com/token",
                "code_challenge_methods_supported": ["S256"], "response_types_supported": ["code"],
                "authorization_response_iss_parameter_supported": True}
        self.assertEqual(ol.check_metadata(good), [])

    def test_min_hides_but_keeps_exit_code(self):
        code, out, _ = self.run_cli("--min", "high", url(client_secret="x", state="1"))
        self.assertEqual(code, 1)
        self.assertNotIn("LOW", out)

    def test_empty_and_missing_input(self):
        code, _, err = self.run_cli(files={"x.txt": "nothing here"})
        self.assertEqual(code, 2)
        self.assertIn("no authorization request", err)
        self.assertEqual(self.run_cli("/no/such/file")[0], 2)


if __name__ == "__main__":
    unittest.main()
