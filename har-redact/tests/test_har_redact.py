import base64
import contextlib
import copy
import io
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import har_redact as hr

# All values here are made up.
SESSION = "sess-abc/123+xyz="
JWT = "eyJhbGciOiJub25lIn0.eyJzdWIiOiJkZW1vIn0.c2lnbmF0dXJl"
BASIC = base64.b64encode(b"demo:basic-pass-1").decode()


def entry(url="https://api.example.com/", req=None, res=None):
    return {"pageref": "page_1",
            "request": {"method": "GET", "url": url, "headers": [], "cookies": [],
                        "queryString": [], **(req or {})},
            "response": {"status": 200, "headers": [], "cookies": [],
                         "content": {"mimeType": "text/html", "text": ""}, **(res or {})}}


def har(*entries):
    return {"log": {"version": "1.2", "pages": [{"id": "page_1", "title": "demo"}],
                    "entries": list(entries)}}


def body(text, **extra):
    return {"content": {"mimeType": "application/json", "text": text, **extra}}


def header(name, value):
    return {"headers": [{"name": name, "value": value}]}


def redact(doc, **kwargs):
    tool = hr.Redactor(**kwargs)
    return tool.run(copy.deepcopy(doc)), tool


class RedactTests(unittest.TestCase):
    def text_of(self, text, **kwargs):
        out, _ = redact(har(entry(res=body(text))), **kwargs)
        return out["log"]["entries"][0]["response"]["content"]["text"]

    def header_of(self, name, value, **kwargs):
        out, _ = redact(har(entry(req=header(name, value))), **kwargs)
        return out["log"]["entries"][0]["request"]["headers"][0]["value"]

    def test_cookie_names_stay(self):
        value = self.header_of("Cookie", f"sid={SESSION}; theme=dark")
        self.assertRegex(value, r"^sid=REDACTED_sid_1; theme=REDACTED_theme_2$")

    def test_set_cookie_attributes_stay(self):
        value = self.header_of("Set-Cookie", "a=secret-one; Path=/; HttpOnly\nb=secret-two; Secure")
        self.assertEqual(value, "a=REDACTED_a_1; Path=/; HttpOnly\nb=REDACTED_b_2; Secure")

    def test_auth_scheme_stays(self):
        self.assertEqual(self.header_of("Authorization", "Bearer opaque-1"), "Bearer REDACTED_Bearer_1")

    def test_custom_header(self):
        self.assertTrue(self.header_of("X-Api-Key", "k1").startswith("REDACTED_"))
        self.assertEqual(self.header_of("Accept", "text/html"), "text/html")

    def test_basic_password_is_found_in_body(self):
        out, _ = redact(har(entry(req=header("Authorization", "Basic " + BASIC),
                                  res=body("hello basic-pass-1"))))
        dump = json.dumps(out)
        self.assertNotIn(BASIC, dump)
        self.assertNotIn("basic-pass-1", dump)

    def test_same_value_same_placeholder_in_every_encoding(self):
        out, tool = redact(har(
            entry(req=header("Cookie", "sid=" + SESSION)),
            entry(url="https://api.example.com/?x=" + hr.quote(SESSION, safe="")),
            entry(res=body("echo " + SESSION))))
        dump = json.dumps(out)
        self.assertEqual(dump.count("REDACTED_sid_1"), 3)
        self.assertEqual(len(tool.labels), 1)

    def test_url_parameters(self):
        out, _ = redact(har(entry(url="https://u:hunter2@example.com/cb?code=abc&page=2#access_token=zzz")))
        url = out["log"]["entries"][0]["request"]["url"]
        self.assertNotRegex(url, "hunter2|abc|zzz")
        self.assertIn("page=2", url)

    def test_json_body_stays_valid(self):
        text = self.text_of('{"access_token": "a\\"b", "otp": 123456, "token_type": "Bearer", "id": 7}')
        data = json.loads(text)
        self.assertTrue(data["access_token"].startswith("REDACTED_"))
        self.assertTrue(data["otp"].startswith("REDACTED_"))
        self.assertEqual((data["token_type"], data["id"]), ("Bearer", 7))

    def test_json_inside_json(self):
        text = self.text_of(json.dumps({"data": json.dumps({"refresh_token": "tiny"})}))
        self.assertNotIn("tiny", text)
        self.assertTrue(json.loads(json.loads(text)["data"])["refresh_token"].startswith("REDACTED_"))

    def test_form_body(self):
        post = {"mimeType": "application/x-www-form-urlencoded", "text": "user=demo&password=p%40ss",
                "params": [{"name": "password", "value": "p%40ss"}]}
        out, _ = redact(har(entry(req={"postData": post})))
        got = out["log"]["entries"][0]["request"]["postData"]
        self.assertEqual(got["text"], "user=demo&password=REDACTED_password_1")
        self.assertEqual(got["params"][0]["value"], "REDACTED_password_1")

    def test_multipart_body(self):
        text = ('--x\r\nContent-Disposition: form-data; name="password"\r\n\r\nshort\r\n'
                '--x\r\nContent-Disposition: form-data; name="note"\r\n\r\nhello\r\n--x--')
        got = self.text_of(text)
        self.assertNotIn("short", got)
        self.assertIn("hello", got)

    def test_html_csrf_field(self):
        got = self.text_of('<input type="hidden" value="t0k" name="csrf_token"><input name="q" value="cats">')
        self.assertNotIn("t0k", got)
        self.assertIn('value="cats"', got)

    def test_jwt_anywhere(self):
        self.assertEqual(self.text_of(f"var a = '{JWT}';"), "var a = 'REDACTED_jwt_1';")

    def test_base64_text_body(self):
        raw = base64.b64encode(b'{"api_key": "abc"}').decode()
        out, _ = redact(har(entry(res=body(raw, encoding="base64"))))
        text = base64.b64decode(out["log"]["entries"][0]["response"]["content"]["text"])
        self.assertTrue(json.loads(text)["api_key"].startswith("REDACTED_"))

    def test_binary_body_warns(self):
        raw = base64.b64encode(b"\xff\xfe\x00\x89").decode()
        out, tool = redact(har(entry(res=body(raw, encoding="base64"))))
        self.assertEqual(out["log"]["entries"][0]["response"]["content"]["text"], raw)
        self.assertIn("not scanned", tool.warnings[0])

    def test_options(self):
        self.assertIn("a@example.com", self.text_of("a@example.com"))
        self.assertNotIn("a@example.com", self.text_of("a@example.com", emails=True))
        self.assertNotIn("42-x", self.text_of('{"tenant": "42-x"}', extra_names=["tenant"]))
        self.assertIn("t0k", self.text_of('{"token": "t0k"}', keep=["token"]))
        self.assertNotIn("Ann", self.text_of("hi Ann", values=["Ann"]))

    def test_common_word_does_not_break_placeholders(self):
        self.assertEqual(self.text_of('{"password": "password"}'),
                         '{"REDACTED_password_1": "REDACTED_password_1"}')

    def test_second_run_changes_nothing(self):
        once, _ = redact(har(entry(url="https://example.com/?token=abc",
                                   req=header("Cookie", "sid=" + SESSION),
                                   res=body('{"password": "x"}'))))
        twice, tool = redact(once)
        self.assertEqual(once, twice)
        self.assertEqual(sum(tool.counts.values()), 0)


class CliTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = os.path.join(tmp.name, "a.har")
        self.out = os.path.join(tmp.name, "a.redacted.har")
        self.write(har(entry(req=header("Cookie", "sid=" + SESSION)),
                       entry(url="https://notexample.com/")))

    def write(self, doc):
        with open(self.path, "w", encoding="utf-8") as fh:
            json.dump(doc, fh)

    def run_cli(self, *args):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = hr.main([self.path, *args])
        return code, err.getvalue()

    def test_writes_copy_and_keeps_original(self):
        code, err = self.run_cli("--host", "example.com")
        self.assertEqual(code, 0)
        self.assertNotIn(SESSION, err)
        with open(self.out, encoding="utf-8") as fh:
            doc = json.load(fh)
        self.assertEqual(len(doc["log"]["entries"]), 1)
        with open(self.path, encoding="utf-8") as fh:
            self.assertIn(SESSION, fh.read())
        self.assertEqual(self.run_cli()[0], 2)
        self.assertEqual(self.run_cli("-f")[0], 0)

    def test_never_overwrites_input(self):
        self.assertEqual(self.run_cli("-f", "-o", self.path)[0], 2)

    def test_check(self):
        self.assertEqual(self.run_cli("--check")[0], 1)
        self.assertFalse(os.path.exists(self.out))
        self.write(har(entry()))
        self.assertEqual(self.run_cli("--check")[0], 0)

    def test_drop_bodies(self):
        self.write(har(entry(res=body("private page"))))
        self.run_cli("--drop-bodies")
        with open(self.out, encoding="utf-8") as fh:
            self.assertNotIn("private page", fh.read())

    def test_bad_input(self):
        self.write({"nope": 1})
        self.assertEqual(self.run_cli()[0], 2)


if __name__ == "__main__":
    unittest.main()
