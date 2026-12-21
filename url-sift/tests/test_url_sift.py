import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import url_sift as us  # noqa: E402

FIXTURE = os.path.join(HERE, "fixtures", "urls.txt")


def lines():
    with open(FIXTURE) as f:
        return f.readlines()


class TestNormalize(unittest.TestCase):
    def test_segments(self):
        self.assertEqual(us.normalize_segment("1234"), "{int}")
        self.assertEqual(us.normalize_segment("3f2b9c1e-8a4d-4e2f-9b1a-0c3d5e7f9a11"), "{uuid}")
        self.assertEqual(us.normalize_segment("5d41402abc4b2a76b9719d911017c592"), "{hash}")
        self.assertEqual(us.normalize_segment("2024-01-31"), "{date}")
        self.assertEqual(us.normalize_segment("bob@example.com"), "{email}")
        self.assertEqual(us.normalize_segment("aB3dE5fG7hJ9kL1mN3pQ5rS7"), "{token}")
        self.assertEqual(us.normalize_segment("orders"), "orders")
        self.assertEqual(us.normalize_segment("v1"), "v1")

    def test_tags(self):
        self.assertIn("redirect", us.tag_param("next"))
        self.assertIn("redirect", us.tag_param("returnUrl"))
        self.assertIn("file", us.tag_param("path"))
        self.assertIn("idor", us.tag_param("account_id"))
        self.assertIn("idor", us.tag_param("invoice_id"))
        self.assertIn("xss", us.tag_param("q"))
        self.assertIn("cmd", us.tag_param("ip"))
        self.assertIn("debug", us.tag_param("debug"))
        self.assertEqual(us.tag_param("utm_source"), [])


class TestSift(unittest.TestCase):
    def setUp(self):
        self.entries, self.stats = us.sift(lines())
        self.patterns = {e.pattern for e in self.entries}

    def test_collapses_ids_and_values(self):
        self.assertIn("https://shop.example.com/product/{int}?ref=", self.patterns)
        self.assertIn("https://shop.example.com/product/{int}", self.patterns)
        self.assertIn("https://api.example.com/v1/users/{uuid}/orders", self.patterns)
        self.assertIn("https://cdn.example.com/build/{hash}/app.js", self.patterns)

    def test_param_order_irrelevant(self):
        logins = [e for e in self.entries if "/login" in e.pattern]
        self.assertEqual(len(logins), 1)
        self.assertEqual(logins[0].count, 2)
        self.assertEqual(logins[0].params, ["lang", "next"])

    def test_keeps_first_real_example(self):
        prod = [e for e in self.entries if e.pattern.endswith("{int}?ref=")][0]
        self.assertEqual(prod.example, "https://shop.example.com/product/1001?ref=home")
        self.assertEqual(prod.count, 3)  # http/https collapse together

    def test_stats(self):
        self.assertEqual(self.stats["static"], 2)
        self.assertEqual(self.stats["invalid"], 2)  # "not a url" + ftp
        self.assertEqual(self.stats["input"], 18)
        self.assertEqual(self.stats["unique"], len(self.entries))
        self.assertEqual(self.stats["unique"] + self.stats["duplicate"] + self.stats["static"],
                         self.stats["input"])

    def test_non_default_port_and_date(self):
        self.assertIn("https://shop.example.com:8443/internal/report/{date}?account_id=",
                      self.patterns)

    def test_tags_on_entries(self):
        by_path = {e.path: e for e in self.entries}
        self.assertIn("cmd", by_path["/admin/ping"].tags)
        self.assertIn("debug", by_path["/admin/ping"].tags)
        self.assertIn("file", by_path["/v1/files"].tags)
        self.assertIn("redirect", by_path["/login"].tags)

    def test_scope(self):
        entries, stats = us.sift(lines(), scopes=["example.com"])
        hosts = {e.host for e in entries}
        self.assertNotIn("evil.other.com", hosts)
        self.assertNotIn("notexample.com", hosts)  # suffix trick must not match
        self.assertIn("api.example.com", hosts)
        self.assertEqual(stats["out_of_scope"], 2)

    def test_wildcard_scope_and_params_only(self):
        entries, _ = us.sift(lines(), scopes=["*.example.com"], params_only=True)
        self.assertTrue(all(e.params for e in entries))
        self.assertTrue(all(e.host.endswith("example.com") for e in entries))

    def test_keep_static_and_extra_static(self):
        entries, _ = us.sift(lines(), keep_static=True)
        self.assertTrue(any(e.path.endswith(".png") for e in entries))
        entries, _ = us.sift(lines(), extra_static=["js"])
        self.assertFalse(any(e.path.endswith(".js") for e in entries))

    def test_wordlists(self):
        params = us.param_wordlist(self.entries)
        self.assertEqual(params[0], "ref")
        self.assertIn("account_id", params)
        paths = us.path_wordlist(self.entries)
        self.assertIn("orders", paths)
        self.assertFalse(any(p.startswith("{") for p in paths))


class TestCLI(unittest.TestCase):
    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = us.main(list(argv))
        return rc, out.getvalue(), err.getvalue()

    def test_tag_filter_json(self):
        rc, out, err = self.run_cli(FIXTURE, "-s", "example.com", "-t", "redirect", "-o", "json")
        self.assertEqual(rc, 0)
        rows = [json.loads(l) for l in out.splitlines()]
        self.assertTrue(rows)
        self.assertTrue(all("redirect" in r["tags"] for r in rows))
        self.assertIn("unique patterns", err)

    def test_wordlist_files(self):
        with tempfile.TemporaryDirectory() as d:
            pp, ph = os.path.join(d, "p.txt"), os.path.join(d, "h.txt")
            rc, out, _ = self.run_cli(FIXTURE, "-q", "--params-out", pp, "--paths-out", ph)
            self.assertEqual(rc, 0)
            with open(pp) as f:
                self.assertIn("next", f.read().split())
            with open(ph) as f:
                self.assertIn("login", f.read().split())

    def test_quiet_patterns(self):
        rc, out, err = self.run_cli(FIXTURE, "-q", "-o", "patterns")
        self.assertEqual(err, "")
        self.assertIn("https://api.example.com/v1/users/{uuid}/orders", out.splitlines())


if __name__ == "__main__":
    unittest.main()
