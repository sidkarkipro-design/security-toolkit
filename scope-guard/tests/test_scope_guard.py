import io
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import scope_guard as sg  # noqa: E402

SCOPE = ["# program", "*.example.com", "shop.example.org", "10.0.0.0/24",
         "!admin.example.com", "!10.0.0.128/25"]
RULES = sg.parse_scope(SCOPE)


class ScopeTests(unittest.TestCase):
    def check(self, target, expected):
        self.assertEqual(sg.decide(target, *RULES)[0], expected, target)

    def test_wildcard(self):
        self.check("a.b.example.com", True)
        self.check("example.com", False)  # *.example.com does not cover the apex
        self.check("notexample.com", False)
        self.check("example.com.other.net", False)

    def test_exact_host_and_urls(self):
        self.check("https://SHOP.example.org:8443/cart?x=1", True)
        self.check("dev.shop.example.org", False)

    def test_exclusion_wins(self):
        self.check("admin.example.com", False)

    def test_userinfo_does_not_fool_it(self):
        self.check("https://a.example.com@other.net/", False)

    def test_networks(self):
        self.check("10.0.0.5", True)
        self.check("http://10.0.0.5:8080/", True)
        self.check("10.0.0.0/26", True)
        self.check("10.0.0.200", False)
        self.check("10.0.0.0/24", False)  # overlaps the excluded half
        self.check("10.0.0.0/16", False)

    def test_garbage_is_rejected(self):
        self.check("not a host", False)

    def test_bad_scope_rule(self):
        with self.assertRaises(ValueError):
            sg.parse_scope(["https://example.com/app"])

    def test_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "scope.txt")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("\n".join(SCOPE))
            with redirect_stdout(io.StringIO()) as out:
                code = sg.main(["-s", path, "a.example.com", "other.net"])
        self.assertEqual((code, out.getvalue()), (1, "a.example.com\n"))


if __name__ == "__main__":
    unittest.main()
