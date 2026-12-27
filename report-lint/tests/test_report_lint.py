import contextlib
import io
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import report_lint as r

GOOD = """# IDOR in invoice download

Severity: Medium
CVSS 3.1 score: 6.5
CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N

## Affected endpoint
GET /invoices/{id}

## Steps to reproduce
1. Log in as user A.
2. Request the invoice of user B.

```bash
# not a heading
curl -H "Authorization: Bearer <token>" https://app.example.com/invoices/2
```

## Impact
Any user can read all invoices.

## Remediation
Check the owner.
"""
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJlLXZhbHVl"


def messages(text, folder=None):
    return [f["message"] for f in r.lint(text, folder)]


class Lint(unittest.TestCase):
    def has(self, text, part, folder=None):
        found = messages(text, folder)
        self.assertTrue(any(part in m for m in found), found)

    def test_good_report_is_clean(self):
        self.assertEqual(messages(GOOD), [])

    def test_sections(self):
        self.assertEqual(len(messages("just text")), 4)
        self.has(GOOD.replace("1. ", "").replace("2. ", ""), "not numbered")
        self.has(GOOD.replace("Check the owner.", ""), "'remediation' section is empty")
        self.assertEqual(messages(GOOD.replace("## Impact", "**Impact:**")), [])

    def test_secrets_are_found_and_never_printed(self):
        found = messages(GOOD.replace("<token>", JWT))
        self.assertEqual(len(found), 1)
        self.assertNotIn(JWT, found[0])
        self.has(GOOD + "\nCookie: theme=dark; sid=0123456789abcdef0123\n", "cookie sid")
        self.has(GOOD + "\npassword=hunter22\n", "password")
        self.assertEqual(messages(GOOD + "\nCookie: sid=[REDACTED-SESSION-ID]\npassword=****\n"), [])

    def test_known_cvss_scores(self):
        for vector, score in {
            "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8,
            "AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N": 6.1,
            "AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H": 10.0,
            "AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H": 7.8,
            "AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N": 0.0,
        }.items():
            metrics = dict(part.split(":") for part in vector.split("/"))
            self.assertEqual(r.base_score(metrics), score, vector)

    def test_cvss_mismatch(self):
        self.has(GOOD.replace("Severity: Medium", "**Severity:** Critical"), "severity says Critical")
        self.has(GOOD.replace("score: 6.5", "score: 9.1"), "score says 9.1")
        self.has(GOOD.replace("score: 6.5", "score: 9.1/10"), "score says 9.1")
        self.has(GOOD.replace("/A:N", ""), "A is missing")
        self.has(GOOD.replace("/A:N", "/A:N/AV:L"), "repeats a metric")

    def test_placeholders_images_and_fences(self):
        self.has(GOOD + "\nTODO: screenshot\n", "placeholder")
        self.assertEqual(messages(GOOD + "\n[add user](https://example.com)\n"), [])
        self.has(GOOD + "\n```\nopen\n", "never closed")
        with tempfile.TemporaryDirectory() as folder:
            open(os.path.join(folder, "a b.png"), "w").close()
            self.assertEqual(messages(GOOD + "\n![x](a%20b.png)\n", folder), [])
            self.has(GOOD + "\n![x](gone.png)\n", "image not found", folder)

    def test_cli(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "r.md")
            with open(path, "w") as handle:
                handle.write(GOOD.replace("<token>", JWT))
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(r.main(["--json", path]), 1)
            self.assertEqual(json.loads(out.getvalue())["level"], "HIGH")
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(r.main([os.path.join(folder, "none.md")]), 2)


if __name__ == "__main__":
    unittest.main()
