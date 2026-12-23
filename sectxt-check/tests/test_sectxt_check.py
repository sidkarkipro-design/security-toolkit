import io
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import sectxt_check as sc  # noqa: E402

NOW = datetime(2026, 6, 1, tzinfo=timezone.utc)
GOOD = "Contact: mailto:security@example.com\nExpires: 2026-12-31T23:59:59Z\n"


def messages(text, url=None):
    return [m for s, m in sc.validate(text, url, NOW) if s != "INFO"]


class SecurityTxtTests(unittest.TestCase):
    def test_valid(self):
        self.assertEqual(messages("# hello\n" + GOOD), [])

    def test_missing_fields(self):
        self.assertEqual(len(messages("Policy: https://example.com/p")), 2)

    def test_expired(self):
        self.assertIn("expired", messages(GOOD.replace("2026-12", "2025-12"))[0])

    def test_far_future(self):
        self.assertIn("more than a year", messages(GOOD.replace("2026-12", "2029-12"))[0])

    def test_bad_date_and_duplicate(self):
        self.assertIn("RFC 3339", messages(GOOD.replace("2026-12-31T23:59:59Z", "soon"))[0])
        self.assertIn("exactly once", messages(GOOD + "Expires: 2026-12-31T00:00:00Z")[0])

    def test_bare_email_contact(self):
        self.assertIn("URI", messages(GOOD.replace("mailto:", ""))[0])

    def test_canonical_mismatch(self):
        text = GOOD + "Canonical: https://example.com/.well-known/security.txt"
        self.assertEqual(messages(text, "https://example.com/.well-known/security.txt"), [])
        self.assertIn("Canonical", messages(text, "https://other.example/security.txt")[0])

    def test_signed_file(self):
        text = ("-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\n" + GOOD
                + "-----BEGIN PGP SIGNATURE-----\n\nabc\n-----END PGP SIGNATURE-----\n")
        self.assertEqual(sc.validate(text, now=NOW), [])

    def test_cli_exit_code(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "security.txt")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("nothing useful")
            with redirect_stdout(io.StringIO()) as out:
                self.assertEqual(sc.main(["-f", path]), 1)
            self.assertIn("Contact is required", out.getvalue())


if __name__ == "__main__":
    unittest.main()
