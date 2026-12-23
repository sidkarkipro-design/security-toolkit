import io
import os
import ssl
import sys
import unittest
from contextlib import redirect_stdout
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import cert_watch as cw  # noqa: E402

CERT = {"notAfter": "Jan 31 00:00:00 2027 GMT",
        "issuer": ((("organizationName", "Test CA"),),)}
END = ssl.cert_time_to_seconds(CERT["notAfter"])


class CertWatchTests(unittest.TestCase):
    def test_targets(self):
        self.assertEqual(cw.parse_target("example.com"), ("example.com", 443))
        self.assertEqual(cw.parse_target("example.com:8443"), ("example.com", 8443))
        self.assertEqual(cw.parse_target("https://example.com/a"), ("example.com", 443))
        self.assertEqual(cw.parse_target("[::1]:444"), ("::1", 444))

    def test_bad_targets(self):
        for bad in ("", "host:abc", "host:70000"):
            with self.assertRaises(ValueError):
                cw.parse_target(bad)

    def test_grades(self):
        for days, expected in ((60, "OK"), (30, "MEDIUM"), (7, "HIGH"), (-3, "HIGH")):
            severity, left, _ = cw.grade(CERT, now=END - days * 86400)
            self.assertEqual((severity, left), (expected, days))

    def test_issuer(self):
        self.assertEqual(cw.issuer_name(CERT), "Test CA")
        self.assertEqual(cw.issuer_name({}), "unknown")

    def test_rejected_certificate_is_high(self):
        err = ssl.SSLCertVerificationError("bad")
        err.verify_message = "certificate has expired"
        with mock.patch("cert_watch.socket.create_connection", side_effect=err):
            result = cw.check("example.com")
        self.assertEqual(result["severity"], "HIGH")
        self.assertIn("expired", result["message"])

    def test_unreachable_host_sets_exit_code(self):
        with mock.patch("cert_watch.socket.create_connection", side_effect=OSError("refused")):
            with redirect_stdout(io.StringIO()) as out:
                self.assertEqual(cw.main(["example.com"]), 1)
        self.assertIn("[ERROR]", out.getvalue())


if __name__ == "__main__":
    unittest.main()
