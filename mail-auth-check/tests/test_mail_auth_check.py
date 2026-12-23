import io
import os
import sys
import unittest
from contextlib import redirect_stdout
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import mail_auth_check as ma  # noqa: E402

GOOD_DMARC = "v=DMARC1; p=reject; rua=mailto:d@example.com"


def spf(record):
    return [s for s, _, _ in ma.check_spf([record])]


def dmarc(record):
    return [s for s, _, _ in ma.check_dmarc([record])]


class MailAuthTests(unittest.TestCase):
    def test_good_records(self):
        self.assertEqual(spf("v=spf1 include:_spf.example.com -all"), [])
        self.assertEqual(dmarc(GOOD_DMARC), [])

    def test_spf_all_variants(self):
        self.assertEqual(spf("v=spf1 +all"), ["HIGH"])
        self.assertEqual(spf("v=spf1 all"), ["HIGH"])
        self.assertEqual(spf("v=spf1 mx ?all"), ["MEDIUM"])
        self.assertEqual(spf("v=spf1 mx ~all"), ["INFO"])
        self.assertEqual(spf("v=spf1 mx"), ["MEDIUM"])
        self.assertEqual(spf("v=spf1 redirect=example.net"), [])

    def test_spf_missing_or_duplicated(self):
        self.assertEqual(ma.check_spf(["site-verification=1"])[0][0], "MEDIUM")
        self.assertEqual(ma.check_spf(["v=spf1 -all", "v=spf1 mx -all"])[0][0], "HIGH")

    def test_lookup_limit(self):
        many = " ".join(f"include:s{i}.example.com" for i in range(11))
        self.assertEqual(spf(f"v=spf1 {many} -all"), ["HIGH"])
        self.assertEqual(spf("v=spf1 " + "ip4:192.0.2.1 " * 12 + "-all"), [])

    def test_dmarc_weaknesses(self):
        self.assertEqual(dmarc("v=DMARC1; p=none; rua=mailto:a@b.c"), ["MEDIUM"])
        self.assertEqual(dmarc(GOOD_DMARC + "; sp=none"), ["MEDIUM"])
        self.assertEqual(dmarc(GOOD_DMARC + "; pct=20"), ["LOW"])
        self.assertEqual(dmarc("v=DMARC1; p=reject"), ["LOW"])
        self.assertEqual(ma.check_dmarc([])[0][0], "HIGH")

    def test_dig_chunks_are_joined(self):
        self.assertEqual(ma.parse_dig('"v=spf1 include:a" ".example.com -all"\n'),
                         ["v=spf1 include:a.example.com -all"])

    def test_bad_domain_never_reaches_dig(self):
        with mock.patch("mail_auth_check.subprocess.run") as run:
            with redirect_stdout(io.StringIO()):
                self.assertEqual(ma.main(["@192.0.2.1"]), 1)
            run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
