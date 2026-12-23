import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import authlog_triage as at  # noqa: E402

P = "Dec 20 10:00:00 web sshd[77]: "
FAIL = P + "Failed password for root from 192.0.2.9 port 4000 ssh2"
OK = P + "Accepted password for root from 192.0.2.9 port 4001 ssh2"


def run(lines, threshold=10):
    return [(f["severity"], f["ip"]) for f in at.findings(at.analyse(lines), threshold)]


class AuthLogTests(unittest.TestCase):
    def test_success_after_failures(self):
        self.assertIn(("HIGH", "192.0.2.9"), run([FAIL] * 10 + [OK]))

    def test_order_matters(self):
        self.assertNotIn(("HIGH", "192.0.2.9"), run([OK] + [FAIL] * 10))

    def test_one_typo_is_low(self):
        self.assertEqual(run([FAIL]), [("LOW", "192.0.2.9")])

    def test_key_login_is_quiet(self):
        self.assertEqual(run([P + "Accepted publickey for sid from 192.0.2.1 port 1 ssh2: RSA x"]), [])

    def test_invalid_user_not_counted_twice(self):
        src = at.analyse([P + "Invalid user bob from 192.0.2.3 port 5",
                          P + "Failed password for invalid user bob from 192.0.2.3 port 5 ssh2"])
        self.assertEqual(src["192.0.2.3"].failures, 1)
        self.assertEqual(src["192.0.2.3"].users, {"bob"})

    def test_repeated_message(self):
        src = at.analyse([P + "message repeated 5 times: [ Failed password for root "
                              "from 192.0.2.9 port 4000 ssh2]"])
        self.assertEqual(src["192.0.2.9"].failures, 5)

    def test_user_name_cannot_spoof_address(self):
        src = at.analyse([P + "Failed password for invalid user x from 198.51.100.1 port 1 "
                              "from 192.0.2.7 port 2 ssh2"])
        self.assertEqual(list(src), ["192.0.2.7"])

    def test_ipv6_and_other_services(self):
        src = at.analyse(["Dec 20 10:00:00 web sudo: hello",
                          P.replace("sshd", "sshd-session") + "Failed password for a from 2001:db8::1 port 2 ssh2"])
        self.assertEqual(list(src), ["2001:db8::1"])


if __name__ == "__main__":
    unittest.main()
