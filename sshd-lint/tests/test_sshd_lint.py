import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import sshd_lint as sl  # noqa: E402

GOOD = "PasswordAuthentication no\n"


def found(text):
    return [(s, o) for _, s, o, _ in sl.lint(text)]


class SshdTests(unittest.TestCase):
    def test_good_config(self):
        self.assertEqual(found(GOOD + "PermitRootLogin no\n"), [])

    def test_defaults_apply(self):
        self.assertEqual(found("# empty\n"), [("MEDIUM", "PasswordAuthentication")])

    def test_first_value_wins(self):
        self.assertEqual(found(GOOD + "PermitRootLogin no\nPermitRootLogin yes\n"), [])

    def test_syntax_variants(self):
        self.assertEqual(found(GOOD + 'permitrootlogin="yes" # oops\n'), [("HIGH", "PermitRootLogin")])

    def test_weak_algorithms(self):
        self.assertEqual(found(GOOD + "Ciphers aes256-ctr,3des-cbc\n"), [("MEDIUM", "ciphers")])
        self.assertEqual(found(GOOD + "MACs hmac-sha2-256\n"), [])
        self.assertEqual(found(GOOD + "Ciphers -3des-cbc\n"), [])

    def test_match_block(self):
        rows = sl.lint(GOOD + "Match User backup\n  PasswordAuthentication yes\n")
        self.assertEqual([(r[0], r[1]) for r in rows], [("Match User backup", "MEDIUM")])

    def test_include_is_mentioned(self):
        self.assertEqual(found(GOOD + "Include /etc/ssh/sshd_config.d/*.conf\n"), [("INFO", "Include")])

    def test_logging_and_tries(self):
        self.assertEqual(found(GOOD + "LogLevel QUIET\nMaxAuthTries 20\n"),
                         [("MEDIUM", "LogLevel"), ("LOW", "MaxAuthTries")])


if __name__ == "__main__":
    unittest.main()
