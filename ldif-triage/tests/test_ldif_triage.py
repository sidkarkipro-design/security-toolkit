import io
import json
import os
import re
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import ldif_triage as lt  # noqa: E402

LAB = os.path.join(HERE, "fixtures", "lab.ldif")
NOW = datetime(2026, 12, 1, tzinfo=timezone.utc)


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = lt.main([*argv, "--as-of", "2026-12-01"])
    return code, out.getvalue(), err.getvalue()


def checks(text, **kw):
    entries, _ = lt.parse_ldif(text)
    return {(f.check, f.severity) for f in lt.analyze(entries, NOW, **kw)}


class ParserTests(unittest.TestCase):
    def test_folding_base64_options_and_comments(self):
        entries, _ = lt.parse_ldif(
            "# a comment that\n  is folded\ndn: CN=a,DC=x\nDescription: one\n  two\n"
            "cn:: w7xiZXI=\nmember;range=0-1: CN=b\n")
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0].get("description"), "one two")
        self.assertEqual(entries[0].get("cn"), "über")
        self.assertEqual(entries[0].get("member"), "CN=b")

    def test_binary_and_external_values(self):
        entries, _ = lt.parse_ldif("dn: CN=a\nblob:: /wD/\nphoto:< file:///etc/passwd\n")
        self.assertEqual(entries[0].get("blob"), "0xff00ff")
        self.assertEqual(entries[0].get("photo"), "<external reference>")

    def test_crlf(self):
        entries, _ = lt.parse_ldif("dn: CN=a\r\ncn: a\r\n\r\ndn: CN=b\r\ncn: b\r\n")
        self.assertEqual([e.get("cn") for e in entries], ["a", "b"])

    def test_utf16_and_merge(self):
        with tempfile.TemporaryDirectory() as tmp:
            one, two = os.path.join(tmp, "1"), os.path.join(tmp, "2")
            with open(one, "w", encoding="utf-16") as fh:
                fh.write("dn: CN=a,DC=x\nsAMAccountName: a\n")
            with open(two, "w") as fh:
                fh.write("dn: cn=A,dc=x\nuserAccountControl: 512\n")
            entries, _ = lt.load([one, two])
        self.assertEqual(len(entries), 1)
        self.assertEqual((entries[0].name, entries[0].uac), ("a", 512))

    def test_filetime(self):
        self.assertEqual(lt.filetime("116444736000000000"), datetime(1970, 1, 1, tzinfo=timezone.utc))
        for unset in ("0", "", "9223372036854775807"):
            self.assertIsNone(lt.filetime(unset))


class LabTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        entries, cls.warnings = lt.load([LAB])
        cls.found = {}
        for f in lt.analyze(entries, NOW):
            cls.found.setdefault(f.name, {})[f.check] = f

    def test_expected_findings_per_object(self):
        got = {name: {c: f.severity for c, f in fs.items()} for name, fs in self.found.items()}
        got.pop("DC=lab,DC=local")
        self.assertEqual(got, {
            "alice": {"password-in-text": "LOW"},
            "bob": {"asrep-roast": "HIGH"},
            "svc_sql": {"kerberoast": "HIGH", "old-admin-password": "MEDIUM"},
            "svc_web": {"kerberoast": "MEDIUM"},
            "printer": {"password-in-text": "HIGH", "password-not-required": "MEDIUM"},
            "krbtgt": {"krbtgt-age": "LOW"},
            "APP01$": {"unconstrained-delegation": "HIGH", "old-os": "MEDIUM"},
            "WEB01$": {"constrained-delegation": "HIGH", "readable-secret": "HIGH"},
        })

    def test_domain_policy(self):
        self.assertEqual(set(self.found["DC=lab,DC=local"]), {"machine-quota", "password-policy"})

    def test_aes_only_is_mentioned(self):
        self.assertIn("AES only", self.found["svc_web"]["kerberoast"].detail)

    def test_truncated_search_warns(self):
        self.assertIn("Size limit exceeded", self.warnings[0])


class RuleTests(unittest.TestCase):
    def test_clean_domain_and_missing_attributes(self):
        self.assertEqual(checks("dn: DC=x\nobjectClass: domainDNS\n"), set())
        self.assertEqual(checks("dn: DC=x\nobjectClass: domainDNS\nlockoutThreshold: 5\n"
                                "minPwdLength: 14\npwdProperties: 1\nms-DS-MachineAccountQuota: 0\n"), set())

    def test_gmsa_is_not_kerberoastable(self):
        self.assertEqual(checks("dn: CN=g\nobjectClass: user\nobjectClass: computer\n"
                                "objectClass: msDS-GroupManagedServiceAccount\nsAMAccountName: g$\n"
                                "userAccountControl: 4096\nservicePrincipalName: HTTP/g\n"), set())

    def test_group_description_is_checked(self):
        self.assertEqual(checks("dn: CN=g\nobjectClass: group\ninfo: password is hunter2\n"),
                         {("password-in-text", "HIGH")})

    def test_remaining_account_flags(self):
        flags = lt.REVERSIBLE | lt.DES_ONLY | 512
        self.assertEqual(checks(f"dn: CN=u\nobjectClass: user\nuserAccountControl: {flags}\n"
                                "msDS-AllowedToActOnBehalfOfOtherIdentity:: AQAE\n"),
                         {("reversible-encryption", "MEDIUM"), ("des-only", "MEDIUM"), ("rbcd", "MEDIUM")})

    def test_every_reported_check_can_be_filtered(self):
        with open(lt.__file__) as fh:
            used = set(re.findall(r'"(?:HIGH|MEDIUM|LOW)"\)?, "([a-z-]+)"', fh.read()))
        used |= {"kerberoast", "constrained-delegation"}
        self.assertEqual(used, set(lt.CHECKS))

    def test_old_os_matching(self):
        for name, old in (("Windows Server 2008 R2 Standard", True), ("Windows 7 Professional", True),
                          ("Windows Server® 2008 Standard", True), ("Windows Server 2016 Standard", False),
                          ("Windows 10 Enterprise", False), ("Windows 11 Pro", False)):
            self.assertEqual(bool(lt.OLD_OS.search(name)), old, name)


class CliTests(unittest.TestCase):
    def test_secrets_hidden_by_default(self):
        for extra in ([], ["--json"]):
            code, out, _ = run(LAB, *extra)
            self.assertEqual(code, 1)
            self.assertNotIn("Winter2026!", out)
            self.assertNotIn("Fake-LAPS-1", out)
        _, out, _ = run(LAB, "--show-secrets")
        self.assertIn("Winter2026!", out)
        self.assertIn("Fake-LAPS-1", out)

    def test_names_and_check_filter(self):
        _, out, _ = run(LAB, "-c", "kerberoast", "--names")
        self.assertEqual(out.split(), ["svc_sql", "svc_web"])

    def test_severity_filter_and_json(self):
        _, out, _ = run(LAB, "--json", "-s", "high")
        self.assertEqual({json.loads(line)["severity"] for line in out.splitlines()}, {"HIGH"})

    def test_exit_codes(self):
        self.assertEqual(run(LAB, "-c", "krbtgt-age")[0], 0)
        self.assertEqual(run(LAB + ".missing")[0], 2)

    def test_coverage_notes_and_control_characters(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "x.ldif")
            with open(path, "w") as fh:
                # sAMAccountName is "a" + ESC + "[31m"
                fh.write("dn: CN=a\nobjectClass: user\nsAMAccountName:: YRtbMzFt\ndescription: pwd: x\n")
            _, out, err = run(path)
        self.assertNotIn("\x1b", out)
        self.assertIn("no userAccountControl", err)
        self.assertIn("no domain object", err)


if __name__ == "__main__":
    unittest.main()
