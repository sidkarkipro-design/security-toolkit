import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
import aws_policy_triage as apt  # noqa: E402

EXAMPLES = os.path.join(HERE, "..", "examples")
OWN, OTHER = "111122223333", "444455556666"
GH = "token.actions.githubusercontent.com"


def review(*statements, own=(OWN,)):
    return apt.Review({"Statement": list(statements)}, own).run()


def levels(*statements, **kwargs):
    return [f["severity"] for f in review(*statements, **kwargs)]


def allow(**fields):
    return {"Effect": "Allow", **fields}


def bucket(action="s3:PutObject", principal="*", **fields):
    return allow(Principal=principal, Action=action, Resource="arn:aws:s3:::b/*", **fields)


def oidc(issuer, condition=None):
    return allow(Principal={"Federated": f"arn:aws:iam::{OWN}:oidc-provider/{issuer}"},
                 Action="sts:AssumeRoleWithWebIdentity", Condition=condition or {})


def sub(value, op="StringLike", issuer=GH):
    return oidc(issuer, {op: {f"{issuer}:sub": value}})


class PublicAccess(unittest.TestCase):
    def test_write_is_high_and_read_is_medium(self):
        self.assertEqual(levels(bucket()), ["HIGH"])
        self.assertEqual(levels(bucket(principal={"AWS": "*"})), ["HIGH"])
        self.assertEqual(levels(bucket("s3:GetObject")), ["MEDIUM"])
        self.assertEqual(levels(bucket("s3:*")), ["HIGH"])

    def test_conditions_that_pin_the_caller(self):
        for cond in ({"StringEquals": {"aws:PrincipalOrgID": "o-abcdefghij"}},
                     {"StringEquals": {"AWS:SourceVpce": "vpce-1a2b3c"}},
                     {"IpAddress": {"aws:SourceIp": ["203.0.113.0/24", "2001:db8::/32"]}},
                     {"ArnLike": {"aws:SourceArn": f"arn:aws:cloudfront::{OWN}:distribution/*"}},
                     {"ForAnyValue:StringLike": {"aws:PrincipalOrgPaths": "o-abcdefghij/r-ab12/*"}}):
            self.assertEqual(levels(bucket(Condition=cond)), ["INFO"], cond)

    def test_conditions_that_do_not(self):
        for cond in ({"Bool": {"aws:SecureTransport": "true"}},
                     {"StringLike": {"aws:SourceVpc": "vpc-*"}},
                     {"StringLike": {"aws:Referer": "https://example.com/*"}},
                     {"IpAddress": {"aws:SourceIp": ["203.0.113.0/24", "0.0.0.0/0"]}},
                     {"IpAddress": {"aws:SourceIp": "0.0.0.0/1"}},
                     {"NotIpAddress": {"aws:SourceIp": "203.0.113.0/24"}},
                     {"StringNotEquals": {"aws:PrincipalOrgID": "o-abcdefghij"}},
                     {"StringEqualsIfExists": {"aws:PrincipalOrgID": "o-abcdefghij"}},
                     {"ForAllValues:StringEquals": {"aws:PrincipalAccount": OWN}}):
            self.assertEqual(levels(bucket(Condition=cond)), ["HIGH"], cond)

    def test_unknown_condition_is_left_to_a_person(self):
        found = review(bucket(Condition={"StringEquals": {"aws:PrincipalTag/team": "x"}}))
        self.assertEqual(found[0]["severity"], "MEDIUM")
        self.assertIn("aws:principaltag/team", found[0]["text"])

    def test_not_principal_and_deny(self):
        self.assertEqual(levels(allow(NotPrincipal={"AWS": OWN}, Action="s3:*", Resource="*")), ["HIGH"])
        deny = {"Effect": "Deny", "Principal": "*", "Action": "s3:*", "Resource": "*"}
        self.assertEqual(levels(deny), [])
        self.assertEqual(levels(bucket(), deny), ["HIGH", "INFO"])


class OtherPrincipals(unittest.TestCase):
    def trust(self, principal, **fields):
        return allow(Principal=principal, Action="sts:AssumeRole", **fields)

    def test_external_accounts(self):
        vendor = {"AWS": f"arn:aws:iam::{OTHER}:root"}
        ext = {"StringEquals": {"sts:ExternalId": "u-123"}}
        self.assertEqual(levels(self.trust(vendor)), ["MEDIUM"])
        self.assertEqual(levels(self.trust({"AWS": OTHER})), ["MEDIUM"])
        self.assertEqual(levels(self.trust(vendor, Condition=ext)), ["LOW"])
        self.assertEqual(levels(self.trust({"AWS": OWN})), [])
        self.assertEqual(levels(self.trust(vendor), own=()), ["INFO"])
        self.assertEqual(levels(bucket(principal=vendor)), ["LOW"])

    def test_role_open_to_everyone(self):
        self.assertEqual(levels(self.trust({"AWS": "*"})), ["HIGH"])

    def test_confused_deputy(self):
        sns = {"Service": "sns.amazonaws.com"}
        fixed = {"ArnLike": {"aws:SourceArn": f"arn:aws:sns:eu-west-1:{OWN}:orders"}}
        self.assertEqual(levels(bucket("sqs:SendMessage", sns)), ["MEDIUM"])
        self.assertEqual(levels(bucket("sqs:SendMessage", sns, Condition=fixed)), [])
        self.assertEqual(levels(self.trust({"Service": "ec2.amazonaws.com"})), [])


class Federation(unittest.TestCase):
    def test_github_subjects(self):
        for value, expected in (("*", ["HIGH"]), ("repo:*", ["HIGH"]), ("repo:acme*", ["HIGH"]),
                                ("repo:acme*/app:*", ["HIGH"]), ("repo:acme/*", ["MEDIUM"]),
                                ("repo:acme/app*", ["MEDIUM"]), ("repo:acme/app:*", ["LOW"]),
                                ("repo:acme/app:ref:refs/heads/main", []),
                                ("repo:acme/app:ref:refs/tags/*", []),
                                (["repo:acme/app:ref:refs/heads/main", "repo:*"], ["HIGH"])):
            self.assertEqual(levels(sub(value)), expected, value)

    def test_wildcard_in_stringequals_never_matches(self):
        self.assertEqual(levels(sub("repo:acme/*", "StringEquals")), ["INFO"])

    def test_github_without_sub(self):
        def claim(name, value):
            return levels(oidc(GH, {"StringEquals": {f"{GH}:{name}": value}}))
        self.assertEqual(claim("aud", "sts.amazonaws.com"), ["HIGH"])
        self.assertEqual(claim("ref", "refs/heads/main"), ["HIGH"])
        self.assertEqual(claim("repository", "acme/app"), [])
        self.assertEqual(claim("repository_id", "12345"), [])
        self.assertEqual(claim("repository_owner_id", "12345"), ["MEDIUM"])

    def test_the_tightest_sub_condition_counts(self):
        key = f"{GH}:sub"
        both = oidc(GH, {"StringLike": {key: "repo:*"}, "StringEquals": {key: "repo:acme/app:ref:refs/heads/main"}})
        self.assertEqual(levels(both), [])

    def test_other_issuers(self):
        self.assertEqual(levels(oidc("gitlab.com")), ["HIGH"])
        self.assertEqual(levels(sub("project_path:*", issuer="gitlab.com")), ["HIGH"])
        self.assertEqual(levels(sub("project_path:acme/app:*", issuer="gitlab.com")), ["LOW"])
        eks = "oidc.eks.eu-west-1.amazonaws.com/id/ABCDEF"
        self.assertEqual(levels(oidc(eks)), ["MEDIUM"])
        self.assertEqual(levels(sub("system:serviceaccount:a:b", "StringEquals", eks)), [])

    def test_cognito(self):
        def stmt(cond):
            return allow(Principal={"Federated": apt.COGNITO}, Action="sts:AssumeRoleWithWebIdentity", Condition=cond)
        aud = {"StringEquals": {f"{apt.COGNITO}:aud": "eu-west-1:pool"}}
        guest = {"ForAnyValue:StringLike": {f"{apt.COGNITO}:amr": "unauthenticated"}}
        self.assertEqual(levels(stmt({})), ["HIGH"])
        self.assertEqual(levels(stmt(aud)), [])
        self.assertEqual(levels(stmt({**aud, **guest})), ["INFO"])


class Identity(unittest.TestCase):
    def test_admin_is_one_finding(self):
        self.assertEqual(levels(allow(Action="*", Resource="*")), ["HIGH"])

    def test_escalation(self):
        found = review(allow(Action="iam:put*policy", Resource=f"arn:aws:iam::{OWN}:role/*"))
        self.assertEqual({f["severity"] for f in found}, {"HIGH"})
        self.assertIn("iam:PutRolePolicy", " ".join(f["text"] for f in found))
        self.assertEqual(levels(allow(Action="iam:PutRolePolicy", Resource=f"arn:aws:iam::{OWN}:role/app-x")), [])
        self.assertEqual(levels(allow(Action="iam:CreateAccessKey",
                                      Resource=f"arn:aws:iam::{OWN}:user/${{aws:username}}")), [])

    def test_passrole_across_statements(self):
        passrole = allow(Action="iam:PassRole", Resource="*")
        create = allow(Action="lambda:CreateFunction", Resource="*")
        self.assertEqual(levels(passrole), ["LOW"])
        self.assertEqual(levels(passrole, create), ["HIGH"])
        limited = {**passrole, "Condition": {"StringEquals": {"iam:PassedToService": "lambda.amazonaws.com"}}}
        self.assertEqual(levels(limited, create), ["MEDIUM"])

    def test_not_action(self):
        texts = " ".join(f["text"] for f in review(allow(NotAction="iam:*", Resource="*")))
        self.assertIn("NotAction", texts)
        self.assertNotIn("iam:PutRolePolicy", texts)
        self.assertIn("lambda:UpdateFunctionCode", texts)

    def test_account_wide_reads(self):
        self.assertEqual(levels(allow(Action="secretsmanager:GetSecretValue", Resource="*")), ["MEDIUM"])
        self.assertEqual(levels(allow(Action="s3:GetObject", Resource="arn:aws:s3:::one-bucket/*")), [])
        self.assertEqual(levels(allow(Action="s3:GetObject", Resource="arn:aws:s3:::*/*")), ["MEDIUM"])


class Input(unittest.TestCase):
    policy = {"Statement": [bucket()]}

    def test_policy_shapes(self):
        text = json.dumps(self.policy)
        for doc in (self.policy, {"Policy": text}, {"Attributes": {"Policy": text}},
                    {"PolicyVersion": {"Document": urllib.parse.quote(text)}}):
            result = apt.review_text(json.dumps(doc), "x")
            self.assertEqual([len(r["findings"]) for r in result], [1])

    def test_authorization_details(self):
        admin = {"Statement": allow(Action="*", Resource="*")}
        doc = {"Policies": [
            {"PolicyName": "old", "Arn": f"arn:aws:iam::{OWN}:policy/old", "PolicyVersionList": [
                {"IsDefaultVersion": False, "Document": admin},
                {"IsDefaultVersion": True, "Document": {"Statement": []}}]},
            {"PolicyName": "AdministratorAccess", "Arn": "arn:aws:iam::aws:policy/AdministratorAccess",
             "PolicyVersionList": [{"IsDefaultVersion": True, "Document": admin}]}],
            "UserDetailList": [{"UserName": "bob", "Arn": f"arn:aws:iam::{OWN}:user/bob", "UserPolicyList": [
                {"PolicyName": "inline", "PolicyDocument": admin}]}]}
        result = apt.review_text(json.dumps(doc), "x")
        self.assertEqual([(r["policy"], len(r["findings"])) for r in result], [("old", 0), ("bob/inline", 1)])

    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = apt.main(list(args))
        return code, out.getvalue(), err.getvalue()

    def test_cli_examples(self):
        code, out, _ = self.run_cli(EXAMPLES)
        self.assertEqual(code, 1)
        self.assertIn("github-deploy (trust policy)", out)
        self.assertIn(OTHER, out)
        code, out, _ = self.run_cli(EXAMPLES, "--json")
        self.assertEqual(len([json.loads(line) for line in out.splitlines()]), 3)

    def test_cli_bad_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "x.json")
            for text in ("not json", "{}", "[1]"):
                with open(path, "w", encoding="utf-8") as handle:
                    handle.write(text)
                code, _, err = self.run_cli(path)
                self.assertEqual(code, 2)
                self.assertIn("[!]", err)


if __name__ == "__main__":
    unittest.main()
