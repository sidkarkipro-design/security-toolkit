#!/usr/bin/env python3
"""aws-policy-triage: find risky statements in saved AWS policies. Offline, never calls AWS."""
import argparse
import fnmatch
import ipaddress
import json
import os
import re
import sys
import urllib.parse

ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}
COLORS = {"HIGH": "\033[31m", "MEDIUM": "\033[33m", "LOW": "\033[36m", "INFO": "\033[90m"}
ACCOUNT = re.compile(r"^\d{12}$")

# Conditions on these keys tie a statement to a known caller when the value is fixed.
CALLER_KEYS = {
    "aws:principalorgid", "aws:principalorgpaths", "aws:principalaccount", "aws:principalarn",
    "aws:sourcearn", "aws:sourceaccount", "aws:sourceowner", "aws:sourceorgid", "aws:sourceorgpaths",
    "aws:sourcevpc", "aws:sourcevpce", "aws:sourceip", "aws:userid", "kms:calleraccount",
    "s3:dataaccesspointarn", "s3:dataaccesspointaccount",
}
SOURCE_KEYS = {"aws:sourcearn", "aws:sourceaccount", "aws:sourceowner", "aws:sourceorgid", "aws:sourceorgpaths"}
# The caller controls these, or they say nothing about who is calling.
USELESS_KEYS = {
    "aws:securetransport", "aws:useragent", "aws:referer", "aws:currenttime", "aws:epochtime",
    "aws:requestedregion", "s3:prefix", "s3:delimiter", "s3:max-keys", "s3:x-amz-acl",
    "s3:x-amz-server-side-encryption", "s3:signatureversion", "s3:tlsversion",
}

GITHUB = "token.actions.githubusercontent.com"
COGNITO = "cognito-identity.amazonaws.com"
# One issuer for every customer, so the trust policy has to say which customer.
SHARED_ISSUERS = {GITHUB, "gitlab.com", "app.terraform.io"}
# GitHub claims that name one repository or workflow. "ref", "environment" and "workflow" are
# not here: anyone can use the same branch or environment name in their own repository.
GITHUB_REPO_CLAIMS = ("repository", "repository_id", "job_workflow_ref")

ESCALATION = {
    "iam:CreatePolicyVersion": "rewrite a policy attached to itself",
    "iam:SetDefaultPolicyVersion": "switch a policy back to an older, wider version",
    "iam:AttachUserPolicy": "attach AdministratorAccess to a user",
    "iam:AttachRolePolicy": "attach AdministratorAccess to a role",
    "iam:AttachGroupPolicy": "attach AdministratorAccess to a group",
    "iam:PutUserPolicy": "write an inline admin policy on a user",
    "iam:PutRolePolicy": "write an inline admin policy on a role",
    "iam:PutGroupPolicy": "write an inline admin policy on a group",
    "iam:AddUserToGroup": "join a more privileged group",
    "iam:CreateAccessKey": "create access keys for another user",
    "iam:CreateLoginProfile": "set a console password for another user",
    "iam:UpdateLoginProfile": "reset another user's console password",
    "iam:UpdateAssumeRolePolicy": "make any role trust the attacker",
    "lambda:UpdateFunctionCode": "run code with the role of any existing function",
    "ssm:SendCommand": "run commands on every managed instance",
}
PASSROLE_WITH = ("lambda:CreateFunction", "ec2:RunInstances", "cloudformation:CreateStack", "ecs:RunTask",
                 "glue:CreateJob", "codebuild:CreateProject", "sagemaker:CreateNotebookInstance")
DATA_READS = ("secretsmanager:GetSecretValue", "ssm:GetParameter", "s3:GetObject", "dynamodb:Scan")


class PolicyError(Exception):
    pass


def as_list(value):
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def strings(value):
    return [("true" if v else "false") if isinstance(v, bool) else str(v) for v in as_list(value)]


# --- finding the policies in whatever the AWS CLI printed ---

def decode(text):
    """The CLI returns some policies as JSON strings, and raw API output is URL-encoded on top."""
    for candidate in (text, urllib.parse.unquote(text)):
        if candidate.lstrip().startswith("{"):
            try:
                return json.loads(candidate)
            except ValueError:
                pass
    return None


def name_of(node):
    for key in ("RoleName", "UserName", "GroupName", "PolicyName", "FunctionName", "Name"):
        if isinstance(node.get(key), str):
            return node[key]
    return ""


def find_policies(node, label="", owner=None):
    """Yield (label, owner account, policy) for each policy anywhere in the document."""
    if isinstance(node, str):
        node = decode(node)
    if isinstance(node, list):
        for item in node:
            yield from find_policies(item, label, owner)
    if not isinstance(node, dict):
        return
    if "Statement" in node:
        yield label, owner, node
        return
    arn = str(node.get("Arn") or node.get("PolicyArn") or "")
    if arn.startswith("arn:") and ":iam::aws:" in arn:
        return  # AWS managed, the customer can't change it
    parts = arn.split(":")
    if len(parts) > 5 and ACCOUNT.match(parts[4]):
        owner = parts[4]
    if node.get("IsDefaultVersion") is False:
        return  # an old version that is not in effect
    name = name_of(node)
    if name:
        label = f"{label}/{name}" if label else name
    for key, value in node.items():
        if isinstance(value, (dict, list, str)):
            here = f"{label} (trust policy)" if key == "AssumeRolePolicyDocument" else label
            yield from find_policies(value, here.strip(), owner)


# --- conditions ---

def conditions(stmt):
    """Yield (operator, key, values), operator and key in lower case."""
    block = stmt.get("Condition")
    if not isinstance(block, dict):
        return
    for operator, pairs in block.items():
        if isinstance(pairs, dict):
            for key, values in pairs.items():
                yield operator.lower(), key.lower(), strings(values)


def restricts(operator):
    """False for operators that are also true when the key is missing, or that only exclude values."""
    if "foranyvalue:" in operator:
        operator = operator.split(":", 1)[1]
    return not (operator.startswith("forallvalues:") or operator.endswith("ifexists")
                or "not" in operator or operator == "null")


def broad_range(value):
    try:
        net = ipaddress.ip_network(value, strict=False)
    except ValueError:
        return True
    return net.prefixlen < (8 if net.version == 4 else 32)


def fixed(key, value):
    """True if a condition value pins the caller down, close to how S3 decides what is public."""
    if key == "aws:sourceip":
        return not broad_range(value)
    if "${" in value:
        return False
    if "*" not in value and "?" not in value:
        return bool(value)
    parts = value.split(":")
    if parts[0] == "arn" and len(parts) > 5 and ACCOUNT.match(parts[4]):
        return True
    return key.endswith("orgpaths") and bool(re.match(r"o-[a-z0-9]{10,32}/", value))


def pinned(stmt, keys):
    return any(key in keys and restricts(op) and values and all(fixed(key, v) for v in values)
               for op, key, values in conditions(stmt))


def unknown_keys(stmt):
    """Condition keys that may or may not limit the caller, for a person to judge."""
    return sorted({key for op, key, _ in conditions(stmt)
                   if restricts(op) and key not in USELESS_KEYS and key not in CALLER_KEYS})


# --- actions and resources ---

def allows(stmt, action):
    def hit(patterns):
        return any(fnmatch.fnmatchcase(action.lower(), p.lower().replace("[", "[[]")) for p in patterns)
    if "NotAction" in stmt:
        return not hit(strings(stmt["NotAction"]))
    return hit(strings(stmt.get("Action")))


def wide(stmt):
    """True if the statement covers every resource of a type, such as * or role/*."""
    if "NotResource" in stmt:
        return True
    for res in strings(stmt.get("Resource")):
        tail = res.split(":", 5)[-1] if res.startswith("arn:") else res
        if ":s3:::" in res and not tail.startswith("*"):
            continue  # bucket/* is one bucket, unlike role/*
        if re.match(r"^([a-z-]+[/:])?\*+(/\*+)?$", tail):
            return True
    return False


def read_only_s3(stmt):
    actions = strings(stmt.get("Action"))
    return bool(actions) and all(re.match(r"s3:(get|list)", a, re.I) for a in actions)


def short(items, limit=3):
    items = list(items)
    return ", ".join(items[:limit]) + (f" and {len(items) - limit} more" if len(items) > limit else "")


def principal_account(value):
    if ACCOUNT.match(value):
        return value
    parts = value.split(":")
    return parts[4] if len(parts) > 5 and ACCOUNT.match(parts[4]) else None


class Review:
    def __init__(self, policy, own_accounts=()):
        self.statements = [s for s in as_list(policy.get("Statement")) if isinstance(s, dict)]
        self.own = set(own_accounts)
        self.findings = []

    def add(self, severity, where, text):
        item = {"severity": severity, "statement": where, "text": text}
        if item not in self.findings:
            self.findings.append(item)

    def run(self):
        identity = []
        for index, stmt in enumerate(self.statements, 1):
            where = str(stmt.get("Sid") or f"#{index}")
            if stmt.get("Effect") != "Allow":
                continue
            if "NotPrincipal" in stmt:
                self.add("HIGH", where, "Allow with NotPrincipal: everyone except the listed principals gets access")
            elif "Principal" in stmt:
                self.principal(where, stmt)
            else:
                identity.append((where, stmt))
        self.identity(identity)
        if self.findings and any(s.get("Effect") == "Deny" for s in self.statements):
            self.add("INFO", "-", "the policy also has Deny statements, which are not evaluated here")
        self.findings.sort(key=lambda f: ORDER[f["severity"]])
        return self.findings

    # resource policies and role trust policies

    def principal(self, where, stmt):
        principal = stmt["Principal"]
        if isinstance(principal, str):
            principal = {"AWS": principal}
        if not isinstance(principal, dict):
            return
        trust = any(a.lower().startswith("sts:") for a in strings(stmt.get("Action")))
        aws = strings(principal.get("AWS"))
        if "*" in aws:
            self.public(where, stmt, trust)
        self.external(where, stmt, trust, [p for p in aws if p != "*"])
        services = strings(principal.get("Service"))
        if services and not trust and not pinned(stmt, CALLER_KEYS):
            self.add("MEDIUM", where, f"{short(services)} can act here for any AWS customer (confused deputy), "
                                      "no aws:SourceArn or aws:SourceAccount condition")
        for provider in strings(principal.get("Federated")):
            self.federated(where, stmt, provider)

    def public(self, where, stmt, trust):
        what = "any AWS account can assume this role" if trust else \
            f"anyone can call {short(strings(stmt.get('Action')) or ['everything except NotAction'])}"
        if pinned(stmt, CALLER_KEYS):
            self.add("INFO", where, "Principal is * but a condition limits who can call")
            return
        unknown = unknown_keys(stmt)
        if unknown:
            self.add("MEDIUM", where, f"{what}, limited only by {short(unknown)}: check it by hand")
        elif read_only_s3(stmt):
            self.add("MEDIUM", where, f"{what}: public read, confirm it is meant to be public")
        else:
            self.add("HIGH", where, what)

    def external(self, where, stmt, trust, principals):
        accounts = {}
        for value in principals:
            account = principal_account(value)
            if account and account not in self.own:
                accounts.setdefault(account, value)
        if not accounts:
            return
        names = short(sorted(accounts))
        if not self.own:
            self.add("INFO", where, f"gives access to account {names}, pass --account to mark your own")
        elif trust and not any(key == "sts:externalid" and restricts(op) and "*" not in values
                               for op, key, values in conditions(stmt)):
            self.add("MEDIUM", where, f"external account {names} can assume this role without an ExternalId, "
                                      "a problem if it belongs to a vendor")
        else:
            self.add("LOW", where, f"external account {names} has access, confirm it is still needed")

    def federated(self, where, stmt, provider):
        issuer = provider.split("oidc-provider/", 1)[-1].lower()
        claims = {}
        for op, key, values in conditions(stmt):
            if key.startswith(issuer + ":") and restricts(op):
                claims.setdefault(key[len(issuer) + 1:], []).append((op, values))

        if issuer == COGNITO:
            if "aud" not in claims:
                self.add("HIGH", where, "any Cognito identity pool in any account can assume this role, no aud condition")
            if any("unauthenticated" in values for _, values in claims.get("amr", [])):
                self.add("INFO", where, "role for Cognito guests: anyone with the identity pool ID gets its permissions")
            return
        if issuer in SHARED_ISSUERS:
            if "sub" in claims:
                # Several sub conditions are ANDed, so the tightest one counts.
                ranked = [self.subject(issuer, op, values) for op, values in claims["sub"]]
                worst = max(ranked, key=lambda r: ORDER[r[0]] if r else len(ORDER))
                if worst and not (issuer == GITHUB and self.repo_claim(claims)):
                    self.add(worst[0], where, worst[1])
            elif issuer == GITHUB and self.repo_claim(claims):
                return
            elif issuer == GITHUB and "repository_owner_id" in claims:
                self.add("MEDIUM", where, "every repository of one GitHub owner can assume this role")
            else:
                self.add("HIGH", where, f"anyone with an account on {issuer} can assume this role, no sub condition")
        elif ".amazonaws.com/id/" in issuer and issuer.startswith("oidc.eks.") and "sub" not in claims:
            self.add("MEDIUM", where, "any service account in the EKS cluster can assume this role, no sub condition")

    @staticmethod
    def repo_claim(claims):
        """A repository claim with a fixed owner and name. Only the part after them may be a wildcard."""
        return any(all(re.match(r"^(\d+|[^/*?]+/[^/*?]+(/.*)?)$", v) for v in values)
                   for name in GITHUB_REPO_CLAIMS for _, values in claims.get(name, []))

    @staticmethod
    def subject(issuer, op, values):
        """Rate the widest sub value of one condition. None means it is specific enough."""
        worst = None
        for value in values:
            found = None
            cut = re.split(r"[*?]", value, maxsplit=1)[0]
            if cut == value:
                continue
            if "like" not in op:
                found = ("INFO", f"sub {value} is compared literally by {op}, the wildcard never matches")
            elif issuer == GITHUB:
                match = re.match(r"^repo:([^/]+)/([^:]*)(:?)(.*)$", cut)
                if not match:
                    found = ("HIGH", f"sub {value} also matches GitHub owners that an attacker can register")
                elif not match[3]:
                    found = ("MEDIUM", f"sub {value} matches more than one repository of {match[1]}")
                elif not match[4]:
                    found = ("LOW", f"sub {value} allows every branch, tag, environment and pull_request workflow")
            elif not re.search(r"[:/]", cut.split(":", 1)[-1] if ":" in cut else ""):
                found = ("HIGH", f"sub {value} is not tied to one group or organization on {issuer}")
            else:
                found = ("LOW", f"sub {value} has a wildcard, check what else it matches")
            if found and (worst is None or ORDER[found[0]] < ORDER[worst[0]]):
                worst = found
        return worst

    # identity policies

    def identity(self, items):
        for where, stmt in items:
            if "*" in strings(stmt.get("Resource")) and not stmt.get("Condition") \
                    and {"*", "*:*"} & set(strings(stmt.get("Action"))):
                self.add("HIGH", where, "full administrator: every action on every resource")
                return  # nothing below adds to that
        for where, stmt in items:
            if not wide(stmt):
                continue
            severity, note = ("MEDIUM", ", has conditions: check them") if stmt.get("Condition") else ("HIGH", "")
            if "NotAction" in stmt:
                self.add("MEDIUM", where, "Allow with NotAction: also grants every service AWS adds later")
            hits = [a for a in ESCALATION if allows(stmt, a)]
            if len(hits) > 3:
                self.add(severity, where, f"privilege escalation: {short(hits)}{note}")
            else:
                for action in hits:
                    self.add(severity, where, f"privilege escalation: {action} can {ESCALATION[action]}{note}")
            if allows(stmt, "iam:PassRole"):
                launch = [a for a in PASSROLE_WITH if any(allows(other, a) for _, other in items)]
                if launch:
                    self.add(severity, where, f"privilege escalation: iam:PassRole on any role with {short(launch)}{note}")
                else:
                    self.add("LOW", where, "iam:PassRole on any role, risky together with a policy that starts compute")
            if allows(stmt, "sts:AssumeRole"):
                self.add("MEDIUM", where, "can assume every role that trusts this account" + note)
            reads = [a for a in DATA_READS if allows(stmt, a)]
            if reads:
                self.add("MEDIUM", where, f"reads data account-wide: {short(reads)}{note}")


def load(text):
    try:
        return json.loads(text.lstrip("\ufeff"))
    except (ValueError, RecursionError) as err:
        raise PolicyError(f"not valid JSON ({err})")


def sources(paths):
    for path in paths:
        if os.path.isdir(path):
            for folder, _, names in sorted(os.walk(path)):
                for name in sorted(names):
                    if name.lower().endswith(".json"):
                        yield os.path.join(folder, name)
        else:
            yield path


def review_text(text, name, accounts=()):
    found = list(find_policies(load(text)))
    if not found:
        raise PolicyError("no policy found (nothing with a Statement)")
    return [{"source": name, "policy": label, "findings": Review(policy, set(accounts) | ({owner} if owner else set())).run()}
            for label, owner, policy in found]


def show(result, limit, color):
    shown = [f for f in result["findings"] if ORDER[f["severity"]] <= limit]
    if not shown:
        return
    print(result["source"] + (f"  {result['policy']}" if result["policy"] else ""))
    for item in shown:
        sev = item["severity"]
        label = f"{COLORS[sev]}{sev:<6}\033[0m" if color else f"{sev:<6}"
        print(f"  {label} [{item['statement']}] {item['text']}")
    print()


def account_id(value):
    if not ACCOUNT.match(value):
        raise argparse.ArgumentTypeError("an account ID has 12 digits")
    return value


def main(argv=None):
    ap = argparse.ArgumentParser(description="Find risky statements in saved AWS policies. Offline.")
    ap.add_argument("paths", nargs="+", help="JSON files, folders, or - for stdin")
    ap.add_argument("--account", action="append", default=[], type=account_id, metavar="ID",
                    help="an account ID of the target, repeat for more (others count as external)")
    ap.add_argument("--min-severity", choices=[s.lower() for s in ORDER], default="low",
                    help="hide findings below this level (default: low)")
    ap.add_argument("--json", action="store_true", help="one JSON object per policy, ignores --min-severity")
    ap.add_argument("--no-color", action="store_true")
    args = ap.parse_args(argv)

    results, failed = [], False
    for path in sources(args.paths):
        try:
            if path == "-":
                text = sys.stdin.read()
            else:
                with open(path, encoding="utf-8") as handle:
                    text = handle.read()
            results += review_text(text, "stdin" if path == "-" else path, args.account)
        except (OSError, UnicodeDecodeError, PolicyError) as err:
            print(f"[!] {path}: {err}", file=sys.stderr)
            failed = True

    limit = ORDER[args.min_severity.upper()]
    for result in results:
        if args.json:
            print(json.dumps(result))
        else:
            show(result, limit, sys.stdout.isatty() and not args.no_color)
    everything = [f["severity"] for r in results for f in r["findings"]]
    if results and not args.json:
        counts = ", ".join(f"{everything.count(s)} {s}" for s in ORDER)
        print(f"{len(results)} policies reviewed: {counts}")
    if "HIGH" in everything:
        return 1
    return 2 if failed or not results else 0


if __name__ == "__main__":
    sys.exit(main())
