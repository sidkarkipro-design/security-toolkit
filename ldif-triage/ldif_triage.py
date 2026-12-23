#!/usr/bin/env python3
"""ldif-triage: find Active Directory weak spots in an ldapsearch dump.

Reads one or more LDIF files (ldapsearch or ldifde output), merges them per DN
and flags accounts and domain settings that deserve a closer look: roastable
accounts, risky delegation, readable passwords, weak policy, old systems.

Offline only: it reads files, it never talks to a domain controller.
"""
import argparse
import base64
import binascii
import json
import re
import sys
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone

SEVERITIES = ["HIGH", "MEDIUM", "LOW"]
CHECKS = [
    "asrep-roast", "constrained-delegation", "des-only", "kerberoast", "krbtgt-age", "machine-quota",
    "old-admin-password", "old-os", "password-in-text", "password-not-required", "password-policy",
    "rbcd", "readable-secret", "reversible-encryption", "unconstrained-delegation",
]
COLORS = {"HIGH": "\033[91m", "MEDIUM": "\033[93m", "LOW": "\033[94m"}

# userAccountControl bits
DISABLED = 0x2
PASSWD_NOTREQD = 0x20
REVERSIBLE = 0x80
TRUST_ACCOUNT = 0x800
WORKSTATION = 0x1000
DC = 0x2000
NEVER_EXPIRES = 0x10000
UNCONSTRAINED = 0x80000
DES_ONLY = 0x200000
NO_PREAUTH = 0x400000
PROTOCOL_TRANSITION = 0x1000000
RODC = 0x4000000

# pwdProperties bits
PWD_COMPLEXITY = 0x1
PWD_CLEARTEXT = 0x10

AES_TYPES = 0x18
LEGACY_TYPES = 0x7  # DES and RC4

SECRET_ATTRS = {
    "ms-mcs-admpwd": "LAPS password",
    "mslaps-password": "Windows LAPS password",
    "msds-managedpassword": "gMSA password blob",
    "userpassword": "userPassword value",
    "unixuserpassword": "unixUserPassword value",
}
TEXT_ATTRS = ["description", "info", "comment"]

# "Password: x", "pwd=x", "password is x" versus a mere mention of the word.
SECRET_ASSIGN = re.compile(r"\b(?:password|passwd|pwd|pass|pw)\b\s*(?:[:=]\s*|is\s+)\S+", re.I)
SECRET_WORD = re.compile(r"\b(?:password|passwd|pwd)\b", re.I)

# Out of extended support. Windows 10 is left out: it depends on edition and ESU.
OLD_OS = re.compile(r"Windows (?:NT|2000|XP|Vista|7|8|8\.1|Server\W+(?:2003|2008|2012))\b", re.I)


@dataclass
class Finding:
    severity: str
    check: str
    name: str
    detail: str
    dn: str


class LdifError(ValueError):
    pass


class Entry:
    """One directory object. Attribute names are case-insensitive."""

    def __init__(self, dn):
        self.dn = dn
        self.attrs = {}

    def add(self, attr, value):
        values = self.attrs.setdefault(attr.split(";")[0].lower(), [])
        if value not in values:
            values.append(value)

    def all(self, attr):
        return self.attrs.get(attr.lower(), [])

    def get(self, attr, default=""):
        values = self.all(attr)
        return values[0] if values else default

    def int(self, attr, default=0):
        try:
            return int(self.get(attr))
        except ValueError:
            return default

    @property
    def name(self):
        return self.get("sAMAccountName") or self.dn

    @property
    def uac(self):
        return self.int("userAccountControl")

    @property
    def classes(self):
        return {c.lower() for c in self.all("objectClass")}

    @property
    def is_domain(self):
        return "domaindns" in self.classes

    @property
    def is_computer(self):
        # gMSAs also count: their long random passwords are not worth roasting.
        return ("computer" in self.classes or self.uac & (WORKSTATION | DC | RODC) != 0
                or self.get("sAMAccountName").endswith("$"))

    @property
    def is_user(self):
        if self.is_computer or self.uac & TRUST_ACCOUNT:
            return False
        return "user" in self.classes or "useraccountcontrol" in self.attrs

    @property
    def enabled(self):
        return not self.uac & DISABLED

    @property
    def privileged(self):
        return self.int("adminCount") == 1


def decode_file(raw):
    """ldapsearch writes UTF-8, but PowerShell redirects and ldifde -u write UTF-16."""
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", "replace")
    return raw.decode("utf-8-sig", "replace")


def split_line(line):
    """Return (attribute, value) or None if the line is not an LDIF attribute."""
    attr, sep, value = line.partition(":")
    if not sep or not attr.strip():
        return None
    if value.startswith(":"):
        try:
            raw = base64.b64decode(value[1:].strip(), validate=True)
        except (binascii.Error, ValueError):
            return attr, value[1:].strip()
        try:
            return attr, raw.decode("utf-8")
        except UnicodeDecodeError:
            return attr, "0x" + raw.hex()
    if value.startswith("<"):  # URL reference, never followed
        return attr, "<external reference>"
    return attr, value.strip()


def parse_ldif(text):
    """Parse LDIF text into (entries, warnings)."""
    entries, warnings = [], []
    # A line starting with one space continues the line before it (RFC 2849).
    text = re.sub(r"\n ", "", text.replace("\r\n", "\n"))
    for block in re.split(r"\n[ \t]*\n", text):
        entry = None
        for line in block.split("\n"):
            pair = None if line.startswith("#") else split_line(line)
            if not pair:
                continue
            attr, value = pair
            if attr.lower() == "dn":
                entry = Entry(value)
                entries.append(entry)
            elif entry is not None:
                entry.add(attr, value)
            elif attr.lower() == "result" and not value.startswith("0"):
                warnings.append(f"the search ended with '{value}', so the dump is probably incomplete")
    return entries, warnings


def load(paths):
    """Read files ('-' is stdin) and merge entries that share a DN."""
    merged, warnings = {}, []
    for path in paths:
        if path == "-":
            raw = sys.stdin.buffer.read()
        else:
            with open(path, "rb") as fh:
                raw = fh.read()
        entries, notes = parse_ldif(decode_file(raw))
        if not entries:
            raise LdifError(f"{path}: no LDIF entries found")
        warnings += [f"{path}: {note}" for note in notes]
        for entry in entries:
            target = merged.setdefault(entry.dn.lower(), Entry(entry.dn))
            for attr, values in entry.attrs.items():
                for value in values:
                    target.add(attr, value)
    return list(merged.values()), warnings


def filetime(value):
    """Windows FILETIME (100 ns ticks since 1601) to datetime, or None if unset."""
    try:
        ticks = int(value)
        if ticks <= 0:
            return None
        return datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=ticks // 10)
    except (ValueError, OverflowError):
        return None


def age_days(entry, attr, now):
    when = filetime(entry.get(attr))
    return (now - when).days if when else None


def check_secrets(e, show):
    for attr, label in SECRET_ATTRS.items():
        if e.get(attr):
            shown = f": {e.get(attr)}" if show else " (value hidden)"
            yield "HIGH", "readable-secret", f"{label} is readable{shown}"
    for attr in TEXT_ATTRS:
        for value in e.all(attr):
            shown = f": {value}" if show else " (value hidden)"
            if SECRET_ASSIGN.search(value):
                yield "HIGH", "password-in-text", f"{attr} looks like it holds a password{shown}"
            elif SECRET_WORD.search(value):
                yield "LOW", "password-in-text", f"{attr} mentions a password{shown}"


def check_user(e, now, max_age):
    admin = ", adminCount=1" if e.privileged else ""
    if e.uac & NO_PREAUTH:
        yield "HIGH", "asrep-roast", f"Kerberos pre-authentication is not required{admin}"
    spns = e.all("servicePrincipalName")
    if spns and e.name.lower() != "krbtgt":
        types = e.int("msDS-SupportedEncryptionTypes")
        aes = ", AES only" if types & AES_TYPES and not types & LEGACY_TYPES else ""
        yield ("HIGH" if e.privileged else "MEDIUM"), "kerberoast", \
            f"user account with SPN {spns[0]}" + (f" (+{len(spns) - 1} more)" if spns[1:] else "") + aes + admin
    if e.uac & PASSWD_NOTREQD:
        yield "MEDIUM", "password-not-required", f"PASSWD_NOTREQD is set, password may be empty{admin}"
    if e.uac & REVERSIBLE:
        yield "MEDIUM", "reversible-encryption", f"password is stored with reversible encryption{admin}"
    if e.uac & DES_ONLY:
        yield "MEDIUM", "des-only", f"account is limited to DES Kerberos keys{admin}"
    if e.privileged:
        age = age_days(e, "pwdLastSet", now)
        if age is not None and age > max_age:
            never = ", set to never expire" if e.uac & NEVER_EXPIRES else ""
            yield "MEDIUM", "old-admin-password", f"adminCount=1 and password is {age} days old{never}"


def check_delegation(e):
    if e.uac & UNCONSTRAINED and not e.uac & (DC | RODC):
        yield "HIGH", "unconstrained-delegation", "trusted for unconstrained delegation and not a DC"
    targets = e.all("msDS-AllowedToDelegateTo")
    if targets:
        transition = e.uac & PROTOCOL_TRANSITION
        more = f" (+{len(targets) - 1} more)" if targets[1:] else ""
        yield ("HIGH" if transition else "MEDIUM"), "constrained-delegation", \
            f"can delegate to {targets[0]}{more}" + (" with protocol transition" if transition else "")
    if e.get("msDS-AllowedToActOnBehalfOfOtherIdentity"):
        yield "MEDIUM", "rbcd", "resource-based delegation is configured, check who is allowed"


def check_domain(e):
    quota = e.int("ms-DS-MachineAccountQuota")
    if quota > 0:
        yield "MEDIUM", "machine-quota", f"any domain user can join {quota} computers"
    if e.get("lockoutThreshold") == "0":
        yield "MEDIUM", "password-policy", "no account lockout"
    if e.get("minPwdLength") and e.int("minPwdLength") < 12:
        length = e.int("minPwdLength")
        yield ("MEDIUM" if length < 8 else "LOW"), "password-policy", f"minimum password length is {length}"
    if e.get("pwdProperties"):
        props = e.int("pwdProperties")
        if not props & PWD_COMPLEXITY:
            yield "LOW", "password-policy", "password complexity is off"
        if props & PWD_CLEARTEXT:
            yield "HIGH", "password-policy", "passwords are stored with reversible encryption"


def check_entry(e, now, max_age, show):
    if e.is_domain:
        yield from check_domain(e)
    # krbtgt is always disabled, so it is checked before the enabled filter.
    if e.name.lower() == "krbtgt":
        age = age_days(e, "pwdLastSet", now)
        if age is not None and age > 180:
            yield "LOW", "krbtgt-age", f"krbtgt password is {age} days old"
    yield from check_secrets(e, show)
    if not e.enabled:
        return
    if e.is_user:
        yield from check_user(e, now, max_age)
    yield from check_delegation(e)
    if e.is_computer and OLD_OS.search(e.get("operatingSystem")):
        yield "MEDIUM", "old-os", f"runs {e.get('operatingSystem')}"


def analyze(entries, now=None, max_age=365, show_secrets=False):
    now = now or datetime.now(timezone.utc)
    findings = [Finding(severity, check, e.name, detail, e.dn)
                for e in entries
                for severity, check, detail in check_entry(e, now, max_age, show_secrets)]
    findings.sort(key=lambda f: (SEVERITIES.index(f.severity), f.check, f.name.lower()))
    return findings


def coverage_notes(entries):
    """Missing attributes make checks silently pass, so say what was not seen."""
    seen = {attr for e in entries for attr in e.attrs}
    notes = []
    if "useraccountcontrol" not in seen:
        notes.append("no userAccountControl in the dump: account flags were not checked, "
                     "disabled accounts may be listed")
    if "serviceprincipalname" not in seen:
        notes.append("no servicePrincipalName in the dump: Kerberoasting was not checked")
    if "pwdlastset" not in seen:
        notes.append("no pwdLastSet in the dump: password age was not checked")
    if not any(e.is_domain for e in entries):
        notes.append("no domain object in the dump: password policy and machine quota were not checked")
    return notes


def clean(text):
    """Directory values are untrusted, keep control characters off the terminal."""
    return "".join(c if c.isprintable() else "?" for c in text)


def render_text(findings, color):
    lines = []
    for f in findings:
        label = f"[{f.severity}]"
        if color:
            label = f"{COLORS[f.severity]}{label}\033[0m"
        lines.append(f"{label} {f.check}: {clean(f.name)}\n    {clean(f.detail)}")
    return "\n".join(lines)


def parse_date(value):
    try:
        return datetime.strptime(value, "%Y-%m-%d").replace(tzinfo=timezone.utc)
    except ValueError:
        raise argparse.ArgumentTypeError("use YYYY-MM-DD")


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="ldif-triage", description="Find Active Directory weak spots in an ldapsearch dump (offline).")
    ap.add_argument("files", nargs="+", help="LDIF files, or - for stdin")
    ap.add_argument("-s", "--min-severity", choices=[s.lower() for s in SEVERITIES], default="low",
                    help="hide findings below this level")
    ap.add_argument("-c", "--check", action="append", choices=CHECKS, metavar="NAME",
                    help="only this check (repeatable): " + ", ".join(CHECKS))
    ap.add_argument("--names", action="store_true", help="print account names only, one per line")
    ap.add_argument("--json", action="store_true", help="print JSON lines")
    ap.add_argument("--show-secrets", action="store_true", help="print password values instead of hiding them")
    ap.add_argument("--max-age", type=int, default=365, metavar="DAYS",
                    help="age limit for privileged passwords (default 365)")
    ap.add_argument("--as-of", type=parse_date, metavar="YYYY-MM-DD",
                    help="date the dump was taken, for password ages (default today)")
    ap.add_argument("--no-color", action="store_true")
    args = ap.parse_args(argv)

    try:
        entries, warnings = load(args.files)
    except (OSError, LdifError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    limit = SEVERITIES.index(args.min_severity.upper())
    findings = [f for f in analyze(entries, args.as_of, args.max_age, args.show_secrets)
                if SEVERITIES.index(f.severity) <= limit and (not args.check or f.check in args.check)]

    for note in warnings + coverage_notes(entries):
        print(f"note: {clean(note)}", file=sys.stderr)
    if args.names:
        for name in sorted({clean(f.name) for f in findings}, key=str.lower):
            print(name)
    elif args.json:
        for f in findings:
            print(json.dumps(asdict(f)))
    else:
        if findings:
            print(render_text(findings, not args.no_color and sys.stdout.isatty()) + "\n")
        print(f"{len(entries)} objects, {len(findings)} findings, "
              f"{sum(f.severity == 'HIGH' for f in findings)} HIGH")
    return 1 if any(f.severity == "HIGH" for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
