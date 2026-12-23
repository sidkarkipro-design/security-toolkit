#!/usr/bin/env python3
"""sshd-lint: review an sshd_config, or the output of `sshd -T`. Reads files only."""
import argparse
import json
import re
import sys

ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}
DEFAULTS = {"permitrootlogin": "prohibit-password", "passwordauthentication": "yes",
            "permitemptypasswords": "no", "x11forwarding": "no", "maxauthtries": "6",
            "strictmodes": "yes", "ignorerhosts": "yes", "hostbasedauthentication": "no",
            "permituserenvironment": "no", "loglevel": "INFO"}
WEAK = {
    "ciphers": re.compile(r"(3des|arcfour|blowfish|cast128|-cbc)"),
    "macs": re.compile(r"(md5|hmac-sha1|umac-64)"),
    "kexalgorithms": re.compile(r"(group1-|group14-sha1|group-exchange-sha1)"),
}


def parse(text):
    """Return (global settings, [(match rule, settings)], [includes]).

    sshd uses the first value it finds, so later duplicates are ignored.
    """
    settings, matches, includes = {}, [], []
    current = settings
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = re.split(r"\s*=\s*|\s+", line, maxsplit=1)
        key = parts[0].lower()
        value = re.sub(r"\s+#.*$", "", parts[1]).strip().strip('"') if len(parts) > 1 else ""
        if key == "match":
            current = {}
            matches.append((value, current))
        elif key == "include":
            includes.append(value)
        else:
            current.setdefault(key, value)
    return settings, matches, includes


def review(settings, defaults=None):
    """Return [(severity, option, message)] for one block of settings."""
    values = {**(defaults or {}), **settings}
    out = []

    def value(key):
        return values.get(key, "").lower()

    def add(severity, option, message):
        out.append((severity, option, message))

    if value("permitemptypasswords") == "yes":
        add("HIGH", "PermitEmptyPasswords", "accounts without a password can log in")
    if value("permitrootlogin") == "yes":
        add("HIGH", "PermitRootLogin", "root can log in with a password")
    if value("passwordauthentication") == "yes":
        add("MEDIUM", "PasswordAuthentication", "passwords can be brute forced, prefer keys")
    if value("hostbasedauthentication") == "yes":
        add("MEDIUM", "HostbasedAuthentication", "trusts whole client machines")
    if value("ignorerhosts") == "no":
        add("MEDIUM", "IgnoreRhosts", "users can grant access through .rhosts")
    if value("strictmodes") == "no":
        add("MEDIUM", "StrictModes", "key files writable by others are accepted")
    if value("permituserenvironment") not in ("", "no"):
        add("MEDIUM", "PermitUserEnvironment", "users may bypass restrictions with variables")
    if value("x11forwarding") == "yes":
        add("LOW", "X11Forwarding", "turn it off if nobody needs it")
    if value("maxauthtries").isdigit() and int(value("maxauthtries")) > 6:
        add("LOW", "MaxAuthTries", f"{value('maxauthtries')} attempts per connection is a lot")
    if value("loglevel") in ("quiet", "fatal", "error"):
        add("MEDIUM", "LogLevel", "failed logins are not logged")
    for key, pattern in WEAK.items():
        listed = value(key)
        if listed.startswith("-"):  # a leading '-' removes algorithms
            continue
        weak = [a for a in listed.lstrip("+^").split(",") if pattern.search(a)]
        if weak:
            add("MEDIUM", key, "weak: " + ", ".join(weak))
    return sorted(out, key=lambda f: ORDER[f[0]])


def lint(text):
    settings, matches, includes = parse(text)
    out = [("global", *f) for f in review(settings, DEFAULTS)]
    for rule, block in matches:
        out += [(f"Match {rule}", *f) for f in review(block)]
    for name in includes:
        out.append(("global", "INFO", "Include", f"{name} is not read, use 'sshd -T' for the full picture"))
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description="Review an OpenSSH server configuration.")
    ap.add_argument("file", nargs="?", default="/etc/ssh/sshd_config",
                    help="config file, - for stdin (default: /etc/ssh/sshd_config)")
    ap.add_argument("--json", action="store_true", help="JSON lines output")
    args = ap.parse_args(argv)
    try:
        with (sys.stdin if args.file == "-" else open(args.file, encoding="utf-8")) as fh:
            found = lint(fh.read())
    except (OSError, UnicodeDecodeError) as err:
        ap.error(str(err))
    for where, severity, option, message in found:
        if args.json:
            print(json.dumps({"where": where, "severity": severity, "option": option,
                              "message": message}))
        else:
            print(f"[{severity}] {option}: {message}" + ("" if where == "global" else f"  ({where})"))
    if not found and not args.json:
        print("[OK] nothing weak found")
    return 1 if any(f[1] == "HIGH" for f in found) else 0


if __name__ == "__main__":
    sys.exit(main())
