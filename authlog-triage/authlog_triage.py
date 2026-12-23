#!/usr/bin/env python3
"""authlog-triage: summarise SSH logins in auth.log and flag likely break-ins."""
import argparse
import gzip
import json
import re
import sys

ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
SSHD = re.compile(r"\bsshd(?:-session)?(?:\[\d+\])?: (.*)$")
REPEATED = re.compile(r"^message repeated (\d+) times: \[ ?(.*?)\]$")
# User names are attacker controlled. The greedy (.*) makes the LAST "from" win,
# so a login name such as "x from 192.0.2.1" can't fake the source address.
FAILED = re.compile(r"^Failed (\S+) for (invalid user )?(.*) from (\S+) port \d+(?: ssh2.*)?$")
INVALID = re.compile(r"^Invalid user (.*) from (\S+)(?: port \d+)?$")
ACCEPTED = re.compile(r"^Accepted (\S+) for (.*) from (\S+) port \d+(?: ssh2.*)?$")


class Source:
    def __init__(self):
        self.failed = 0
        self.invalid = 0
        self.users = set()
        self.logins = []  # (user, method, failures seen before it)

    @property
    def failures(self):
        # A bad user name logs both "Invalid user" and "Failed password".
        return max(self.failed, self.invalid)


def analyse(lines):
    """Return {ip: Source}."""
    sources = {}
    for line in lines:
        found = SSHD.search(line.rstrip("\r\n"))
        if not found:
            continue
        message, count = found.group(1), 1
        repeated = REPEATED.match(message)
        if repeated:
            count, message = int(repeated.group(1)), repeated.group(2)
        m = FAILED.match(message)
        if m:
            src = sources.setdefault(m.group(4), Source())
            src.failed += count
            src.users.add(m.group(3))
            continue
        m = INVALID.match(message)
        if m:
            src = sources.setdefault(m.group(2), Source())
            src.invalid += count
            src.users.add(m.group(1))
            continue
        m = ACCEPTED.match(message)
        if m:
            src = sources.setdefault(m.group(3), Source())
            src.logins.append((m.group(2), m.group(1), src.failures))
    return sources


def findings(sources, threshold=10):
    out = []
    for ip, src in sources.items():
        def add(severity, message, ip=ip):
            out.append({"severity": severity, "ip": ip, "message": message})
        for user, method, before in dict.fromkeys(src.logins):
            if before >= threshold:
                add("HIGH", f"login as {user!r} ({method}) after {before} failures")
            if user == "root" and method == "password":
                add("MEDIUM", "root logged in with a password")
        if src.failures >= threshold:
            add("MEDIUM", f"{src.failures} failed attempts, {len(src.users)} user name(s)")
        elif src.failures:
            add("LOW", f"{src.failures} failed attempt(s)")
    return sorted(out, key=lambda f: ORDER[f["severity"]])


def read_lines(path):
    if path == "-":
        yield from sys.stdin
        return
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rt", encoding="utf-8", errors="replace") as fh:
        yield from fh


def main(argv=None):
    ap = argparse.ArgumentParser(description="Summarise SSH logins and flag likely break-ins.")
    ap.add_argument("logs", nargs="+", help="auth.log files, oldest first (.gz works, - for stdin)")
    ap.add_argument("-n", "--threshold", type=int, default=10,
                    help="failures that count as brute force (default 10)")
    ap.add_argument("--all", action="store_true", help="show LOW findings too")
    ap.add_argument("--json", action="store_true", help="JSON lines output")
    args = ap.parse_args(argv)
    try:
        sources = analyse(line for path in args.logs for line in read_lines(path))
    except (OSError, EOFError) as err:
        ap.error(str(err))
    found = findings(sources, max(1, args.threshold))
    for f in found:
        if f["severity"] == "LOW" and not args.all:
            continue
        print(json.dumps(f) if args.json else f"[{f['severity']}] {f['ip']}  {f['message']}")
    if not args.json:
        print(f"{len(sources)} source(s), {sum(s.failures for s in sources.values())} failures, "
              f"{sum(len(s.logins) for s in sources.values())} logins", file=sys.stderr)
    return 1 if any(f["severity"] == "HIGH" for f in found) else 0


if __name__ == "__main__":
    sys.exit(main())
