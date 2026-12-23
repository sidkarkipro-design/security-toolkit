#!/usr/bin/env python3
"""scope-guard: keep only the targets you are allowed to test.

Reads a scope file and a target list, prints what is in scope. No network.
"""
import argparse
import ipaddress
import json
import re
import sys
from urllib.parse import urlsplit

HOST_RE = re.compile(r"^(?=.{1,253}$)[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?"
                     r"(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)*$")


def parse_scope(lines):
    """Return (include, exclude) rule lists. Raises ValueError on a bad rule."""
    include, exclude = [], []
    for number, line in enumerate(lines, 1):
        rule = line.split("#", 1)[0].strip().lower().rstrip(".")
        if not rule:
            continue
        bucket = include
        if rule.startswith("!"):
            bucket, rule = exclude, rule[1:].strip()
        try:
            bucket.append((rule, ipaddress.ip_network(rule, strict=False)))
            continue
        except ValueError:
            pass
        bare = rule[2:] if rule.startswith("*.") else rule
        if not HOST_RE.match(bare):
            raise ValueError(f"line {number}: use a domain, *.domain, IP or CIDR: {rule}")
        bucket.append((rule, None))
    return include, exclude


def parse_target(text):
    """Return an ip_network or a lowercase host name. Raises ValueError."""
    text = text.strip()
    try:
        return ipaddress.ip_network(text, strict=False)
    except ValueError:
        pass
    host = urlsplit(text if "://" in text else "//" + text).hostname or ""
    host = host.rstrip(".").lower()
    try:
        return ipaddress.ip_network(host)
    except ValueError:
        pass
    if not HOST_RE.match(host):
        raise ValueError("not a host, URL or IP")
    return host


def matches(target, rule, partial=False):
    """partial=True also matches when a range only overlaps the rule."""
    text, network = rule
    if isinstance(target, str):
        if network is not None:
            return False
        if text.startswith("*."):
            return target.endswith(text[1:])
        return target == text
    if network is None or network.version != target.version:
        return False
    return target.overlaps(network) if partial else target.subnet_of(network)


def decide(text, include, exclude):
    """Return (allowed, reason). Exclusions always win."""
    try:
        target = parse_target(text)
    except ValueError as err:
        return False, f"could not parse: {err}"
    for rule in exclude:
        if matches(target, rule, partial=True):
            return False, f"excluded by !{rule[0]}"
    for rule in include:
        if matches(target, rule):
            return True, f"matches {rule[0]}"
    return False, "no rule matches"


def main(argv=None):
    ap = argparse.ArgumentParser(description="Keep only in-scope targets.")
    ap.add_argument("targets", nargs="*", help="hosts, URLs, IPs or CIDRs (default: stdin)")
    ap.add_argument("-s", "--scope", required=True, help="scope file")
    ap.add_argument("-l", "--list", help="file with one target per line")
    ap.add_argument("-v", "--verbose", action="store_true", help="explain rejections on stderr")
    ap.add_argument("--json", action="store_true", help="JSON lines for every target")
    args = ap.parse_args(argv)
    try:
        with open(args.scope, encoding="utf-8") as fh:
            include, exclude = parse_scope(fh)
        targets = list(args.targets)
        if args.list:
            with open(args.list, encoding="utf-8") as fh:
                targets += fh.read().splitlines()
    except (OSError, ValueError) as err:
        ap.error(str(err))
    if not args.targets and not args.list:
        targets = sys.stdin.read().splitlines()
    rejected = 0
    for target in dict.fromkeys(t.strip() for t in targets if t.strip()):
        allowed, reason = decide(target, include, exclude)
        rejected += not allowed
        if args.json:
            print(json.dumps({"target": target, "in_scope": allowed, "reason": reason}))
        elif allowed:
            print(target)
        elif args.verbose:
            print(f"[skip] {target}  {reason}", file=sys.stderr)
    return 1 if rejected else 0


if __name__ == "__main__":
    sys.exit(main())
