#!/usr/bin/env python3
"""sectxt-check: validate a security.txt file against RFC 9116."""
import argparse
import json
import sys
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

UA = "sectxt-check/1.0"
KNOWN = {"contact", "expires", "encryption", "acknowledgments", "preferred-languages",
         "canonical", "policy", "hiring", "csaf"}
ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}


def parse(text):
    """Return ([(field, value)], [bad lines], signed)."""
    lines = text.lstrip("\ufeff").splitlines()
    signed = bool(lines) and lines[0].strip() == "-----BEGIN PGP SIGNED MESSAGE-----"
    if signed:
        body = lines[1:]
        while body and body[0].strip():  # armor headers such as "Hash: SHA512"
            body = body[1:]
        lines = []
        for line in body:
            if line.startswith("-----BEGIN PGP SIGNATURE"):
                break
            lines.append(line[2:] if line.startswith("- ") else line)
    fields, bad = [], []
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        name, sep, value = line.partition(":")
        if sep and value.strip() and " " not in name:
            fields.append((name.lower(), value.strip()))
        else:
            bad.append(line)
    return fields, bad, signed


def validate(text, url=None, now=None):
    now = now or datetime.now(timezone.utc)
    fields, bad, signed = parse(text)
    out = []

    def add(severity, message):
        out.append((severity, message))

    def values(name):
        return [v for k, v in fields if k == name]

    if not values("contact"):
        add("HIGH", "Contact is required and missing")
    for value in values("contact"):
        if not value.lower().startswith(("https://", "mailto:", "tel:")):
            add("MEDIUM", f"Contact must be an https:, mailto: or tel: URI: {value}")
    expires = values("expires")
    if len(expires) != 1:
        add("HIGH", f"Expires must appear exactly once, found {len(expires)}")
    else:
        try:
            when = datetime.fromisoformat(expires[0].upper().replace("Z", "+00:00"))
            if when.tzinfo is None:
                raise ValueError
        except ValueError:
            add("HIGH", f"Expires is not an RFC 3339 date: {expires[0]}")
        else:
            if when <= now:
                add("HIGH", f"file expired on {when.date()}")
            elif when - now > timedelta(days=366):
                add("LOW", "Expires is more than a year away")
    for name in ("encryption", "acknowledgments", "canonical", "policy", "hiring", "csaf"):
        for value in values(name):
            if value.lower().startswith("http://"):
                add("MEDIUM", f"{name} must use https: {value}")
    if len(values("preferred-languages")) > 1:
        add("MEDIUM", "Preferred-Languages may appear only once")
    if url and values("canonical") and url not in values("canonical"):
        add("MEDIUM", "the URL it was fetched from is not listed as Canonical")
    for name in sorted({k for k, _ in fields} - KNOWN):
        add("INFO", f"unknown field: {name}")
    for line in bad:
        add("MEDIUM", f"not a 'Field: value' line: {line[:60]}")
    if not signed:
        add("INFO", "not PGP signed (optional)")
    return sorted(out, key=lambda f: ORDER[f[0]])


def fetch(target, timeout=10):
    """Try the standard path, then the legacy one. Returns (url, text, findings)."""
    host = urlsplit(target if "://" in target else "https://" + target).netloc
    if not host:
        raise ValueError("no host in target")
    for path in ("/.well-known/security.txt", "/security.txt"):
        req = urllib.request.Request(f"https://{host}{path}", headers={"User-Agent": UA})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                extra = []
                if resp.headers.get_content_type() != "text/plain":
                    extra.append(("MEDIUM", "must be served as text/plain"))
                if path == "/security.txt":
                    extra.append(("LOW", "only at the legacy path, move it to /.well-known/"))
                return resp.geturl(), resp.read(65536).decode("utf-8", "replace"), extra
        except urllib.error.HTTPError as err:
            err.close()
    return None, None, [("HIGH", "no security.txt found")]


def main(argv=None):
    ap = argparse.ArgumentParser(description="Validate security.txt files (RFC 9116).")
    ap.add_argument("targets", nargs="*", help="domains to check")
    ap.add_argument("-f", "--file", help="check a local file, no network")
    ap.add_argument("--timeout", type=float, default=10)
    ap.add_argument("--json", action="store_true", help="JSON lines output")
    args = ap.parse_args(argv)
    if not args.targets and not args.file:
        ap.error("give a domain or -f FILE")
    failed = False
    for target in ([args.file] if args.file else []) + args.targets:
        try:
            if target == args.file:
                with open(target, encoding="utf-8", errors="replace") as fh:
                    findings = validate(fh.read())
            else:
                url, text, findings = fetch(target, args.timeout)
                if text is not None:
                    findings += validate(text, url)
        except (OSError, ValueError) as err:
            findings = [("HIGH", f"could not read it: {err}")]
        findings.sort(key=lambda f: ORDER[f[0]])
        failed |= any(s == "HIGH" for s, _ in findings)
        if args.json:
            print(json.dumps({"target": target, "findings": [
                {"severity": s, "message": m} for s, m in findings]}))
        else:
            print(f"== {target}")
            for severity, message in findings or [("OK", "valid")]:
                print(f"  [{severity}] {message}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
