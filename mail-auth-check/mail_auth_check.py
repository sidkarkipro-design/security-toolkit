#!/usr/bin/env python3
"""mail-auth-check: review SPF and DMARC records and explain what is weak."""
import argparse
import json
import re
import shlex
import subprocess
import sys

ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}
DOMAIN = re.compile(r"^(?=.{4,253}$)([a-z0-9_]([a-z0-9_-]*[a-z0-9])?\.)+[a-z0-9-]{2,}$", re.I)
LOOKUPS = {"include", "a", "mx", "ptr", "exists", "redirect"}


def check_spf(records):
    spf = [r for r in records if r.lower().split(" ")[0] == "v=spf1"]
    if not spf:
        return [("MEDIUM", "SPF", "no record")]
    if len(spf) > 1:
        return [("HIGH", "SPF", f"{len(spf)} records, receivers treat that as an error")]
    out = []
    terms = spf[0].lower().split()[1:]
    last = next((t for t in terms if t.lstrip("+-~?") == "all"), None)
    if last in ("all", "+all"):
        out.append(("HIGH", "SPF", "+all lets any server send as this domain"))
    elif last == "?all":
        out.append(("MEDIUM", "SPF", "?all is neutral and gives no protection"))
    elif last == "~all":
        out.append(("INFO", "SPF", "~all is a soft fail, fine together with DMARC enforcement"))
    elif last is None and not any(t.startswith("redirect=") for t in terms):
        out.append(("MEDIUM", "SPF", "no 'all' at the end, unknown senders are neutral"))
    names = [re.split(r"[:/=]", t.lstrip("+-~?"))[0] for t in terms]
    count = sum(n in LOOKUPS for n in names)
    if count > 10:
        out.append(("HIGH", "SPF", f"{count} DNS lookups at the top level, the limit is 10"))
    if "ptr" in names:
        out.append(("LOW", "SPF", "ptr is slow and deprecated"))
    return out


def check_dmarc(records):
    dmarc = [r for r in records if re.match(r"v\s*=\s*DMARC1\s*(;|$)", r)]
    if not dmarc:
        return [("HIGH", "DMARC", "no record, spoofed mail is not rejected")]
    if len(dmarc) > 1:
        return [("HIGH", "DMARC", f"{len(dmarc)} records, receivers ignore all of them")]
    tags = {}
    for part in dmarc[0].split(";"):
        key, sep, value = part.partition("=")
        if sep:
            tags[key.strip().lower()] = value.strip()
    out = []
    policy = tags.get("p", "").lower()
    if policy == "none":
        out.append(("MEDIUM", "DMARC", "p=none only monitors, nothing is blocked"))
    elif policy not in ("quarantine", "reject"):
        out.append(("HIGH", "DMARC", "p= is missing or invalid"))
    elif tags.get("sp", "").lower() == "none":
        out.append(("MEDIUM", "DMARC", "sp=none leaves subdomains unprotected"))
    if tags.get("pct", "100") != "100":
        out.append(("LOW", "DMARC", f"pct={tags['pct']} applies the policy to part of the mail"))
    if "rua" not in tags:
        out.append(("LOW", "DMARC", "no rua= address, you get no reports"))
    return out


def parse_dig(output):
    """Each line is one TXT record, split into quoted chunks that must be joined."""
    return ["".join(shlex.split(line)) for line in output.splitlines() if line.startswith('"')]


def lookup(name):
    done = subprocess.run(["dig", "+short", "TXT", name], capture_output=True, text=True, timeout=20)
    if done.returncode:
        raise OSError(done.stdout.strip() or done.stderr.strip() or "dig failed")
    return parse_dig(done.stdout)


def check_domain(domain):
    if not DOMAIN.match(domain):
        raise ValueError(f"not a domain: {domain}")
    return check_spf(lookup(domain)) + check_dmarc(lookup("_dmarc." + domain))


def main(argv=None):
    ap = argparse.ArgumentParser(description="Review SPF and DMARC records.")
    ap.add_argument("domains", nargs="*", help="domains to look up (needs dig)")
    ap.add_argument("--spf", help="check this SPF record, no network")
    ap.add_argument("--dmarc", help="check this DMARC record, no network")
    ap.add_argument("--json", action="store_true", help="JSON lines output")
    args = ap.parse_args(argv)
    if not args.domains and args.spf is None and args.dmarc is None:
        ap.error("give a domain, --spf or --dmarc")
    results = []
    pasted = []
    if args.spf is not None:
        pasted += check_spf([args.spf])
    if args.dmarc is not None:
        pasted += check_dmarc([args.dmarc])
    if args.spf is not None or args.dmarc is not None:
        results.append(("record", pasted))
    for domain in args.domains:
        try:
            results.append((domain, check_domain(domain)))
        except (OSError, ValueError, subprocess.TimeoutExpired) as err:
            results.append((domain, [("HIGH", "lookup", str(err))]))
    for name, found in results:
        found.sort(key=lambda f: ORDER[f[0]])
        if args.json:
            print(json.dumps({"target": name, "findings": [
                {"severity": s, "record": r, "message": m} for s, r, m in found]}))
        else:
            print(f"== {name}")
            for severity, record, message in found or [("OK", "all", "nothing weak found")]:
                print(f"  [{severity}] {record}: {message}")
    return 1 if any(f[0] == "HIGH" for _, found in results for f in found) else 0


if __name__ == "__main__":
    sys.exit(main())
