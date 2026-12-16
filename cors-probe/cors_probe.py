#!/usr/bin/env python3
"""
cors-probe - check endpoints for common CORS misconfigurations.

Sends a handful of crafted Origin headers to each URL and looks at what
comes back in Access-Control-Allow-Origin / Access-Control-Allow-Credentials.
Only point this at targets you are authorized to test.
"""

import argparse
import concurrent.futures as cf
import json
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request

UA = "cors-probe/1.0 (+authorized security testing)"

SEVERITY_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}


def build_origins(url, attacker):
    """Return (label, origin) pairs worth trying for this URL."""
    host = urllib.parse.urlsplit(url).hostname or ""
    scheme = urllib.parse.urlsplit(url).scheme or "https"
    parts = host.split(".")
    root = ".".join(parts[-2:]) if len(parts) >= 2 else host

    return [
        ("arbitrary origin", f"https://{attacker}"),
        ("null origin", "null"),
        ("prefix match bypass", f"{scheme}://{host}.{attacker}"),
        ("suffix match bypass", f"{scheme}://{attacker.split('.')[0]}{root}"),
        ("unescaped dot", f"{scheme}://{host.replace('.', 'x', 1)}" if "." in host else None),
        ("subdomain (trusted?)", f"{scheme}://cors-probe-test.{root}"),
        ("http downgrade", f"http://{host}"),
        ("underscore trick", f"{scheme}://{host}_.{attacker}"),
    ]


def probe(url, origin, timeout, insecure, method):
    req = urllib.request.Request(url, method=method)
    req.add_header("Origin", origin)
    req.add_header("User-Agent", UA)
    if method == "OPTIONS":
        req.add_header("Access-Control-Request-Method", "GET")
    ctx = ssl._create_unverified_context() if insecure else None
    try:
        resp = urllib.request.urlopen(req, timeout=timeout, context=ctx)
        status, headers = resp.status, resp.headers
    except urllib.error.HTTPError as e:
        status, headers = e.code, e.headers
    except Exception as e:  # network errors, timeouts, bad certs
        return {"error": str(e)}
    return {
        "status": status,
        "acao": headers.get("Access-Control-Allow-Origin"),
        "acac": (headers.get("Access-Control-Allow-Credentials") or "").lower() == "true",
        "vary_origin": "origin" in (headers.get("Vary") or "").lower(),
    }


def judge(label, origin, res):
    """Decide whether a response is interesting. Returns severity or None."""
    acao = res.get("acao")
    if not acao:
        return None
    creds = res.get("acac")
    if acao == "*":
        # wildcard + credentials is rejected by browsers, but still worth a note
        return "LOW" if creds else "INFO"
    if acao != origin:
        return None
    # the server reflected our origin back
    if label in ("subdomain (trusted?)", "http downgrade"):
        return "MEDIUM" if creds else "LOW"
    return "HIGH" if creds else "MEDIUM"


def scan_url(url, args):
    findings = []
    seen_wildcard = False
    for label, origin in build_origins(url, args.attacker):
        if origin is None:
            continue
        res = probe(url, origin, args.timeout, args.insecure, args.method)
        if "error" in res:
            findings.append({"url": url, "test": label, "origin": origin,
                             "severity": "ERROR", "detail": res["error"]})
            break  # host unreachable, no point hammering it
        sev = judge(label, origin, res)
        if sev is None:
            continue
        if res["acao"] == "*":
            if seen_wildcard:
                continue
            seen_wildcard = True
        findings.append({
            "url": url, "test": label, "origin": origin, "severity": sev,
            "status": res["status"], "acao": res["acao"],
            "credentials": res["acac"], "vary_origin": res["vary_origin"],
        })
    return findings


def read_targets(args):
    targets = list(args.url or [])
    if args.list:
        fh = sys.stdin if args.list == "-" else open(args.list, encoding="utf-8")
        with fh:
            targets += [ln.strip() for ln in fh if ln.strip() and not ln.startswith("#")]
    out = []
    for t in targets:
        if not t.startswith(("http://", "https://")):
            t = "https://" + t
        out.append(t)
    return list(dict.fromkeys(out))  # dedupe, keep order


COLORS = {"HIGH": "\033[91m", "MEDIUM": "\033[93m", "LOW": "\033[94m",
          "INFO": "\033[90m", "ERROR": "\033[95m"}


def print_finding(f, color):
    sev = f["severity"]
    tag = f"{COLORS.get(sev, '')}[{sev}]\033[0m" if color else f"[{sev}]"
    if sev == "ERROR":
        print(f"{tag} {f['url']} -> {f['detail']}")
        return
    extra = " +credentials" if f["credentials"] else ""
    print(f"{tag} {f['url']}  {f['test']}: Origin {f['origin']} -> ACAO {f['acao']}{extra}")


def main():
    ap = argparse.ArgumentParser(
        description="Probe URLs for CORS misconfigurations (authorized testing only).")
    ap.add_argument("url", nargs="*", help="target URL(s)")
    ap.add_argument("-l", "--list", help="file with one URL per line ('-' for stdin)")
    ap.add_argument("-a", "--attacker", default="evil-cors-probe.com",
                    help="domain used as the 'attacker' origin (default: %(default)s)")
    ap.add_argument("-m", "--method", default="GET", choices=["GET", "OPTIONS", "HEAD"])
    ap.add_argument("-t", "--threads", type=int, default=5)
    ap.add_argument("--timeout", type=float, default=8)
    ap.add_argument("-k", "--insecure", action="store_true", help="skip TLS verification")
    ap.add_argument("--json", action="store_true", help="output JSON lines")
    ap.add_argument("--no-color", action="store_true")
    args = ap.parse_args()

    targets = read_targets(args)
    if not targets:
        ap.error("give me at least one URL (or -l file)")

    all_findings = []
    with cf.ThreadPoolExecutor(max_workers=max(1, args.threads)) as pool:
        for findings in pool.map(lambda u: scan_url(u, args), targets):
            all_findings.extend(findings)

    all_findings.sort(key=lambda f: SEVERITY_ORDER.get(f["severity"], 9))
    color = sys.stdout.isatty() and not args.no_color
    for f in all_findings:
        if args.json:
            print(json.dumps(f))
        else:
            print_finding(f, color)

    if not args.json:
        hits = [f for f in all_findings if f["severity"] in ("HIGH", "MEDIUM")]
        print(f"\n{len(targets)} target(s) scanned, {len(hits)} notable finding(s).",
              file=sys.stderr)
    return 1 if any(f["severity"] == "HIGH" for f in all_findings) else 0


if __name__ == "__main__":
    sys.exit(main())
