#!/usr/bin/env python3
"""csp-lint: review Content-Security-Policy headers and explain what is weak.

Works on live URLs (one plain GET each) or on a policy string you already have.
"""
import argparse
import json
import ssl
import sys
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from html.parser import HTMLParser

UA = "csp-lint/1.0"
MAX_BODY = 512 * 1024
ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}
COLORS = {"HIGH": "\033[31m", "MEDIUM": "\033[33m", "LOW": "\033[36m", "INFO": "\033[90m"}
BROAD = {"*", "http:", "https:", "http://*", "https://*"}
HASHES = ("'sha256-", "'sha384-", "'sha512-")
# Ignored by browsers when the policy is delivered in a <meta> tag.
META_IGNORED = ("frame-ancestors", "report-uri", "sandbox")


def parse_policy(text):
    """Return {directive: [sources]}. The first duplicate wins, as in browsers."""
    policy = {}
    for part in text.split(";"):
        tokens = part.split()
        if tokens:
            policy.setdefault(tokens[0].lower(), tokens[1:])
    return policy


def effective(policy, *names):
    """Sources of the first directive present, or None if nothing applies."""
    for name in names + ("default-src",):
        if name in policy:
            return policy[name]
    return None


def lint(text, source="header"):
    """Return a list of (severity, directive, message) for one policy."""
    policy = parse_policy(text)
    out = []

    def add(severity, directive, message):
        out.append((severity, directive, message))

    raw = effective(policy, "script-src")
    if raw is None:
        add("HIGH", "script-src", "no script-src or default-src, scripts are unrestricted")
    else:
        scripts = [s.lower() for s in raw]
        pinned = any(s.startswith(("'nonce-",) + HASHES) for s in scripts)
        strict = "'strict-dynamic'" in scripts
        if "'unsafe-inline'" in scripts:
            if pinned or strict:
                add("INFO", "script-src", "'unsafe-inline' is ignored next to a nonce, hash or "
                                          "'strict-dynamic' (old-browser fallback)")
            else:
                add("HIGH", "script-src", "'unsafe-inline' allows inline scripts")
        if strict and not pinned:
            add("LOW", "script-src", "'strict-dynamic' without a nonce or hash blocks all scripts")
        for s in scripts:
            if s in BROAD or s == "data:":
                if strict:
                    add("INFO", "script-src", f"{s} is ignored because of 'strict-dynamic'")
                else:
                    add("HIGH", "script-src", f"{s} lets scripts load from almost anywhere")
            elif "*." in s and not strict:
                add("LOW", "script-src", f"{s} trusts every subdomain")
            elif s.startswith("http://") and not strict:
                add("MEDIUM", "script-src", f"{s} loads scripts over cleartext HTTP")
        if "'unsafe-eval'" in scripts:
            add("MEDIUM", "script-src", "'unsafe-eval' allows eval() and friends")
        if pinned and "base-uri" not in policy:
            add("MEDIUM", "base-uri", "missing, an injected <base> can redirect relative script URLs")

    objects = effective(policy, "object-src")
    if objects is None or any(s.lower() in BROAD for s in objects):
        add("MEDIUM", "object-src", "plugins are not restricted, set object-src 'none'")

    if source == "meta":
        for name in META_IGNORED:
            if name in policy:
                add("MEDIUM", name, "ignored in a <meta> policy, send it as a header")
    ancestors = policy.get("frame-ancestors")
    if ancestors is None:
        add("LOW", "frame-ancestors", "missing, check X-Frame-Options for framing protection")
    elif any(s in BROAD for s in ancestors):
        add("MEDIUM", "frame-ancestors", "any site can frame this page")
    if "form-action" not in policy:
        add("LOW", "form-action", "missing (no default-src fallback), forms can post anywhere")
    if "base-uri" not in policy and not any(f[1] == "base-uri" for f in out):
        add("LOW", "base-uri", "missing (no default-src fallback)")
    if "report-uri" not in policy and "report-to" not in policy:
        add("INFO", "report-to", "no violation reporting configured")
    return sorted(out, key=lambda f: ORDER[f[0]])


class MetaCSP(HTMLParser):
    def __init__(self):
        super().__init__()
        self.policies = []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "meta" and (a.get("http-equiv") or "").lower() == "content-security-policy":
            self.policies.append(a.get("content") or "")


def fetch(url, timeout=10, insecure=False):
    """GET a URL and return (final_url, status, headers, body). Error pages count too."""
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        resp = urllib.request.urlopen(req, timeout=timeout, context=ctx)
    except urllib.error.HTTPError as err:
        resp = err
    with resp:
        body = resp.read(MAX_BODY).decode("utf-8", "replace")
        return resp.geturl(), resp.status, resp.headers, body


def report(source, text):
    findings = [{"severity": s, "directive": d, "message": m}
                for s, d, m in lint(text, source)]
    return {"source": source, "policy": text, "findings": findings}


def split_header(values):
    """A comma separates independent policies inside one header value."""
    return [p.strip() for v in values for p in v.split(",") if p.strip()]


def check_url(url, timeout=10, insecure=False):
    if "://" not in url:
        url = "https://" + url
    result = {"target": url, "policies": [], "notes": []}
    try:
        final, status, headers, body = fetch(url, timeout, insecure)
    except (OSError, ValueError) as err:
        result["error"] = str(getattr(err, "reason", err))
        return result
    result.update(final_url=final, status=status)
    enforced = split_header(headers.get_all("Content-Security-Policy") or [])
    observed = split_header(headers.get_all("Content-Security-Policy-Report-Only") or [])
    meta = MetaCSP()
    meta.feed(body)
    result["policies"] = ([report("header", p) for p in enforced]
                          + [report("meta", p) for p in meta.policies]
                          + [report("report-only", p) for p in observed])
    active = len(enforced) + len(meta.policies)
    if not active:
        result["notes"].append("no enforced CSP" + (", report-only blocks nothing" if observed else ""))
    elif active > 1:
        result["notes"].append("several policies are enforced together, a load must pass all of them")
    return result


def render(result, color=False):
    lines = [f"== {result['target']}"]
    if "error" in result:
        return "\n".join(lines + [f"  error: {result['error']}"])
    if result.get("final_url", result["target"]) != result["target"]:
        lines.append(f"  redirected to {result['final_url']}")
    lines += [f"  note: {n}" for n in result["notes"]]
    for pol in result["policies"]:
        lines.append(f"  [{pol['source']}] {pol['policy']}")
        for f in pol["findings"]:
            tag = f"{f['severity']:<6}"
            if color:
                tag = f"{COLORS[f['severity']]}{tag}\033[0m"
            lines.append(f"    {tag} {f['directive']}: {f['message']}")
    return "\n".join(lines)


def has_high(result):
    return any(f["severity"] == "HIGH" for p in result["policies"]
               if p["source"] != "report-only" for f in p["findings"])


def main(argv=None):
    ap = argparse.ArgumentParser(description="Review Content-Security-Policy headers.")
    ap.add_argument("urls", nargs="*", help="URLs to check")
    ap.add_argument("-l", "--list", help="file with one URL per line, - for stdin")
    ap.add_argument("-p", "--policy", help="lint this policy string, no network")
    ap.add_argument("-t", "--threads", type=int, default=5, help="parallel requests (default 5)")
    ap.add_argument("--timeout", type=float, default=10, help="seconds per request (default 10)")
    ap.add_argument("-k", "--insecure", action="store_true", help="skip TLS verification")
    ap.add_argument("--json", action="store_true", help="JSON lines output")
    ap.add_argument("--no-color", action="store_true")
    args = ap.parse_args(argv)

    urls = list(args.urls)
    if args.list:
        try:
            fh = sys.stdin if args.list == "-" else open(args.list, encoding="utf-8")
            with fh:
                urls += [x.strip() for x in fh if x.strip() and not x.startswith("#")]
        except OSError as err:
            ap.error(str(err))
    if not urls and args.policy is None:
        ap.error("give a URL, -l FILE or -p POLICY")

    results = []
    if args.policy is not None:
        results.append({"target": "policy", "policies": [report("header", args.policy)], "notes": []})
    with ThreadPoolExecutor(max_workers=max(1, args.threads)) as pool:
        results += pool.map(lambda u: check_url(u, args.timeout, args.insecure),
                            dict.fromkeys(urls))
    color = sys.stdout.isatty() and not args.no_color
    for r in results:
        print(json.dumps(r) if args.json else render(r, color))
    return 1 if any(has_high(r) for r in results) else 0


if __name__ == "__main__":
    sys.exit(main())
