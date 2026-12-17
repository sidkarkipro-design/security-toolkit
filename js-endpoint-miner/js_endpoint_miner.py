#!/usr/bin/env python3
"""
js-endpoint-miner - pull endpoints, URLs, source maps and likely secrets out of
JavaScript files.

Give it JS URLs, local .js files, or HTML pages (it follows <script src>).
Only point this at targets you are authorized to test.
"""

import argparse
import concurrent.futures as cf
import html.parser
import json
import re
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request

UA = "js-endpoint-miner/1.0 (+authorized security testing)"
MAX_BYTES_DEFAULT = 5 * 1024 * 1024

# Absolute http(s) URLs inside quotes or plain text.
RE_URL = re.compile(r"""https?://[A-Za-z0-9.\-]+(?::\d+)?(?:/[^\s"'`<>\\)]*)?""")

# Quoted relative paths: "/api/v1/users", './config.json', `/graphql`
RE_PATH = re.compile(r"""["'`](/[A-Za-z0-9_\-./{}:$?=&%]{1,200}|\.{1,2}/[A-Za-z0-9_\-./]{1,200})["'`]""")

RE_SOURCEMAP = re.compile(r"""//[#@]\s*sourceMappingURL=([^\s'"]+)""")

# Fairly tight patterns on purpose: noisy secret regexes waste more time than they save.
SECRET_PATTERNS = [
    ("AWS access key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("GitHub token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b")),
    ("GitHub fine-grained token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{50,}\b")),
    ("Slack token", re.compile(r"\bxox[abposr]-[A-Za-z0-9\-]{10,}\b")),
    ("Slack webhook", re.compile(r"https://hooks\.slack\.com/services/[A-Za-z0-9/_\-]+")),
    ("Stripe live secret key", re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{20,}\b")),
    ("Stripe publishable key", re.compile(r"\bpk_live_[0-9A-Za-z]{20,}\b")),
    ("Twilio API key", re.compile(r"\bSK[0-9a-fA-F]{32}\b")),
    ("SendGrid API key", re.compile(r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b")),
    ("Mailgun API key", re.compile(r"\bkey-[0-9a-zA-Z]{32}\b")),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b")),
    ("Private key block", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")),
    ("Firebase DB URL", re.compile(r"https://[a-z0-9\-]+\.firebaseio\.com")),
    ("S3 bucket", re.compile(r"\b[a-z0-9.\-]{3,63}\.s3(?:[.\-][a-z0-9\-]+)?\.amazonaws\.com\b")),
    ("Generic secret assignment", re.compile(
        r"""(?i)\b(?:api[_\-]?key|secret|client[_\-]?secret|access[_\-]?token|auth[_\-]?token|password)\b"""
        r"""\s*[:=]\s*["'`]([A-Za-z0-9_\-+/=.]{12,})["'`]""")),
]

# Things that look like paths but are almost always noise.
NOISE_EXT = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".woff", ".woff2",
             ".ttf", ".eot", ".css", ".mp4", ".mp3")
NOISE_URL_HOSTS = ("www.w3.org", "schemas.xmlsoap.org", "reactjs.org", "fb.me", "github.com/facebook")


class ScriptSrcParser(html.parser.HTMLParser):
    def __init__(self):
        super().__init__()
        self.srcs = []
        self.inline = []
        self._in_script = False

    def handle_starttag(self, tag, attrs):
        if tag == "script":
            src = dict(attrs).get("src")
            if src:
                self.srcs.append(src)
            else:
                self._in_script = True

    def handle_endtag(self, tag):
        if tag == "script":
            self._in_script = False

    def handle_data(self, data):
        if self._in_script and data.strip():
            self.inline.append(data)


def fetch(url, timeout, insecure, max_bytes):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    ctx = ssl._create_unverified_context() if insecure else None
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
        ctype = resp.headers.get("Content-Type", "")
        body = resp.read(max_bytes + 1)
    if len(body) > max_bytes:
        body = body[:max_bytes]
    return body.decode("utf-8", errors="replace"), ctype


def looks_like_html(text, ctype):
    if "html" in ctype.lower():
        return True
    head = text[:512].lstrip().lower()
    return head.startswith("<!doctype html") or head.startswith("<html")


def _is_noise_path(p):
    low = p.lower().split("?")[0]
    if low.endswith(NOISE_EXT):
        return True
    if p in ("/", "//", "./", "../") or p.startswith("//"):
        return True
    # date formats / regex fragments, e.g. "/MM/DD", "/g"
    if re.fullmatch(r"/[a-zA-Z]{1,2}", p):
        return True
    return False


def mine(text, source="", base=None):
    """Extract findings from a blob of JS. Returns a dict of sets/lists."""
    urls, paths, maps, secrets = set(), set(), set(), []

    for m in RE_URL.finditer(text):
        u = m.group(0).rstrip(".,;")
        if any(h in u for h in NOISE_URL_HOSTS):
            continue
        urls.add(u)

    for m in RE_PATH.finditer(text):
        p = m.group(1)
        if not _is_noise_path(p):
            paths.add(p)

    for m in RE_SOURCEMAP.finditer(text):
        ref = m.group(1)
        if ref.startswith("data:"):
            maps.add("(inline data: URI source map)")
        else:
            maps.add(urllib.parse.urljoin(base, ref) if base else ref)

    seen = set()
    for label, rx in SECRET_PATTERNS:
        for m in rx.finditer(text):
            val = m.group(1) if rx.groups else m.group(0)
            if val in seen:  # same value already reported by a more specific pattern
                continue
            seen.add(val)
            line = text.count("\n", 0, m.start()) + 1
            secrets.append({"type": label, "value": val, "line": line, "source": source})

    return {"urls": urls, "paths": paths, "sourcemaps": maps, "secrets": secrets}


def in_scope(url, scopes):
    if not scopes:
        return True
    host = (urllib.parse.urlsplit(url).hostname or "").lower()
    return any(host == s or host.endswith("." + s) for s in scopes)


def collect_targets(item, timeout, insecure, max_bytes):
    """Turn one input (file path or URL) into a list of (source, text, base_url)."""
    if not item.startswith(("http://", "https://")):
        with open(item, encoding="utf-8", errors="replace") as fh:
            return [(item, fh.read(max_bytes), None)]

    text, ctype = fetch(item, timeout, insecure, max_bytes)
    if not looks_like_html(text, ctype):
        return [(item, text, item)]

    parser = ScriptSrcParser()
    parser.feed(text)
    out = []
    for i, block in enumerate(parser.inline):
        out.append((f"{item} [inline #{i + 1}]", block, item))
    for src in dict.fromkeys(parser.srcs):  # dedupe, keep order
        js_url = urllib.parse.urljoin(item, src)
        try:
            js, _ = fetch(js_url, timeout, insecure, max_bytes)
            out.append((js_url, js, js_url))
        except Exception as e:
            print(f"[!] {js_url}: {e}", file=sys.stderr)
    return out


def process(item, args):
    try:
        targets = collect_targets(item, args.timeout, args.insecure, args.max_bytes)
    except Exception as e:
        return item, None, str(e)
    merged = {"urls": set(), "paths": set(), "sourcemaps": set(), "secrets": [], "files": []}
    for source, text, base in targets:
        r = mine(text, source=source, base=base)
        merged["files"].append(source)
        merged["urls"] |= r["urls"]
        merged["paths"] |= r["paths"]
        merged["sourcemaps"] |= r["sourcemaps"]
        merged["secrets"] += r["secrets"]
    return item, merged, None


def read_inputs(args):
    items = list(args.targets)
    if args.list:
        fh = sys.stdin if args.list == "-" else open(args.list, encoding="utf-8")
        items += [l.strip() for l in fh if l.strip() and not l.startswith("#")]
    return list(dict.fromkeys(items))


def color(s, code, on):
    return f"\033[{code}m{s}\033[0m" if on else s


def print_text(item, res, use_color, scopes):
    print(color(f"== {item}", "1;36", use_color) + f"  ({len(res['files'])} script(s))")
    if res["secrets"]:
        print(color("  [secrets]", "1;31", use_color))
        for s in res["secrets"]:
            print(f"    {s['type']:<26} {s['value']}  ({s['source']}:{s['line']})")
    if res["sourcemaps"]:
        print(color("  [source maps]", "1;33", use_color))
        for m in sorted(res["sourcemaps"]):
            print(f"    {m}")
    if res["paths"]:
        print(color("  [paths]", "1;32", use_color))
        for p in sorted(res["paths"]):
            print(f"    {p}")
    urls = sorted(u for u in res["urls"] if in_scope(u, scopes))
    if urls:
        print(color("  [urls]", "1;34", use_color))
        for u in urls:
            print(f"    {u}")
    print()


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Extract endpoints, URLs, source maps and likely secrets from JavaScript.")
    ap.add_argument("targets", nargs="*", help="JS URL, HTML page URL, or local .js file")
    ap.add_argument("-l", "--list", help="file with one target per line ('-' for stdin)")
    ap.add_argument("-s", "--scope", action="append", default=[],
                    help="only show absolute URLs on this domain (+subdomains); repeatable")
    ap.add_argument("-t", "--threads", type=int, default=5, help="concurrent targets (default 5)")
    ap.add_argument("--timeout", type=float, default=10, help="request timeout in seconds")
    ap.add_argument("--max-bytes", type=int, default=MAX_BYTES_DEFAULT, help="max bytes read per file")
    ap.add_argument("-k", "--insecure", action="store_true", help="skip TLS verification")
    ap.add_argument("--paths-only", action="store_true", help="print just unique paths/URLs, one per line")
    ap.add_argument("--json", action="store_true", help="JSON lines output")
    ap.add_argument("--no-color", action="store_true")
    args = ap.parse_args(argv)

    items = read_inputs(args)
    if not items:
        ap.error("no targets given")
    scopes = [s.lower().lstrip(".") for s in args.scope]
    use_color = sys.stdout.isatty() and not args.no_color

    found_secret = False
    all_lines = set()
    with cf.ThreadPoolExecutor(max_workers=max(1, args.threads)) as ex:
        for item, res, err in ex.map(lambda i: process(i, args), items):
            if err:
                print(f"[!] {item}: {err}", file=sys.stderr)
                continue
            found_secret |= bool(res["secrets"])
            if args.paths_only:
                all_lines |= res["paths"]
                all_lines |= {u for u in res["urls"] if in_scope(u, scopes)}
            elif args.json:
                print(json.dumps({
                    "target": item,
                    "files": res["files"],
                    "secrets": res["secrets"],
                    "sourcemaps": sorted(res["sourcemaps"]),
                    "paths": sorted(res["paths"]),
                    "urls": sorted(u for u in res["urls"] if in_scope(u, scopes)),
                }))
            else:
                print_text(item, res, use_color, scopes)

    if args.paths_only:
        for line in sorted(all_lines):
            print(line)
    return 1 if found_secret else 0


if __name__ == "__main__":
    sys.exit(main())
