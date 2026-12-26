#!/usr/bin/env python3
"""cookie-lint: review Set-Cookie headers and explain what is weak.

Works on live URLs (plain GETs) or on response headers you already saved.
Cookie values are never printed.
"""
import argparse
import json
import re
import ssl
import sys
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from urllib.parse import urljoin, urlsplit

UA = "cookie-lint/1.0"
MAX_HOPS = 5
LONG_SESSION_DAYS = 30
ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}
COLORS = {"HIGH": "\033[31m", "MEDIUM": "\033[33m", "LOW": "\033[36m", "INFO": "\033[90m"}
# Anti-CSRF cookies are often readable by JavaScript on purpose.
CSRF_NAME = re.compile(r"csrf|xsrf", re.I)
SESSION_NAME = re.compile(
    r"sess|(^|[^a-z])s?sid($|[^a-z])|connect\.sid|auth|jwt|token|remember|(^|[^a-z])sso", re.I)
HEADER_LINE = re.compile(r"^\s*(?:<\s*)?set-cookie:\s*(.+)$", re.I)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """Stop at every redirect, because login cookies are often set on a 302."""

    def redirect_request(self, *args, **kwargs):
        return None


def parse_cookie(text):
    """Split one Set-Cookie value into name, value and attributes."""
    first, *rest = text.split(";")
    name, eq, value = first.partition("=")
    if not eq:
        name, value = "", first
    attrs = {}
    for part in rest:
        key, _, val = part.partition("=")
        if key.strip():
            attrs[key.strip().lower()] = val.strip()  # the last duplicate wins
    return {"name": name.strip(), "value": value.strip(), "attrs": attrs}


def lifetime_days(attrs, now=None):
    """Days until expiry, or None for a session cookie. Max-Age beats Expires."""
    if re.fullmatch(r"-?\d+", attrs.get("max-age", "")):
        return int(attrs["max-age"]) / 86400
    if "expires" in attrs:
        try:
            when = parsedate_to_datetime(attrs["expires"])
        except (TypeError, ValueError, IndexError):
            return None
        if when.tzinfo is None:
            when = when.replace(tzinfo=timezone.utc)
        return (when - (now or datetime.now(timezone.utc))).total_seconds() / 86400
    return None


def is_session(cookie):
    name = cookie["name"]
    if CSRF_NAME.search(name):
        return False
    return bool(SESSION_NAME.search(name)) or cookie["value"].startswith("eyJ")


def lint(cookie, origin=None, now=None):
    """Return a list of (severity, message). origin is the URL that set the cookie."""
    name, attrs = cookie["name"], cookie["attrs"]
    session = is_session(cookie)
    secure = "secure" in attrs
    domain = attrs.get("domain", "").lstrip(".").lower()
    samesite = attrs.get("samesite", "").lower()
    parts = urlsplit(origin) if origin else None
    host = (parts.hostname or "") if parts else ""
    out = []

    def add(severity, message):
        out.append((severity, message))

    days = lifetime_days(attrs, now)
    if days is not None and days <= 0:
        add("INFO", "this response deletes the cookie, other checks skipped")
        return out

    # Problems that make browsers drop the cookie.
    lower = name.lower()
    if lower.startswith("__secure-") and not secure:
        add("MEDIUM", "__Secure- prefix without Secure, browsers reject this cookie")
    if lower.startswith("__host-") and not (secure and not domain and attrs.get("path") == "/"):
        add("MEDIUM", "__Host- prefix needs Secure, Path=/ and no Domain, browsers reject this cookie")
    if samesite == "none" and not secure:
        add("MEDIUM", "SameSite=None without Secure, Chrome rejects this cookie")
    if domain and host and host != domain and not host.endswith("." + domain):
        add("MEDIUM", f"Domain={domain} does not cover {host}, browsers reject this cookie")

    if not secure:
        add("HIGH" if session else "LOW", "no Secure flag, the cookie is also sent over plain HTTP")
    elif parts and parts.scheme == "http":
        add("INFO", "Secure cookie set over plain HTTP, browsers normally ignore it")
    if "httponly" not in attrs:
        if session:
            add("MEDIUM", "no HttpOnly flag, any XSS can read this cookie")
        elif CSRF_NAME.search(name):
            add("INFO", "readable by JavaScript, which is normal for a CSRF cookie")
        else:
            add("LOW", "no HttpOnly flag, fine only if the frontend needs to read it")

    if samesite == "none":
        add("MEDIUM" if session else "INFO",
            "SameSite=None, sent on cross-site requests, so check CSRF defences")
    elif samesite not in ("lax", "strict"):
        label = f"unknown SameSite value '{samesite}'" if samesite else "no SameSite attribute"
        add("LOW" if session else "INFO",
            f"{label}, the default differs between browsers, so set it explicitly")

    if session:
        if domain:
            add("MEDIUM", f"Domain={domain} shares this session with every subdomain")
        if days is not None and days > LONG_SESSION_DAYS:
            add("LOW", f"session cookie lives for {days:.0f} days")
        if secure and not domain and attrs.get("path") == "/" and not lower.startswith("__host-"):
            add("INFO", "already meets the __Host- rules, renaming it would block subdomain overwrites")
    return out


def fetch(url, timeout=10, insecure=False):
    """GET a URL and return [(url, set_cookie)], following same-host redirects only."""
    context = ssl.create_default_context()
    if insecure:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    opener = urllib.request.build_opener(
        NoRedirect, urllib.request.HTTPSHandler(context=context))
    host, found = urlsplit(url).hostname, []
    for _ in range(MAX_HOPS):
        request = urllib.request.Request(url, headers={"User-Agent": UA})
        try:
            response = opener.open(request, timeout=timeout)
        except urllib.error.HTTPError as err:
            response = err  # 3xx and 4xx answers set cookies too
        with response:
            found += [(url, c) for c in response.headers.get_all("Set-Cookie") or []]
            location = response.headers.get("Location")
            status = response.status
        if status not in (301, 302, 303, 307, 308) or not location:
            break
        url = urljoin(url, location)
        target = urlsplit(url)
        if target.scheme not in ("http", "https") or target.hostname != host:
            break
    return found


def from_headers(text):
    """Pull Set-Cookie values out of curl -i, curl -v or raw header dumps."""
    matches = (HEADER_LINE.match(line) for line in text.splitlines())
    return [m.group(1).strip() for m in matches if m]


def review(pairs):
    """Lint (origin, set_cookie) pairs and drop exact repeats."""
    results, seen = [], set()
    for origin, text in pairs:
        cookie = parse_cookie(text)
        flags = "; ".join(k + ("=" + v if v else "") for k, v in cookie["attrs"].items())
        key = (origin, cookie["name"], flags)
        if key in seen:
            continue
        seen.add(key)
        findings = sorted(lint(cookie, origin), key=lambda f: ORDER[f[0]])
        results.append({"origin": origin, "cookie": cookie["name"] or "(no name)",
                        "session_like": is_session(cookie), "attributes": flags,
                        "findings": [{"severity": s, "message": m} for s, m in findings]})
    return results


def show(result, color):
    tag = " [session-like]" if result["session_like"] else ""
    print(f"\n{result['cookie']}{tag}  ({result['origin'] or 'saved headers'})")
    print(f"  attributes: {result['attributes'] or 'none'}")
    for f in result["findings"]:
        label = f"{f['severity']:<6}"
        if color:
            label = COLORS[f["severity"]] + label + "\033[0m"
        print(f"  {label} {f['message']}")
    if not result["findings"]:
        print("  nothing to report")


def read_lines(path):
    if path == "-":
        return sys.stdin.read()
    with open(path, encoding="utf-8", errors="replace") as handle:
        return handle.read()


def main(argv=None):
    ap = argparse.ArgumentParser(description="Review Set-Cookie headers for weak settings.")
    ap.add_argument("urls", nargs="*", help="URLs to request")
    ap.add_argument("-l", "--list", help="file with one URL per line, - for stdin")
    ap.add_argument("-f", "--headers", help="saved response headers, - for stdin (no requests sent)")
    ap.add_argument("--origin", help="URL the saved headers came from, enables the Domain check")
    ap.add_argument("-t", "--threads", type=int, default=5)
    ap.add_argument("--timeout", type=float, default=10)
    ap.add_argument("-k", "--insecure", action="store_true", help="skip TLS verification")
    ap.add_argument("--json", action="store_true", help="JSON lines output")
    ap.add_argument("--no-color", action="store_true")
    args = ap.parse_args(argv)

    urls, pairs, failed = list(args.urls), [], False
    try:
        if args.list:
            lines = (line.strip() for line in read_lines(args.list).splitlines())
            urls += [line for line in lines if line and not line.startswith("#")]
        if args.headers:
            pairs += [(args.origin, c) for c in from_headers(read_lines(args.headers))]
    except OSError as err:
        ap.error(str(err))
    if not urls and not args.headers:
        ap.error("give a URL, -l or -f")
    urls = list(dict.fromkeys(u if "://" in u else "https://" + u for u in urls))

    def job(url):
        try:
            if urlsplit(url).scheme not in ("http", "https"):
                raise ValueError("only http and https URLs are supported")
            return url, fetch(url, args.timeout, args.insecure), None
        except Exception as err:  # one bad host must not stop the list
            return url, [], err

    with ThreadPoolExecutor(max(1, args.threads)) as pool:
        for url, found, err in pool.map(job, urls):
            pairs += found
            if err:
                failed = True
                print(f"[!] {url}: {err}", file=sys.stderr)

    results = review(pairs)
    color = sys.stdout.isatty() and not args.no_color
    for result in results:
        if args.json:
            print(json.dumps(result))
        else:
            show(result, color)
    if not results and not args.json:
        print("No Set-Cookie headers found.")
    if any(f["severity"] == "HIGH" for r in results for f in r["findings"]):
        return 1
    return 2 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
