#!/usr/bin/env python3
"""oauth-lint: review OAuth 2.0 / OpenID Connect login requests and metadata, offline.

It reads authorization URLs (directly, or found inside a HAR, log or text file)
and saved discovery documents. It never sends a request.
"""

import argparse
import base64
import binascii
import html
import json
import os
import re
import sys
from collections import defaultdict
from urllib.parse import parse_qsl, urlsplit

ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}
COLORS = {"HIGH": "\033[31m", "MEDIUM": "\033[33m", "LOW": "\033[36m", "INFO": "\033[90m"}
URL_RE = re.compile(r"https?://[^\s\"'<>\\`]+", re.I)
CHALLENGE_RE = re.compile(r"^[A-Za-z0-9._~-]{43,128}$")
LOOPBACK = {"localhost", "127.0.0.1", "::1"}
MIN_STATE = 8


def split_url(url):
    """urlsplit that returns None for URLs Python cannot parse."""
    try:
        parts = urlsplit(url)
        parts.hostname
        return parts
    except ValueError:
        return None


def is_plain_http(url):
    """True for http:// URLs that leave the machine (loopback is allowed)."""
    parts = split_url(url)
    return bool(parts and parts.scheme == "http" and parts.hostname not in LOOPBACK)


def decode_part(part):
    try:
        raw = base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))
        data = json.loads(raw)
    except (binascii.Error, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def decode_jwt(token):
    """Return (header, claims) without verifying anything."""
    parts = token.split(".")
    if len(parts) != 3:
        return {}, {}
    return decode_part(parts[0]), decode_part(parts[1])


def is_auth_request(url):
    parts = split_url(url)
    if not parts:
        return False
    names = {name for name, _ in parse_qsl(parts.query, keep_blank_values=True)}
    if "client_id" not in names:
        return False
    return bool(names & {"response_type", "redirect_uri", "request_uri",
                         "request", "code_challenge"})


def extract_requests(text):
    """Find unique authorization URLs in any text, including JSON and HTML."""
    text = text.replace("\\u0026", "&").replace("\\/", "/")
    found = (html.unescape(url) for url in URL_RE.findall(text))
    return list(dict.fromkeys(url for url in found if is_auth_request(url)))


class Request:
    """One authorization request, with a signed request object merged in."""

    def __init__(self, url):
        parts = urlsplit(url)
        pairs = parse_qsl(parts.query, keep_blank_values=True)
        names = [name for name, _ in pairs]
        self.url = url
        self.query = dict(pairs)
        # "resource" is the one parameter that may be repeated (RFC 8707).
        self.repeated = sorted({n for n in names if names.count(n) > 1} - {"resource"})
        self.params = dict(self.query)
        self.jwt_header = {}
        if self.query.get("request"):
            self.jwt_header, claims = decode_jwt(self.query["request"])
            self.params.update({k: v for k, v in claims.items() if isinstance(v, str)})
        # The server holds the real parameters, or they are encrypted: we can't see them.
        self.opaque = "request_uri" in self.query or (
            "request" in self.query and not self.jwt_header.get("alg")) or (
            "enc" in self.jwt_header)
        self.endpoint = f"{parts.scheme}://{parts.netloc.rpartition('@')[2]}{parts.path}"
        self.client_id = self.params.get("client_id", "?")

    def get(self, name):
        return self.params.get(name, "")


def check_request(req):
    """Return a list of (severity, message) for one authorization request."""
    out = []
    types = set(req.get("response_type").split())
    scopes = set(req.get("scope").split())
    redirect = req.get("redirect_uri")
    challenge = req.get("code_challenge")

    if is_plain_http(req.url):
        out.append(("HIGH", "authorization endpoint is plain http"))
    if req.query.get("client_secret"):
        out.append(("HIGH", "client_secret is in the URL, so it is not a secret any more"))
    if req.repeated:
        out.append(("LOW", f"repeated parameters: {', '.join(req.repeated)}; "
                           "the spec forbids this and parsers may disagree on which one wins"))
    if str(req.jwt_header.get("alg", "")).lower() == "none":
        out.append(("MEDIUM", "request object uses alg=none, so its contents are not protected"))

    if redirect:
        parts = split_url(redirect)
        if parts is None or not parts.scheme:
            out.append(("LOW", "redirect_uri is not an absolute URL"))
        elif is_plain_http(redirect):
            out.append(("HIGH", "redirect_uri is plain http, the response can be read in transit"))
        elif parts.scheme not in ("http", "https"):
            out.append(("INFO", f"redirect_uri uses the custom scheme {parts.scheme}:, which "
                                "another app on the device may also claim; PKCE matters here"))
        if "#" in redirect:
            out.append(("LOW", "redirect_uri contains a fragment, which the spec forbids"))

    if req.opaque:
        out.append(("INFO", "parameters are in a request_uri or unreadable request object; "
                            "state, nonce and PKCE were not checked"))
        return out

    if "token" in types:
        out.append(("MEDIUM", "access token is returned through the browser "
                              f"(response_type={' '.join(sorted(types))}); use the code flow"))
    if types & {"token", "id_token"} and req.get("response_mode") == "query":
        out.append(("HIGH", "tokens requested in the query string, where logs and Referer see them"))
    if "id_token" in types and not req.get("nonce"):
        out.append(("MEDIUM", "nonce is missing, but it is required when an id_token "
                              "comes back from the authorization endpoint"))

    if "code" in types:
        method = req.get("code_challenge_method") or "plain"
        if not challenge:
            out.append(("MEDIUM", "no PKCE (code_challenge missing); required for public clients, "
                                  "recommended for the rest"))
        elif method == "plain":
            out.append(("MEDIUM", "PKCE method is plain (also the default when omitted), "
                                  "so the challenge reveals the verifier"))
        elif method == "S256" and len(challenge) != 43:
            out.append(("LOW", "S256 code_challenge is not 43 characters, so it is malformed"))
        elif not CHALLENGE_RE.match(challenge):
            out.append(("LOW", "code_challenge has an invalid length or characters"))

    state = req.get("state")
    if not state:
        if challenge or ("openid" in scopes and req.get("nonce")):
            out.append(("INFO", "no state; PKCE or nonce can cover login CSRF, "
                                "but only if they are really verified"))
        else:
            out.append(("MEDIUM", "no state, PKCE or nonce: nothing visible here stops login CSRF"))
    elif len(state) < MIN_STATE:
        out.append(("LOW", f"state is only {len(state)} characters and may be guessable"))
    return out


def check_reuse(requests):
    """Flag one-time values that repeat across different requests of one client."""
    found = defaultdict(list)
    for name in ("state", "nonce", "code_challenge"):
        seen = defaultdict(list)
        for index, req in enumerate(requests):
            if req.get(name):
                seen[(req.endpoint, req.client_id, req.get(name))].append(index)
        for indexes in seen.values():
            if len(indexes) > 1:
                for index in indexes:
                    found[index].append(("MEDIUM", f"{name} is identical in {len(indexes)} different "
                                                   "requests; it should be fresh for every login"))
    return found


def as_list(value, default=()):
    return value if isinstance(value, list) else list(default)


def check_metadata(doc):
    """Review an OpenID discovery / RFC 8414 metadata document."""
    out = []
    for key, value in sorted(doc.items()):
        is_endpoint = key in ("issuer", "jwks_uri") or key.endswith("_endpoint")
        if is_endpoint and isinstance(value, str) and is_plain_http(value):
            out.append(("HIGH", f"{key} is plain http"))

    if "none" in as_list(doc.get("id_token_signing_alg_values_supported")):
        out.append(("MEDIUM", "id_token signing allows alg=none; check that clients reject it"))
    if "none" in as_list(doc.get("request_object_signing_alg_values_supported")):
        out.append(("LOW", "unsigned request objects (alg=none) are accepted"))

    methods = as_list(doc.get("code_challenge_methods_supported"))
    if not methods:
        out.append(("MEDIUM", "PKCE support is not advertised"))
    else:
        if "S256" not in methods:
            out.append(("MEDIUM", "PKCE does not offer S256"))
        if "plain" in methods:
            out.append(("LOW", "PKCE allows the plain method"))

    if "password" in as_list(doc.get("grant_types_supported")):
        out.append(("MEDIUM", "password grant is enabled; RFC 9700 says it must not be used"))
    types = [t for t in as_list(doc.get("response_types_supported")) if isinstance(t, str)]
    risky = [t for t in types if "token" in t.split()]
    if risky:
        out.append(("LOW", "access tokens through the browser are supported: " + ", ".join(risky)))

    if doc.get("registration_endpoint"):
        out.append(("INFO", "dynamic client registration is advertised; "
                            "check whether it needs authentication"))
    if doc.get("authorization_response_iss_parameter_supported") is not True:
        out.append(("INFO", "iss response parameter (RFC 9207) is not advertised; "
                            "relevant for clients that use several providers"))
    return out


def load(source):
    """Return (metadata or None, authorization URLs) for one command line input."""
    if re.match(r"https?://", source, re.I):
        return None, ([source] if is_auth_request(source) else [])
    if source == "-":
        text = sys.stdin.read()
    else:
        with open(source, encoding="utf-8-sig", errors="replace") as handle:
            text = handle.read()
    try:
        doc = json.loads(text)
    except ValueError:
        doc = None
    if isinstance(doc, dict) and "issuer" in doc and (
            "authorization_endpoint" in doc or "token_endpoint" in doc):
        return doc, []
    return None, extract_requests(text)


def review(sources):
    """Review every input. Returns (results, inputs that held nothing to review)."""
    results, empty, urls = [], [], []
    for source in sources:
        doc, found = load(source)
        if doc is not None:
            results.append({"type": "metadata", "target": str(doc["issuer"]),
                            "findings": check_metadata(doc)})
        elif found:
            urls.extend(found)
        else:
            empty.append(source)
    requests = [Request(url) for url in dict.fromkeys(urls)]
    reuse = check_reuse(requests)
    for index, req in enumerate(requests):
        results.append({"type": "request", "target": req.endpoint, "client_id": req.client_id,
                        "findings": check_request(req) + reuse[index]})
    for result in results:
        result["findings"].sort(key=lambda item: ORDER[item[0]])
    return results, empty


def print_text(results, color):
    for result in results:
        client = f"  client_id={result['client_id']}" if "client_id" in result else ""
        print(f"[{result['type']}] {result['target']}{client}")
        if not result["findings"]:
            print("  nothing to report")
        for severity, message in result["findings"]:
            label = f"{severity:<6}"
            if color:
                label = f"{COLORS[severity]}{label}\033[0m"
            print(f"  {label}  {message}")
        print()


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Review OAuth/OIDC authorization URLs and discovery documents, offline.")
    parser.add_argument("input", nargs="+",
                        help="authorization URL, file (HAR, log, text, discovery JSON), or - for stdin")
    parser.add_argument("--min", choices=[s.lower() for s in ORDER], default="info",
                        help="lowest severity to show (default: info)")
    parser.add_argument("--json", action="store_true", help="print JSON lines")
    parser.add_argument("--no-color", action="store_true", help="disable colors")
    args = parser.parse_args(argv)

    try:
        results, empty = review(args.input)
    except OSError as err:
        print(f"error: {err}", file=sys.stderr)
        return 2
    for source in empty:
        name = "the URL" if re.match(r"https?://", source, re.I) else source
        print(f"note: no authorization request or metadata found in {name}", file=sys.stderr)
    if not results:
        return 2

    has_high = any(sev == "HIGH" for r in results for sev, _ in r["findings"])
    limit = ORDER[args.min.upper()]
    for result in results:
        result["findings"] = [f for f in result["findings"] if ORDER[f[0]] <= limit]
    if args.json:
        for result in results:
            result["findings"] = [{"severity": s, "message": m} for s, m in result["findings"]]
            print(json.dumps(result))
    else:
        print_text(results, sys.stdout.isatty() and not args.no_color and "NO_COLOR" not in os.environ)
    return 1 if has_high else 0


if __name__ == "__main__":
    sys.exit(main())
