#!/usr/bin/env python3
"""openapi-recon: turn an OpenAPI / Swagger spec into an API attack-surface map.

Loads a Swagger 2.0 or OpenAPI 3.x JSON spec (convert YAML with `yq -o json`
first) from a file or URL, or finds it by probing common spec paths on a base
URL. Then it:

  * lists every operation with method, path, auth requirement and parameters
  * flags operations that declare no security (public by design or by mistake)
  * hints at bug classes from parameter names (IDOR, SSRF, open redirect,
    path traversal, mass assignment, injection)
  * flags admin/internal/debug/deprecated endpoints
  * optionally probes safe GET endpoints WITHOUT credentials to see which
    ones actually answer 200

Only GET requests are ever sent, one at a time per thread, with a delay.
"""
import argparse
import json
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, asdict

UA = "openapi-recon/1.0 (+authorized testing)"
HTTP_METHODS = ("get", "put", "post", "delete", "patch", "options", "head", "trace")

SPEC_PATHS = [
    "/openapi.json", "/swagger.json", "/v3/api-docs", "/v2/api-docs",
    "/api-docs", "/api-docs.json", "/swagger/v1/swagger.json",
    "/api/swagger.json", "/api/openapi.json", "/api/v1/swagger.json",
    "/api/v1/openapi.json", "/swagger/doc.json", "/docs/openapi.json",
    "/.well-known/openapi.json", "/swagger-resources",
]

# (regex on lowercased param name, tag, why)
PARAM_HINTS = [
    (r"(^|_)(id|uuid|guid)$|^(user|account|order|customer|org|tenant|team|invoice|doc|file)_?id$",
     "IDOR", "object reference, try other users' IDs"),
    (r"(^|_)(url|uri|webhook|callback|endpoint|host|domain|feed|proxy|image_?url|avatar_?url)$",
     "SSRF", "server may fetch this URL"),
    (r"(redirect|return|next|continue|goto|dest|destination|back)(_?(url|uri|to))?$",
     "REDIRECT", "possible open redirect"),
    (r"(^|_)(file|filename|path|filepath|dir|folder|template|include|page|doc)$",
     "PATH", "possible path traversal / LFI"),
    (r"(^|_)(role|roles|is_?admin|admin|permissions?|scope|group|is_?staff|plan|tier|verified|balance|credit)$",
     "MASS-ASSIGN", "privilege field, try setting it yourself"),
    (r"(^|_)(q|query|search|filter|sort|order_?by|where|sql|expr|expression)$",
     "INJECTION", "query-ish input, test SQLi/NoSQLi"),
    (r"(^|_)(cmd|command|exec|run|script|code|eval)$",
     "RCE", "command/code-like input"),
    (r"(^|_)(xml|svg|soap)$", "XXE", "XML input"),
]

PATH_FLAGS = [
    (r"/(admin|internal|private|debug|actuator|_?manage(ment)?|ops|staff|superuser|backoffice)(/|$|\{)",
     "sensitive path"),
    (r"/(export|backup|dump|download|import|upload)(/|$|\{)", "bulk data / file handling"),
    (r"/(v0|beta|test|dev|legacy|old)(/|$)", "non-production API version"),
    (r"/(graphql|graphiql)(/|$)", "GraphQL endpoint"),
]


@dataclass
class Param:
    name: str
    location: str
    required: bool = False
    hints: list = field(default_factory=list)


@dataclass
class Operation:
    method: str
    path: str
    summary: str = ""
    auth: list = field(default_factory=list)  # [] = no security declared
    params: list = field(default_factory=list)
    flags: list = field(default_factory=list)
    deprecated: bool = False
    probe: dict = field(default_factory=dict)

    @property
    def public(self):
        return not self.auth

    def score(self):
        s = 0
        if self.public and self.method != "OPTIONS":
            s += 2
        s += sum(len(p.hints) for p in self.params)
        s += len(self.flags) * 2
        if self.probe.get("status") == 200 and not self.public:
            s += 5  # declared auth but answered without it
        return s


# ---------------------------------------------------------------- loading

def make_ctx(insecure):
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def http_get(url, timeout, ctx, headers=None):
    """Return (status, headers, body_bytes). Never raises for HTTP errors."""
    h = {"User-Agent": UA, "Accept": "application/json, */*"}
    h.update(headers or {})
    req = urllib.request.Request(url, headers=h, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
            return r.status, dict(r.headers), r.read(2_000_000)
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers or {}), e.read(200_000) if e.fp else b""


def parse_spec(raw):
    data = json.loads(raw)
    if not isinstance(data, dict) or "paths" not in data:
        raise ValueError("not an OpenAPI/Swagger document (no 'paths')")
    return data


def discover(base, timeout, ctx):
    base = base.rstrip("/")
    for p in SPEC_PATHS:
        url = base + p
        try:
            status, _, body = http_get(url, timeout, ctx)
        except (urllib.error.URLError, OSError, ValueError):
            continue
        if status == 200:
            try:
                return url, parse_spec(body)
            except ValueError:
                continue
    return None, None


def load(source, timeout, ctx):
    if re.match(r"^https?://", source):
        status, _, body = http_get(source, timeout, ctx)
        if status != 200:
            raise ValueError(f"HTTP {status} fetching spec")
        return source, parse_spec(body)
    if source == "-":
        return "stdin", parse_spec(sys.stdin.read())
    with open(source, "rb") as f:
        return source, parse_spec(f.read())


# ---------------------------------------------------------------- analysis

def resolve_ref(spec, obj):
    seen = 0
    while isinstance(obj, dict) and "$ref" in obj and seen < 20:
        ref = obj["$ref"]
        if not ref.startswith("#/"):
            return {}
        node = spec
        for part in ref[2:].split("/"):
            part = part.replace("~1", "/").replace("~0", "~")
            node = node.get(part, {}) if isinstance(node, dict) else {}
        obj = node
        seen += 1
    return obj if isinstance(obj, dict) else {}


def hints_for(name):
    n = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name).lower().replace("-", "_")
    out = []
    for rx, tag, _ in PARAM_HINTS:
        if re.search(rx, n) and tag not in out:
            out.append(tag)
    return out


def body_fields(spec, schema, depth=0, prefix=""):
    """Flatten top-level (and one nested level of) request body properties."""
    schema = resolve_ref(spec, schema)
    if depth > 2 or not schema:
        return []
    for key in ("allOf", "oneOf", "anyOf"):
        if key in schema:
            res = []
            for s in schema[key]:
                res += body_fields(spec, s, depth, prefix)
            return res
    if schema.get("type") == "array" and "items" in schema:
        return body_fields(spec, schema["items"], depth, prefix)
    res = []
    for name, sub in (schema.get("properties") or {}).items():
        res.append(prefix + name)
        sub = resolve_ref(spec, sub)
        if sub.get("type") == "object" or "properties" in sub:
            res += body_fields(spec, sub, depth + 1, prefix + name + ".")
    return res


def scheme_names(reqs):
    names = []
    for req in reqs or []:
        if isinstance(req, dict):
            names += [k for k in req if k not in names]
    return names


def analyze(spec):
    global_sec = spec.get("security")
    ops = []
    for path, item in (spec.get("paths") or {}).items():
        item = resolve_ref(spec, item)
        shared = item.get("parameters", [])
        for method in HTTP_METHODS:
            op = item.get(method)
            if not isinstance(op, dict):
                continue
            sec = op["security"] if "security" in op else global_sec
            # an explicit empty requirement {} in the list means "auth optional"
            auth = scheme_names(sec)
            if sec and any(r == {} for r in sec):
                auth = []
            o = Operation(method.upper(), path,
                          summary=(op.get("summary") or op.get("operationId") or "")[:80],
                          auth=auth, deprecated=bool(op.get("deprecated")))
            params = {}
            for p in shared + op.get("parameters", []):
                p = resolve_ref(spec, p)
                if not p.get("name"):
                    continue
                loc = p.get("in", "?")
                if loc == "body":  # swagger 2 body param
                    for f in body_fields(spec, p.get("schema", {})):
                        params[(f, "body")] = Param(f, "body")
                    continue
                params[(p["name"], loc)] = Param(p["name"], loc, bool(p.get("required")))
            rb = resolve_ref(spec, op.get("requestBody", {}))
            for media in (rb.get("content") or {}).values():
                for f in body_fields(spec, (media or {}).get("schema", {})):
                    params[(f, "body")] = Param(f, "body")
                break
            for prm in params.values():
                prm.hints = hints_for(prm.name.split(".")[-1])
            o.params = list(params.values())
            for rx, why in PATH_FLAGS:
                if re.search(rx, path, re.I):
                    o.flags.append(why)
            if o.deprecated:
                o.flags.append("deprecated (often less maintained)")
            ops.append(o)
    return ops


def base_urls(spec, spec_url=None):
    urls = []
    if "servers" in spec:
        for s in spec.get("servers") or []:
            u = (s or {}).get("url", "")
            for var, d in ((s or {}).get("variables") or {}).items():
                u = u.replace("{%s}" % var, str((d or {}).get("default", "")))
            if u:
                urls.append(urllib.parse.urljoin(spec_url or "", u) if spec_url else u)
    elif "host" in spec:
        schemes = spec.get("schemes") or ["https"]
        urls.append(f"{schemes[0]}://{spec['host']}{spec.get('basePath', '')}")
    elif spec_url and spec_url.startswith("http"):
        p = urllib.parse.urlsplit(spec_url)
        urls.append(f"{p.scheme}://{p.netloc}{spec.get('basePath', '')}")
    return [u.rstrip("/") for u in urls]


# ---------------------------------------------------------------- probing

def probe_ops(ops, base, threads, timeout, delay, ctx, headers=None):
    """Unauthenticated GET for every GET op whose required params are all
    path params (filled with '1') or absent."""
    targets = []
    for o in ops:
        if o.method != "GET":
            continue
        if any(p.required and p.location not in ("path",) for p in o.params):
            o.probe = {"skipped": "required non-path params"}
            continue
        path = re.sub(r"\{[^}]+\}", "1", o.path)
        targets.append((o, base + path))

    def one(t):
        o, url = t
        try:
            status, hdrs, body = http_get(url, timeout, ctx, headers)
            ctype = {k.lower(): v for k, v in hdrs.items()}.get("content-type", "")
            o.probe = {"url": url, "status": status, "length": len(body),
                       "type": ctype.split(";")[0]}
        except (urllib.error.URLError, OSError, ValueError) as e:
            o.probe = {"url": url, "error": str(getattr(e, "reason", e))[:60]}
        if delay:
            time.sleep(delay)

    with ThreadPoolExecutor(max_workers=max(1, threads)) as ex:
        list(ex.map(one, targets))


# ---------------------------------------------------------------- output

C = {"red": "\033[31m", "yel": "\033[33m", "grn": "\033[32m", "dim": "\033[2m", "rst": "\033[0m"}


def paint(s, color, on):
    return f"{C[color]}{s}{C['rst']}" if on else s


def render_text(ops, info, color):
    lines = [f"spec: {info['source']}  ({info['title']} {info['version']}, {info['format']})",
             f"base: {', '.join(info['bases']) or '-'}",
             f"operations: {len(ops)}  |  no auth declared: {sum(o.public for o in ops)}"
             f"  |  with hints: {sum(1 for o in ops if any(p.hints for p in o.params))}", ""]
    for o in sorted(ops, key=lambda x: (-x.score(), x.path, x.method)):
        auth = paint("NO-AUTH", "red", color) if o.public else paint(",".join(o.auth), "dim", color)
        line = f"[{o.score():>2}] {o.method:<7} {o.path}  {auth}"
        if o.probe.get("status"):
            st = o.probe["status"]
            col = "red" if st == 200 and not o.public else ("grn" if st == 200 else "dim")
            line += "  " + paint(f"-> {st} {o.probe['length']}b {o.probe['type']}", col, color)
        elif o.probe.get("error"):
            line += "  " + paint(f"-> error {o.probe['error']}", "dim", color)
        lines.append(line)
        for f in o.flags:
            lines.append("       " + paint(f"! {f}", "yel", color))
        for p in o.params:
            if p.hints:
                lines.append(f"       {p.location}:{p.name}  " + paint(" ".join(p.hints), "yel", color))
    return "\n".join(lines)


def render_paths(ops, bases):
    base = bases[0] if bases else ""
    seen, out = set(), []
    for o in ops:
        u = base + o.path
        if u not in seen:
            seen.add(u)
            out.append(u)
    return "\n".join(out)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Map the attack surface of an OpenAPI/Swagger spec.")
    ap.add_argument("source", help="spec file, spec URL, '-' for stdin, or base URL with --discover")
    ap.add_argument("-d", "--discover", action="store_true",
                    help="treat source as a base URL and probe common spec locations")
    ap.add_argument("-p", "--probe", action="store_true",
                    help="send unauthenticated GETs to GET endpoints and record status")
    ap.add_argument("-b", "--base", help="override base URL used for --probe / --paths")
    ap.add_argument("-H", "--header", action="append", default=[],
                    help="extra header for probes, e.g. 'X-Api-Version: 2' (repeatable)")
    ap.add_argument("-t", "--threads", type=int, default=3, help="probe threads (default 3)")
    ap.add_argument("--delay", type=float, default=0.2, help="seconds between probes per thread")
    ap.add_argument("--timeout", type=float, default=8)
    ap.add_argument("-k", "--insecure", action="store_true", help="skip TLS verification")
    ap.add_argument("--public-only", action="store_true", help="only show operations with no auth")
    out = ap.add_mutually_exclusive_group()
    out.add_argument("--json", action="store_true", help="JSON lines, one per operation")
    out.add_argument("--paths", action="store_true", help="just full URLs (feed to ffuf/nuclei/httpx)")
    ap.add_argument("--no-color", action="store_true")
    a = ap.parse_args(argv)

    ctx = make_ctx(a.insecure)
    try:
        if a.discover:
            src, spec = discover(a.source, a.timeout, ctx)
            if not spec:
                print("[-] no spec found at common paths", file=sys.stderr)
                return 2
            print(f"[+] found spec at {src}", file=sys.stderr)
        else:
            src, spec = load(a.source, a.timeout, ctx)
    except (OSError, ValueError, urllib.error.URLError) as e:
        print(f"[-] could not load spec: {e}", file=sys.stderr)
        return 2

    ops = analyze(spec)
    bases = [a.base.rstrip("/")] if a.base else base_urls(spec, src if src.startswith("http") else None)
    if a.probe:
        if not bases or not bases[0].startswith("http"):
            print("[-] no absolute base URL in spec, pass --base", file=sys.stderr)
            return 2
        headers = {}
        for h in a.header:
            k, _, v = h.partition(":")
            headers[k.strip()] = v.strip()
        probe_ops(ops, bases[0], a.threads, a.timeout, a.delay, ctx, headers)
    if a.public_only:
        ops = [o for o in ops if o.public]

    info = {"source": src, "title": (spec.get("info") or {}).get("title", "?"),
            "version": (spec.get("info") or {}).get("version", "?"),
            "format": f"openapi {spec['openapi']}" if "openapi" in spec else f"swagger {spec.get('swagger', '?')}",
            "bases": bases}
    if a.json:
        for o in ops:
            d = asdict(o)
            d["public"], d["score"] = o.public, o.score()
            print(json.dumps(d))
    elif a.paths:
        print(render_paths(ops, bases))
    else:
        print(render_text(ops, info, not a.no_color and sys.stdout.isatty()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
