#!/usr/bin/env python3
"""graphql-map: rank the operations in a GraphQL schema and find every path to a type."""
import argparse
import collections
import json
import re
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request

NAME = re.compile(r"^[_A-Za-z][_0-9A-Za-z]*$")
BUILTIN = {"Int", "Float", "Boolean", "String", "ID"}
MAX_BYTES = 30 * 1024 * 1024

TAGS = {
    "SSRF": {"url", "urls", "uri", "webhook", "callback", "endpoint", "host", "domain", "proxy"},
    "REDIRECT": {"redirect", "return", "next"},
    "PATH": {"file", "filename", "path", "dir", "directory", "folder", "template"},
    "INJECTION": {"filter", "where", "query", "search", "sort", "order", "expression", "sql", "q"},
    "MASS-ASSIGN": {"role", "roles", "admin", "permission", "permissions", "scopes", "plan", "balance",
                    "credit", "credits", "price", "discount", "verified", "approved", "owner", "status"},
}
RISKY_WORDS = {"admin", "internal", "debug", "test", "impersonate", "sudo", "export", "import", "backup",
               "upload", "exec", "execute", "config", "legacy", "all"}
SECRET_WORDS = {"password", "passwd", "secret", "token", "salt", "ssn", "otp", "totp", "mfa", "apikey",
                "credential", "credentials", "iban", "cvv"}
SECRET_PAIRS = {("api", "key"), ("private", "key"), ("access", "key"), ("recovery", "code"),
                ("recovery", "codes"), ("backup", "codes"), ("card", "number")}
PAGING = {"page", "next", "cursor", "continuation", "after", "before"}

TYPE_REF = "kind name " + "ofType { kind name " * 8 + "}" * 8
# The full standard query, so a saved result also loads in GraphiQL, Voyager and similar tools.
INTROSPECTION = """query IntrospectionQuery { __schema {
  queryType { name } mutationType { name } subscriptionType { name }
  types { kind name description
    fields(includeDeprecated: true) { name description isDeprecated deprecationReason
      args { ...Input } type { ...Ref } }
    inputFields { ...Input }
    interfaces { ...Ref }
    enumValues(includeDeprecated: true) { name description isDeprecated deprecationReason }
    possibleTypes { ...Ref } }
  directives { name description locations args { ...Input } } } }
fragment Input on __InputValue { name description defaultValue type { ...Ref } }
fragment Ref on __Type { %s }""" % TYPE_REF


class SchemaError(Exception):
    pass


def words(name):
    """userIDs -> [user, ids], avatarURL -> [avatar, url]."""
    name = re.sub(r"([A-Z]{2,})s(?![a-z])", lambda m: m.group(1).capitalize() + "s", name)
    return [w.lower() for w in re.findall(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+", name)]


def checked(name):
    # Names come from the target. Anything that is not a GraphQL name could be a terminal escape.
    if not isinstance(name, str) or not NAME.match(name):
        raise SchemaError(f"invalid name in schema: {name!r}")
    return name


class Ref:
    """A type reference such as [Order!]!"""

    def __init__(self, raw):
        self.required = raw["kind"] == "NON_NULL"
        inner = raw["ofType"] if self.required else raw
        self.is_list = inner["kind"] == "LIST"
        if self.is_list:
            self.item = Ref(inner["ofType"])
            self.name, self.text = self.item.name, f"[{self.item.text}]"
        else:
            self.item = None
            self.name = self.text = checked(inner["name"])
        if self.required:
            self.text += "!"


class Input:
    def __init__(self, raw):
        self.name = checked(raw["name"])
        self.type = Ref(raw["type"])
        self.required = self.type.required and raw.get("defaultValue") is None


class Field:
    def __init__(self, raw):
        self.name = checked(raw["name"])
        self.type = Ref(raw["type"])
        self.args = [Input(a) for a in raw.get("args") or []]
        self.deprecated = bool(raw.get("isDeprecated"))

    @property
    def needs(self):
        return [a for a in self.args if a.required]


class Schema:
    def __init__(self, raw):
        try:
            self.kinds, self.fields, self.inputs, self.enums, self.possible = {}, {}, {}, {}, {}
            for t in raw["types"]:
                name = checked(t["name"])
                self.kinds[name] = t["kind"]
                self.fields[name] = {f["name"]: Field(f) for f in t.get("fields") or []}
                self.inputs[name] = [Input(i) for i in t.get("inputFields") or []]
                self.enums[name] = [checked(v["name"]) for v in t.get("enumValues") or []]
                self.possible[name] = [checked(p["name"]) for p in t.get("possibleTypes") or []]
            self.roots = {}
            for op in ("query", "mutation", "subscription"):
                root = raw.get(op + "Type")
                if root:
                    self.roots[op] = checked(root["name"])
        except (KeyError, TypeError, AttributeError) as err:
            raise SchemaError(f"incomplete introspection result ({type(err).__name__}: {err})") from None
        if self.roots.get("query") not in self.fields:
            raise SchemaError("the schema has no query type")

    def composite(self, name):
        return self.kinds.get(name) in ("OBJECT", "INTERFACE", "UNION")

    def abstract(self, name):
        return self.kinds.get(name) in ("INTERFACE", "UNION")

    def steps(self, name):
        """(segment, next type, Field or None) for every way to go one level deeper."""
        for field in self.fields.get(name, {}).values():
            if self.composite(field.type.name):
                yield field.name, field.type.name, field
        if self.abstract(name):
            for concrete in self.possible.get(name, []):
                yield concrete, concrete, None


def load(text):
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        raise SchemaError("not valid JSON (SDL files are not supported, save the introspection result)") from None
    if isinstance(data, dict) and isinstance(data.get("data"), dict):
        data = data["data"]
    if not isinstance(data, dict) or not isinstance(data.get("__schema"), dict):
        errors = data.get("errors") if isinstance(data, dict) else None
        if isinstance(errors, list) and errors and isinstance(errors[0], dict):
            raise SchemaError(f"server answered: {str(errors[0].get('message'))[:200]!r}")
        raise SchemaError("no __schema in this JSON")
    return Schema(data["__schema"])


# --- triage -----------------------------------------------------------------

def is_secret(schema, field):
    if field.type.name in ("Boolean", "Int", "Float") or schema.kinds.get(field.type.name) != "SCALAR":
        return False
    parts = words(field.name)
    if PAGING & set(parts):
        return False
    return bool(SECRET_WORDS & set(parts)) or any(pair in SECRET_PAIRS for pair in zip(parts, parts[1:]))


def tags_for(schema, item, op):
    parts, kind = words(item.name), schema.kinds.get(item.type.name)
    found = set()
    if kind == "SCALAR" and item.type.name != "Boolean" and item.name != "clientMutationId":
        by_name = parts and parts[-1] in ("id", "ids", "uuid", "uuids", "guid")
        if by_name or (item.type.name == "ID" and not PAGING & set(parts)):
            found.add("IDOR")
    for tag, vocabulary in TAGS.items():
        if tag == "MASS-ASSIGN":
            hit = op == "mutation" and vocabulary & set(parts)
        else:
            # A String or custom scalar can carry a payload. Enums, numbers and booleans cannot.
            hit = kind == "SCALAR" and item.type.name not in ("Boolean", "Int", "Float", "ID") \
                and vocabulary & set(parts)
        if hit:
            found.add(tag)
    return found


def walk_inputs(schema, items, prefix="", seen=()):
    for item in items:
        yield prefix + item.name, item
        name = item.type.name
        if schema.kinds.get(name) == "INPUT_OBJECT" and name not in seen:
            yield from walk_inputs(schema, schema.inputs[name], prefix + item.name + ".", seen + (name,))


def triage(schema):
    found = []
    for op, root in schema.roots.items():
        for field in schema.fields.get(root, {}).values():
            hints = collections.defaultdict(list)
            for path, item in walk_inputs(schema, field.args):
                for tag in tags_for(schema, item, op):
                    hints[tag].append(path)
            flags = sorted(RISKY_WORDS & set(words(field.name)))
            if field.deprecated:
                flags.append("deprecated")
            score = len(hints) + 2 * len(flags) + (op == "mutation")
            found.append({
                "operation": op, "name": field.name, "score": score, "flags": flags,
                "args": {a.name: a.type.text for a in field.args}, "returns": field.type.text,
                "hints": {tag: hints[tag] for tag in sorted(hints)},
            })
    return sorted(found, key=lambda r: (-r["score"], r["operation"], r["name"]))


# --- paths ------------------------------------------------------------------

def shortest_paths(schema):
    """Shortest path from the query root to every reachable type."""
    root = schema.roots["query"]
    best, queue = {root: ()}, collections.deque([root])
    while queue:
        here = queue.popleft()
        for segment, target, _ in schema.steps(here):
            if target not in best:
                best[target] = best[here] + (segment,)
                queue.append(target)
    return best


def secret_fields(schema):
    best, roots = shortest_paths(schema), set(schema.roots.values())
    rows = []
    for name, path in best.items():
        if name.startswith("__"):
            continue
        for field in schema.fields.get(name, {}).values():
            if is_secret(schema, field):
                where = field.name if name in roots else f"{name}.{field.name}"
                rows.append({"field": where, "path": ".".join(path + (field.name,))})
    return sorted(rows, key=lambda r: (r["path"].count("."), r["path"]))


def paths_to(schema, target, depth, limit):
    """Every path from the query root to a type, shortest first, without visiting a type twice."""
    if not schema.composite(target):
        raise SchemaError(f"{target!r} is not an object, interface or union in this schema")
    # Distance to the target from each type, so the search never enters a branch that cannot finish.
    parents = collections.defaultdict(set)
    for name in schema.kinds:
        for _, child, _ in schema.steps(name):
            parents[child].add(name)
    distance, queue = {target: 0}, collections.deque([target])
    while queue:
        here = queue.popleft()
        for parent in parents[here]:
            if parent not in distance:
                distance[parent] = distance[here] + 1
                queue.append(parent)

    root, found = schema.roots["query"], []
    queue = collections.deque([(root, (), (root,), ())])
    while queue:
        here, path, seen, needs = queue.popleft()
        if here == target and path:
            if len(found) == limit:
                return found, True
            found.append({"path": ".".join(path), "needs": list(needs)})
            continue
        for segment, child, field in schema.steps(here):
            if child in seen or len(path) + 1 + distance.get(child, depth) > depth:
                continue
            extra = tuple(f"{segment}({a.name}: {a.type.text})" for a in field.needs) if field else ()
            queue.append((child, path + (segment,), seen + (child,), needs + extra))
    return found, False


# --- query builder ----------------------------------------------------------

def sample(schema, ref, all_args, seen=()):
    if ref.is_list:
        # An empty list is always valid and ends a recursive input type.
        if ref.name in seen:
            return []
        return [sample(schema, ref.item, all_args, seen)]
    kind = schema.kinds.get(ref.name)
    if kind == "ENUM":
        return (schema.enums[ref.name] or [None])[0]
    if kind == "INPUT_OBJECT":
        inside = seen + (ref.name,)
        return {i.name: sample(schema, i.type, all_args, inside) for i in schema.inputs[ref.name]
                if i.required or (all_args and i.type.name not in inside)}
    return {"Int": 1, "Float": 1.0, "Boolean": True, "ID": "1"}.get(ref.name, "test")


class Builder:
    def __init__(self, schema, depth, all_args):
        self.schema, self.depth, self.all_args = schema, depth, all_args
        self.variables, self.types = {}, {}

    def call(self, field):
        passed = []
        for arg in field.args:
            if not (arg.required or self.all_args):
                continue
            name, count = arg.name, 1
            while name in self.types:
                count += 1
                name = f"{arg.name}{count}"
            self.types[name] = arg.type.text
            self.variables[name] = sample(self.schema, arg.type, self.all_args)
            passed.append(f"{arg.name}: ${name}")
        return field.name + (f"({', '.join(passed)})" if passed else "")

    def select(self, name, depth, pad, seen=()):
        """Selection lines for a type: all leaf fields, plus nested objects while depth lasts."""
        lines = []
        if self.schema.kinds.get(name) == "UNION":
            lines.append(pad + "__typename")
            used = set()
            for concrete in self.schema.possible[name]:
                body = self.select(concrete, depth, pad + "  ", seen + (name,))
                # The same field may have another type in the next member, which is a validation error.
                for i, line in enumerate(body):
                    key = line.strip().split(" ")[0]
                    if line.startswith(pad + "  ") and line[len(pad) + 2] not in " }" and key != "__typename":
                        if key in used:
                            body[i] = f"{pad}  {concrete}_{key}: {line.strip()}"
                        used.add(key)
                lines += [f"{pad}... on {concrete} {{", *body, pad + "}"]
            return lines
        for field in self.schema.fields.get(name, {}).values():
            if field.needs:
                continue
            child = field.type.name
            if not self.schema.composite(child):
                lines.append(pad + field.name)
            elif depth > 1 and child not in seen + (name,):
                body = self.select(child, depth - 1, pad + "  ", seen + (name,))
                lines += [f"{pad}{field.name} {{", *body, pad + "}"]
        return lines or [pad + "__typename"]

    def build(self, path):
        segments = path.split(".")
        op = segments.pop(0) if segments[0] in self.schema.roots and len(segments) > 1 else None
        ops = [op] if op else list(self.schema.roots)
        op = next((o for o in ops if segments[0] in self.schema.fields.get(self.schema.roots[o], {})), None)
        if not op:
            raise SchemaError(f"no operation called {segments[0]!r}")
        here, opened = self.schema.roots[op], []
        for segment in segments:
            field = self.schema.fields.get(here, {}).get(segment)
            if field:
                opened.append(self.call(field))
                here = field.type.name
            elif self.schema.abstract(here) and segment in self.schema.possible[here]:
                opened.append(f"... on {segment}")
                here = segment
            else:
                raise SchemaError(f"{here} has no field {segment!r}")
        lines = []
        leaf = not self.schema.composite(here)
        for level, text in enumerate(opened, 1):
            closed = leaf and level == len(opened)
            lines.append("  " * level + text + ("" if closed else " {"))
        if not leaf:
            lines += self.select(here, self.depth, "  " * (len(opened) + 1))
        lines += ["  " * level + "}" for level in range(len(opened) - leaf, 0, -1)]
        declared = ", ".join(f"${n}: {t}" for n, t in self.types.items())
        title = "".join(s[0].upper() + s[1:] for s in segments)
        head = f"{op} {title}" + (f"({declared})" if declared else "") + " {"
        return "\n".join([head, *lines, "}"]), self.variables


# --- input ------------------------------------------------------------------

class NoRedirect(urllib.request.HTTPRedirectHandler):
    # Following one would turn the POST into a GET and send your headers to another host.
    def redirect_request(self, *args, **kwargs):
        return None


def fetch(url, headers, timeout=15, insecure=False):
    if urllib.parse.urlsplit(url).scheme not in ("http", "https"):
        raise SchemaError("the URL must start with http:// or https://")
    context = ssl.create_default_context()
    if insecure:
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    body = json.dumps({"operationName": "IntrospectionQuery", "query": INTROSPECTION}).encode()
    request = urllib.request.Request(url, body, {"Content-Type": "application/json", "User-Agent": "graphql-map",
                                                 "Accept": "application/json", **headers})
    opener = urllib.request.build_opener(NoRedirect, urllib.request.HTTPSHandler(context=context))
    try:
        with opener.open(request, timeout=timeout) as response:
            raw = response.read(MAX_BYTES + 1)
    except urllib.error.HTTPError as err:
        if 300 <= err.code < 400:
            raise SchemaError(f"redirected to {err.headers.get('Location')!r}, use that URL if it is in scope") from None
        raw = err.read(MAX_BYTES + 1)
        if b'"errors"' not in raw:
            raise SchemaError(f"HTTP {err.code}") from None
    except (OSError, ValueError) as err:
        raise SchemaError(f"request failed: {err}") from None
    if len(raw) > MAX_BYTES:
        raise SchemaError("response is larger than 30 MB")
    return raw.decode("utf-8", "replace")


def header(value):
    name, colon, rest = value.partition(":")
    if not colon or not name.strip():
        raise argparse.ArgumentTypeError("use 'Name: value'")
    return name.strip(), rest.strip()


def positive(value):
    if not value.isdigit() or int(value) < 1:
        raise argparse.ArgumentTypeError("must be 1 or more")
    return int(value)


# --- output -----------------------------------------------------------------

def show_report(rows, secrets, color):
    paint = (lambda code, s: f"\033[{code}m{s}\033[0m") if color else (lambda code, s: s)
    for row in rows:
        args = ", ".join(f"{n}: {t}" for n, t in row["args"].items())
        flags = "  " + paint("31", " ".join(row["flags"])) if row["flags"] else ""
        print(f"[{row['score']}] {row['operation']:<8} {paint('1', row['name'])}"
              f"{'(' + args + ')' if args else ''}: {row['returns']}{flags}")
        for tag, where in row["hints"].items():
            print(f"      {paint('33', f'{tag:<11}')} {', '.join(where)}")
    if secrets:
        print("\nSensitive-looking fields you can ask for (shortest path)")
        for row in secrets:
            print(f"  {paint('31', row['field'])}  via  {row['path']}")


def main(argv=None):
    ap = argparse.ArgumentParser(description="Rank the operations in a GraphQL schema and find every path to a type.")
    ap.add_argument("schema", help="saved introspection JSON, - for stdin, or an http(s) URL (sends one request)")
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--paths-to", metavar="TYPE", help="list every query path that reaches this type")
    mode.add_argument("--query", metavar="PATH", help="print a ready operation, e.g. order or order.customer")
    ap.add_argument("--tag", type=str.upper, choices=["IDOR", *TAGS], help="only operations with this hint")
    ap.add_argument("--depth", type=positive, help="path length for --paths-to (default 5), "
                                                   "nesting for --query (default 2)")
    ap.add_argument("--limit", type=positive, default=50, help="most paths to print (default 50)")
    ap.add_argument("--all-args", action="store_true", help="--query: fill optional arguments too")
    ap.add_argument("--save", metavar="FILE", help="save the introspection result fetched from a URL")
    ap.add_argument("-H", "--header", action="append", default=[], type=header, metavar="'Name: value'")
    ap.add_argument("-k", "--insecure", action="store_true", help="skip TLS verification")
    ap.add_argument("--timeout", type=float, default=15)
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--no-color", action="store_true")
    args = ap.parse_args(argv)

    try:
        if re.match(r"https?://", args.schema, re.I):
            text = fetch(args.schema, dict(args.header), args.timeout, args.insecure)
            schema = load(text)
            if args.save:
                with open(args.save, "w", encoding="utf-8") as handle:
                    handle.write(text)
        else:
            if args.schema == "-":
                text = sys.stdin.read()
            else:
                with open(args.schema, encoding="utf-8-sig") as handle:
                    text = handle.read()
            schema = load(text)

        if args.query:
            query, variables = Builder(schema, args.depth or 2, args.all_args).build(args.query)
            if args.json:
                print(json.dumps({"query": query, "variables": variables}))
            else:
                print(query + "\n\n" + json.dumps(variables, indent=2))
        elif args.paths_to:
            found, more = paths_to(schema, args.paths_to, args.depth or 5, args.limit)
            if args.json:
                print(json.dumps({"type": args.paths_to, "paths": found, "truncated": more}))
            else:
                for row in found:
                    print(row["path"] + (f"   needs {', '.join(row['needs'])}" if row["needs"] else ""))
                print(f"{len(found)} paths to {args.paths_to}" + (", more exist (raise --limit)" if more else ""),
                      file=sys.stderr)
        else:
            rows = [r for r in triage(schema) if not args.tag or args.tag in r["hints"]]
            secrets = [] if args.tag else secret_fields(schema)
            if args.json:
                print(json.dumps({"operations": rows, "sensitive_fields": secrets}))
            else:
                show_report(rows, secrets, sys.stdout.isatty() and not args.no_color)
    except (SchemaError, OSError, UnicodeDecodeError) as err:
        print(f"[!] {err}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
