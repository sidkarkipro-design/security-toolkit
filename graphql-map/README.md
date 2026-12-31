# graphql-map

When a GraphQL endpoint has introspection on, you get the whole API in one JSON
file, and then you have to read it. The part that takes me longest is the graph
itself: `user(id)` may be locked down, but the same `User` object can often be
reached through `order.customer` or `search`, and each of those paths needs its
own access check. I didn't want to trace them by hand, so I wrote this.

`graphql-map` reads an introspection result, ranks the operations worth testing,
lists every path to a type and writes the query for any path you pick.

## What it does

- **Ranks queries, mutations and subscriptions** by argument names, including
  fields inside nested input objects:

  | Hint | Example names | Try |
  |---|---|---|
  | IDOR | `id`, `userId`, any `ID` argument | another account's IDs |
  | SSRF | `avatarUrl`, `webhook`, `callback` | a host you control |
  | REDIRECT | `redirect`, `returnTo`, `next` | open redirects |
  | PATH | `file`, `path`, `template` | traversal |
  | INJECTION | `filter`, `where`, `search`, `sort` | SQLi / NoSQLi |
  | MASS-ASSIGN | `role`, `verified`, `price` (mutations only) | setting it yourself |

  Enums, numbers and booleans don't get payload hints, since they can't carry one.
- **Flags operation names** like `admin`, `debug`, `export`, `impersonate`, and
  anything deprecated.
- **Lists sensitive-looking fields** (`resetToken`, `apiKey`, `ssn`...) with the
  shortest path to each one.
- **Finds every path to a type** (`--paths-to`), through interfaces and unions
  too, with the arguments each path needs.
- **Writes the operation** (`--query`) with sample variables, ready for Burp
  Repeater or GraphiQL.

It works offline on a saved file. If you give it a URL instead, it sends exactly
one request, the introspection query. It never sends the operations it writes.

## Usage

No dependencies, just Python 3.8+.

```bash
# saved introspection result (try the example in this folder)
python3 graphql_map.py examples/shop.json

# fetch it, with your session, and keep a copy
python3 graphql_map.py https://api.example.com/graphql -H 'Authorization: Bearer ...' --save schema.json

# every way to reach a User
python3 graphql_map.py schema.json --paths-to User

# the query for one of those paths
python3 graphql_map.py schema.json --query order.customer

# a mutation with every optional argument filled in
python3 graphql_map.py schema.json --query updateProfile --all-args

# only operations with an IDOR hint
python3 graphql_map.py schema.json --tag idor
```

`--paths-to User` on the example gives:

```
me
adminUsers
order.customer   needs order(id: ID!)
node.User   needs node(id: ID!)
orders.nodes.customer
node.Order.customer   needs node(id: ID!)
...
```

A capitalised step like `node.User` is an inline fragment (`... on User`). Copy
the path into `--query` as it is.

Other options: `--depth` (path length, default 5, or nesting for `--query`,
default 2), `--limit` for paths (default 50), `--json`, `-k` skip TLS
verification, `--timeout`, `--no-color`. Exit code is `2` on errors.

## Tips

- Test the paths to `User` with two accounts of your own. Use account A's session
  and account B's object ID, and compare what each path returns. One path that
  answers when the others refuse is the finding.
- `node(id:)` is worth a look on Relay-style APIs. One resolver serves many types,
  so a type without its own check is easy to miss.
- The number in brackets is only a sort key: +1 per hint, +2 per flagged word,
  +1 for mutations. The schema doesn't say which operations need a login, so
  neither does the tool.
- Sample variables are placeholders. Custom scalars like `DateTime` get `"test"`,
  which most servers reject until you put in a real value.
- Read a mutation before you send it, and use your own test data.
- Introspection being enabled is rarely a valid report by itself. What you find
  with it is.

## Limits

- It needs the introspection JSON. SDL files (`schema.graphql`) are not supported.
- It doesn't try to get around disabled introspection.
- Paths never visit the same type twice and start from queries, not mutations.
- Hints come from names. They tell you where to look, not what is broken.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

Tests run offline against the example schema and a local HTTP server.

## Disclaimer

For authorized security testing only: your own systems, or targets in scope of a
bug bounty program / pentest engagement you have written permission for.
Don't use it on anything else.
