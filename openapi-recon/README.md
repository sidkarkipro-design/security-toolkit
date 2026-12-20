# openapi-recon

Half the APIs I look at on bug bounty programs ship their Swagger/OpenAPI spec
publicly at `/v3/api-docs` or `/swagger.json`. That file is basically a map of
the whole backend, but scrolling through Swagger UI with 300 operations is slow
and you miss things. I wanted something that reads the spec and tells me where
to start: what has no auth, which parameters smell like IDOR or SSRF, and which
"protected" endpoints actually answer without a token.

`openapi-recon` takes a Swagger 2.0 or OpenAPI 3.x JSON spec and turns it into a
ranked attack-surface list.

## What it does

- **Finds the spec** (`--discover`): tries ~15 common locations
  (`/openapi.json`, `/v2/api-docs`, `/v3/api-docs`, `/swagger/v1/swagger.json`, ...).
- **Lists every operation** with method, path and the auth schemes it requires.
  Handles global vs per-operation `security`, and treats `security: [{}]`
  (auth optional) as public.
- **Resolves `$ref`s**, shared path parameters, `allOf/oneOf/anyOf` and nested
  request-body fields, so body params like `profile.avatarUrl` show up too.
- **Tags parameters by name** with the bug class worth trying:

  | Tag | Example names | Try |
  |---|---|---|
  | IDOR | `id`, `userId`, `order_id` | other users' IDs |
  | SSRF | `url`, `webhookUrl`, `callback`, `avatar_url` | internal hosts, metadata IPs |
  | REDIRECT | `redirect_uri`, `next`, `returnTo` | open redirect / OAuth token leaks |
  | PATH | `file`, `filename`, `template` | `../` traversal, LFI |
  | MASS-ASSIGN | `role`, `isAdmin`, `plan`, `balance` | setting it yourself on create/update |
  | INJECTION | `q`, `filter`, `sort`, `order_by` | SQLi / NoSQLi |
  | RCE / XXE | `cmd`, `script`, `xml` | you know |

- **Flags paths**: `/admin`, `/internal`, `/debug`, `/actuator`, export/backup/upload,
  `beta`/`legacy`/`v0` versions, GraphQL, and anything marked `deprecated`.
- **Probes without credentials** (`--probe`): sends one plain GET to each GET
  endpoint (path params filled with `1`, endpoints with required query params
  skipped) and records the status. An endpoint that declares auth but returns
  `200` gets bumped to the top in red. That's the one to look at first.

It never sends anything other than GET, uses 3 threads with a 0.2 s delay by
default, and doesn't touch POST/PUT/DELETE at all.

## Usage

No dependencies, Python 3.8+.

```bash
# analyze a spec you downloaded
python3 openapi_recon.py swagger.json

# find the spec on a target, then probe GET endpoints without auth
python3 openapi_recon.py https://api.example.com --discover --probe

# spec URL directly, override the base URL used for probing
python3 openapi_recon.py https://example.com/v2/api-docs -p -b https://api.example.com/v2

# only the operations with no auth declared
python3 openapi_recon.py spec.json --public-only

# full URLs for ffuf / nuclei / httpx
python3 openapi_recon.py spec.json --paths > api-urls.txt

# JSON lines for jq
python3 openapi_recon.py spec.json --json | jq 'select(.public)'
```

Other options: `-H 'Name: value'` (extra probe header, repeatable), `-t` threads,
`--delay`, `--timeout`, `-k` skip TLS verification, `--no-color`.
YAML specs: convert first with `yq -o json spec.yaml > spec.json`.

## Tips

- The score in brackets is just a sort key: no-auth +2, each hint +1, each path
  flag +2, "declares auth but answered 200" +5. Read top to bottom.
- A 200 on a "protected" endpoint isn't automatically a bug. Check the body:
  sometimes it's a generic error page with status 200. If it's real user data,
  you have a broken-auth finding.
- Specs are often older or newer than prod. Endpoints marked `deprecated` or
  under `/v1` when the app uses `/v2` are still deployed surprisingly often, and
  they tend to miss the newer auth checks.
- MASS-ASSIGN hints on a `PATCH /users/{id}` body are gold. Register a normal
  account and try sending `role` or `isAdmin` in your own profile update.
- If `--discover` finds nothing, check the JS bundles for the spec path
  (`js-endpoint-miner` in this repo helps) or try `/swagger-ui/index.html` and
  read the config URL from it.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

Tests run fully offline against fixture specs and a local HTTP server.

## Disclaimer

For authorized security testing only: your own systems, or targets in scope of a
bug bounty program / pentest engagement you have written permission for.
Don't use it on anything else.
