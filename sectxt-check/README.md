# sectxt-check

`security.txt` tells researchers where to report a vulnerability. Many of the
files out there are expired or miss a required field, which defeats the purpose.
`sectxt-check` validates one against
[RFC 9116](https://www.rfc-editor.org/rfc/rfc9116).

## What it checks

| Check | Severity |
|---|---|
| File missing, no `Contact`, `Expires` missing, repeated, invalid or in the past | HIGH |
| `Contact` that is not a URI, links over `http://`, wrong content type, `Canonical` mismatch | MEDIUM |
| Only at the legacy path, `Expires` more than a year away | LOW |
| Unknown fields, not PGP signed | INFO |

## Usage

No dependencies, just Python 3.8+.

```bash
# live site: tries /.well-known/security.txt, then /security.txt
python3 sectxt_check.py example.com

# a file you are about to publish, no network
python3 sectxt_check.py -f public/.well-known/security.txt
```

Example output:

```
== security.txt
  [HIGH] Expires must appear exactly once, found 0
  [MEDIUM] Contact must be an https:, mailto: or tel: URI: me@example.com
  [INFO] not PGP signed (optional)
```

`--json` prints JSON lines. Exit code is `1` on any HIGH, so it fits in CI.

## Notes

- It notices a PGP signature but does not verify it.

## Tests

They run fully offline:

```bash
python3 -m unittest discover -s tests -v
```

## Disclaimer

For authorized use only: your own systems, or systems you have explicit written
permission to test. Don't use it on anything else.
