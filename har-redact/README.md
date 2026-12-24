# har-redact

A HAR file is a great attachment for a bug report, because it shows the whole
flow. It also carries session cookies, bearer tokens and sometimes the password
from the login request. Cleaning that by hand is slow and easy to get wrong,
so I wrote this.

`har-redact` writes a cleaned copy of a HAR file. Each secret becomes a numbered
placeholder, and the same value always gets the same placeholder. A triager can
still see that the token from request 3 was reused in request 9.

## What it redacts

| Where | What |
|---|---|
| Cookies | Every value in `Cookie`, `Set-Cookie` and the HAR cookie lists. Names and flags stay |
| Headers | `Authorization` (the scheme stays), API key, token, CSRF and similar headers |
| URLs | Parameters such as `token`, `code`, `state` and `key`, and passwords in `user:pass@host` |
| Bodies | Passwords, tokens and keys in JSON, form, multipart and hidden HTML fields |
| Anywhere | JWTs, and any secret of 8+ characters found above, also URL, JSON or HTML encoded |

## Usage

No dependencies, just Python 3.8+. It works offline and never changes the original.

```bash
# writes login.redacted.har
python3 har_redact.py login.har

# keep only the target, drop analytics and other third parties
python3 har_redact.py login.har --host example.com

# extra JSON keys or headers, and email addresses
python3 har_redact.py login.har -n tenant_id -n X-Device --emails

# before attaching a file: exit code 1 if secrets are still found
python3 har_redact.py login.redacted.har --check
```

Options: `-o` output file (`-` for stdout), `-f` overwrite, `--keep` a name that
should not be redacted, `--values-file` exact values to remove, one per line,
`--drop-bodies` to remove all response bodies.

## Tips

- Use `--host` first. A normal browser capture is full of requests that have
  nothing to do with the bug.
- If the finding depends on a parameter such as `state`, use `--keep state` so
  the evidence stays readable.
- Put names, phone numbers or customer IDs in a `--values-file`. The tool can't
  guess which personal data is in a response.
- Read the result before you send it. It matches names and known values, so a
  secret under an unusual name can stay. `--check` uses the same rules and is
  not proof that the file is clean.
- Binary bodies are not scanned. The tool prints a note when there are any.
- Log out after recording. Redaction doesn't help if the original file leaks
  while the session is still valid.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## Disclaimer

For authorized security testing only: captures from your own systems, or from
targets you have written permission to test. Don't use it on anything else.
