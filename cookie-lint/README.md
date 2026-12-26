# cookie-lint

Cookie flags are easy to check and easy to get wrong. Most scanners print
"missing HttpOnly" for every cookie on the site, including the one that stores
the dark mode setting, and the session cookie that matters gets lost in the
list. So I wrote this.

`cookie-lint` reads `Set-Cookie` headers, guesses which cookies carry a session,
and rates those harder than the rest. It also points out cookies that browsers
will reject because the attributes contradict each other.

## What it checks

| Check | Why it matters |
|---|---|
| No `Secure` | The cookie is also sent over plain HTTP. HIGH on a session cookie |
| No `HttpOnly` | Any XSS can read it. CSRF cookies are only noted, they are often readable on purpose |
| `SameSite` missing, unknown or `None` | Decides whether the cookie goes along on cross-site requests |
| `SameSite=None` without `Secure` | Chrome rejects the cookie |
| `__Host-` / `__Secure-` prefix rules | Browsers reject the cookie if the rules are not met |
| `Domain` that does not cover the host | Rejected as well, usually a config mistake |
| `Domain` on a session cookie | Every subdomain receives the session |
| Session lifetime over 30 days | A stolen cookie stays useful for longer |

A cookie counts as session-like if its name looks like one (`PHPSESSID`,
`connect.sid`, `access_token`...) or its value starts like a JWT. It's a guess
based on common names, so check the ones it doesn't tag too.

## Usage

No dependencies, just Python 3.8+.

```bash
# single target
python3 cookie_lint.py https://app.example.com/login

# list of URLs
python3 cookie_lint.py -l urls.txt -t 5

# headers you already saved, no requests sent
curl -s -D - -o /dev/null https://app.example.com/ > headers.txt
python3 cookie_lint.py -f headers.txt --origin https://app.example.com/

# JSON lines
python3 cookie_lint.py --json https://app.example.com/ > cookies.jsonl
```

Example output:

```
sid [session-like]  (https://app.example.com/login)
  attributes: path=/; domain=example.com; httponly
  HIGH   no Secure flag, the cookie is also sent over plain HTTP
  MEDIUM Domain=example.com shares this session with every subdomain
  LOW    no SameSite attribute, the default differs between browsers, so set it explicitly
```

Other options: `-k` skip TLS verification, `--timeout`, `--no-color`. Exit code
is `1` if anything HIGH is found, `2` if a URL failed, otherwise `0`.

It reads cookies on every redirect hop, but only follows redirects on the same
host so it doesn't wander out of scope. Cookie values are never printed, so the
output can go in a report.

## Tips

- The real session cookie usually appears after login. Log in through your proxy,
  save the response headers and use `-f`. A plain GET only shows pre-login cookies.
- `Domain=example.com` on a session gets more interesting next to a subdomain
  takeover or an XSS on some forgotten subdomain. Check them together.
- A missing flag alone is often marked informational or out of scope on bug bounty
  programs. Read the policy first and show the impact.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

They run offline against a local test server.

## Disclaimer

For authorized security testing only: your own systems, or targets in scope of a
bug bounty program / pentest engagement you have written permission for.
Don't use it on anything else.
