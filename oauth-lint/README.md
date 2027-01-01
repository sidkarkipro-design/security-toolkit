# oauth-lint

Every "Login with..." button sends the browser to a long authorization URL, and
most of the interesting settings are right there in the query string: is there a
`state`, is PKCE used, where does the response go. Reading those by eye is slow
and it's easy to miss what *isn't* there. So I wrote this.

`oauth-lint` reads OAuth 2.0 / OpenID Connect authorization URLs, or a saved
discovery document, and explains what looks weak. It works offline and never
sends a request.

## What it checks

**Authorization requests**

| Check | Severity |
|---|---|
| Plain http endpoint or `redirect_uri` (loopback is fine) | HIGH |
| `client_secret` in the URL, tokens requested in the query string | HIGH |
| PKCE missing, or using `plain` (the default if the method is left out) | MEDIUM |
| No `state`, PKCE or `nonce` at all | MEDIUM |
| Access token returned through the browser (implicit / hybrid) | MEDIUM |
| `id_token` from the authorization endpoint without a `nonce` | MEDIUM |
| Same `state`, `nonce` or `code_challenge` in different logins | MEDIUM |
| Short `state`, malformed challenge, repeated parameters | LOW |

**Discovery documents**: http endpoints, `alg=none`, missing or `plain` PKCE,
password grant, implicit response types, dynamic client registration.

If the parameters are inside a signed `request` object, it decodes and checks
them. If they're behind a `request_uri`, it says so instead of guessing.

## Usage

No dependencies, just Python 3.8+.

```bash
# one URL (keep the quotes, the & matters)
python3 oauth_lint.py 'https://login.example.com/authorize?client_id=web&response_type=code'

# find every authorization request in a HAR, log or text file
python3 oauth_lint.py login.har

# a saved discovery document
curl -s https://login.example.com/.well-known/openid-configuration -o oidc.json
python3 oauth_lint.py oidc.json

# only medium and up, as JSON lines
python3 oauth_lint.py login.har --min medium --json
```

Exit code is `1` if anything HIGH is found and `2` if there was nothing to review.
Output shows the endpoint and `client_id`, never the state, nonce or secret values.

## Tips

- Record two separate logins in one HAR. That's the only way to spot a `state`
  that never changes.
- A `state` in the URL doesn't prove the app verifies it. In your own test
  account, change it on the callback and see if the login still completes.
- Missing PKCE on a confidential client (one with a server side secret) is usually
  a hardening note, not a vulnerability. The URL alone can't tell you which one it is.
- Treat these as leads. Show real impact before you report anything.
- HAR files contain live sessions, so clean them with [har-redact](../har-redact)
  before you share them.

The checks follow RFC 9700 (OAuth 2.0 Security Best Current Practice), RFC 7636
(PKCE), RFC 8414 and OpenID Connect Core.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## Disclaimer

For authorized security testing only: your own systems, or targets in scope of a
bug bounty program / pentest engagement you have written permission for.
Don't use it on anything else.
