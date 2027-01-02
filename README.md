# security-toolkit

A growing collection of small tools I use (and build) for recon, enumeration and
bug bounty work. One folder per tool, mostly Python and Bash, stdlib-first so
they run anywhere without a `pip install` marathon.

New tools get added regularly. Each one has its own README with usage and notes.

## Tools

| Tool | Category | Description |
|---|---|---|
| [cors-probe](./cors-probe) | Web / misconfig | Tests endpoints for CORS misconfigurations (origin reflection, null, regex bypasses) |
| [js-endpoint-miner](./js-endpoint-miner) | JS analysis | Extracts endpoints, URLs, source maps and leaked secrets from JavaScript bundles |
| [takeover-check](./takeover-check) | Subdomain / DNS | Finds subdomain takeover candidates: dangling CNAMEs and unclaimed-service fingerprints |
| [nmap-triage](./nmap-triage) | Parsers / triage | Turns Nmap XML into a prioritized report (text, Markdown, CSV, JSON) and diffs two scans |
| [openapi-recon](./openapi-recon) | API testing | Maps an OpenAPI/Swagger spec to a ranked attack surface: no-auth ops, IDOR/SSRF/mass-assignment hints, unauthenticated probing |
| [url-sift](./url-sift) | Wordlists / URL triage | Collapses gau/wayback URL dumps into unique patterns, tags redirect/LFI/IDOR/XSS params, exports param and path wordlists |
| [csp-lint](./csp-lint) | Web / headers | Reviews Content-Security-Policy headers and meta tags, and explains weak or ignored directives |
| [cert-watch](./cert-watch) | TLS / monitoring | Warns about TLS certificates that are expired, rejected or about to expire |
| [sectxt-check](./sectxt-check) | Web / disclosure | Validates security.txt files against RFC 9116 |
| [scope-guard](./scope-guard) | Scope / safety | Filters target lists down to what the scope file allows, exclusions always win |
| [authlog-triage](./authlog-triage) | Blue team / logs | Summarises SSH logins in auth.log and flags successful logins after brute force |
| [mail-auth-check](./mail-auth-check) | Mail / DNS | Reviews SPF and DMARC records and explains what is weak |
| [dockerfile-lint](./dockerfile-lint) | Containers / CI | Finds secrets, unpinned images, root users and unsafe downloads in Dockerfiles |
| [file-integrity](./file-integrity) | Blue team / forensics | Records SHA-256 hashes of a folder and reports added, modified and removed files |
| [compose-lint](./compose-lint) | Containers | Finds host access, exposed databases and plain secrets in Docker Compose projects |
| [workflow-lint](./workflow-lint) | CI/CD | Finds script injection, unpinned actions and broad permissions in GitHub Actions workflows |
| [sshd-lint](./sshd-lint) | Hardening | Reviews sshd_config or sshd -T output for weak settings, including Match blocks |
| [ldif-triage](./ldif-triage) | Active Directory | Finds roastable accounts, risky delegation, readable passwords and weak policy in ldapsearch dumps, offline |
| [har-redact](./har-redact) | Reporting | Removes cookies, tokens and passwords from HAR files before you attach them to a report |
| [id-triage](./id-triage) | Access control / IDOR | Identifies object ID formats, decodes embedded time, MAC and counters, and rates how guessable they are, offline |
| [cookie-lint](./cookie-lint) | Web / sessions | Reviews Set-Cookie headers, rates session cookies harder and flags cookies browsers will reject |
| [report-lint](./report-lint) | Reporting | Checks a Markdown bug report for unredacted secrets, CVSS mismatches, missing sections and leftovers before you submit it |
| [manifest-triage](./manifest-triage) | Mobile / Android | Finds exported components, weak permissions and deep links in a decoded AndroidManifest.xml and prints adb commands to test them |
| [aws-policy-triage](./aws-policy-triage) | Cloud / AWS | Finds public access, weak role trust (GitHub OIDC, vendors) and privilege escalation in saved AWS policies, offline |
| [graphql-map](./graphql-map) | API testing / GraphQL | Ranks operations in a GraphQL introspection result, lists every path to a type and writes the query for it |
| [oauth-lint](./oauth-lint) | Web / OAuth | Reviews OAuth/OIDC authorization URLs (also from HAR files) and discovery documents for weak PKCE, state, redirects and flows, offline |
| [evidence-log](./evidence-log) | Reporting / evidence | Keeps a hash-chained log of what you tested with hashed proof files, verifies it and exports a Markdown timeline, offline |

## Disclaimer

Everything here is for **authorized security testing and education only**.
Only run these tools against systems you own or have explicit written permission
to test. I'm not responsible for misuse.

## License

MIT
