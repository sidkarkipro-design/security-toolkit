# cert-watch

An expired certificate takes a site down just as well as an outage does, and it
is completely predictable. `cert-watch` checks a list of hosts and puts the ones
that expire first at the top.

It makes one normal TLS handshake per host and sends nothing else.

## What it reports

| Situation | Severity |
|---|---|
| Expired, self-signed, wrong host name or untrusted issuer | HIGH |
| Expires within 7 days (`--crit`) | HIGH |
| Expires within 30 days (`--warn`) | MEDIUM |
| More time left than that | OK |
| Host unreachable | ERROR |

## Usage

No dependencies, just Python 3.8+.

```bash
python3 cert_watch.py example.com mail.example.com:993
python3 cert_watch.py -l hosts.txt --warn 45 --json
```

Example output:

```
[HIGH] old.example.com  certificate rejected: certificate has expired
[MEDIUM] shop.example.com  expires in 19 day(s)  (Example CA, TLSv1.3)
[OK] example.com  expires in 71 day(s)  (Example CA, TLSv1.3)
```

Exit code is `1` on any HIGH or ERROR, so it works in a daily cron job.

## Notes

- For a rejected certificate Python only gives the reason, not the dates.
- STARTTLS services (SMTP on 587, for example) are not supported.

## Tests

They run fully offline:

```bash
python3 -m unittest discover -s tests -v
```

## Disclaimer

For authorized use only: your own systems, or systems you have explicit written
permission to test. Don't use it on anything else.
