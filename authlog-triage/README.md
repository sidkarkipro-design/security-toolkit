# authlog-triage

Any server with SSH on the internet collects thousands of failed logins. The
line that matters is the one where a login finally worked. `authlog-triage`
reads `auth.log` and puts that line on top.

It only reads files.

## What it flags

| Finding | Severity |
|---|---|
| Successful login after 10 or more failures from the same address | HIGH |
| 10 or more failures from one address (`-n` to change) | MEDIUM |
| Root logged in with a password | MEDIUM |
| A few failures, probably a typo (shown with `--all`) | LOW |

## Usage

No dependencies, just Python 3.8+.

```bash
# rotated logs too, oldest first so the order of events is right
sudo python3 authlog_triage.py /var/log/auth.log.2.gz /var/log/auth.log.1 /var/log/auth.log

# systems that only have the journal (the unit is sshd on some distros)
journalctl -u ssh | python3 authlog_triage.py -
```

Example output:

```
[HIGH] 192.0.2.9  login as 'root' (password) after 214 failures
[MEDIUM] 192.0.2.9  root logged in with a password
[MEDIUM] 198.51.100.4  87 failed attempts, 31 user name(s)
```

`--json` prints JSON lines. Exit code is `1` on any HIGH.

## Notes

- User names in the log are chosen by the attacker, so the parser is built so a
  crafted name can't fake the source address. There is a test for it.
- One attacker using many addresses shows up as many small sources.

## Tests

They run fully offline:

```bash
python3 -m unittest discover -s tests -v
```

## Disclaimer

For authorized use only: your own systems, or systems you have explicit written
permission to test. Don't use it on anything else.
