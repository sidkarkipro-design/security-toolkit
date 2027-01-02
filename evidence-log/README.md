# evidence-log

Two weeks after a test, someone asks "was that you on Tuesday at 14:00?" or "is
this the original response?". Scattered notes and screenshots don't answer that
well. So I wrote `evidence-log`: one command per thing I did, with a UTC
timestamp and a SHA-256 hash of the proof.

Each entry also contains the hash of the entry before it, so editing, removing
or reordering an old entry breaks the chain and `verify` tells you where.

## What it checks

| Problem | How it shows up |
|---|---|
| Entry edited | `content was changed` |
| Entry removed or moved | `does not follow the entry before it` |
| Evidence file edited | `was modified` |
| Evidence file gone | `is missing or unreadable` |
| Last entries cut off | Only caught with `verify --head <hash>` |

## Usage

No dependencies, just Python 3.8+. It never touches the network.

```bash
# log what you do
python3 evidence_log.py add "Logged in as test user A" -t app.example.com

# log a finding with its proof (-f can be repeated)
python3 evidence_log.py add "Order 1002 of user B readable as user A" \
    -k finding -t api.example.com -f idor-response.txt

# check that nothing changed
python3 evidence_log.py verify

# Markdown timeline for the report
python3 evidence_log.py export > timeline.md
python3 evidence_log.py export -k finding -t api.example.com
```

Example output after someone touched the proof:

```
[problem] entry 2: idor-response.txt was modified
```

Kinds are `note`, `action`, `finding` and `cleanup`. The log is `evidence.jsonl`
in the current folder, use `-l` before the command for another one. Exit code is
`0` if all is fine, `1` if `verify` finds a problem and `2` on errors.

## Tips

- Save the last entry hash somewhere else at the end of each day, for example in
  a mail to the client. Someone who can rewrite the whole log can also rebuild
  the chain, and `verify --head <hash>` is what catches that.
- Log test accounts and uploaded files as you create them, then add a `cleanup`
  entry when they are gone. That list is useful at the end of an engagement.
- Keep the evidence next to the log. Paths are stored relative to it, so you can
  zip or move the whole folder.
- Don't put passwords or tokens in the text. Entries can't be edited later
  without breaking the chain.
- Redact first, then add the file. Redacting changes the hash.

## Notes

- Times come from your own clock. This is not a trusted timestamp service.
- One writer at a time. Use a separate log per tester.

## Tests

They run fully offline:

```bash
python3 -m unittest discover -s tests -v
```

## Disclaimer

For authorized security testing only: your own systems, or targets in scope of a
bug bounty program / pentest engagement you have written permission for.
Don't use it on anything else.
