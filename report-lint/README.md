# report-lint

The boring mistakes in a bug report are the ones I notice right after hitting
submit: a session cookie still sitting in the curl command, a severity that
doesn't match the CVSS vector, a "TODO" under Impact. So I wrote this to read
the draft before anyone else does.

`report-lint` checks a Markdown report and lists what to fix, with line numbers.
It works offline and never sends the report anywhere.

## What it checks

| Check | Level |
|---|---|
| Unredacted JWTs, AWS key IDs, GitHub tokens, private keys, passwords, `Authorization` headers and long cookie values | HIGH |
| Severity or score that doesn't match the CVSS 3.x vector | MEDIUM |
| CVSS vector with missing, invalid or repeated metrics | MEDIUM |
| No (or empty) steps to reproduce or impact section | MEDIUM |
| Leftover placeholders like `TODO` or `[insert ...]` | MEDIUM |
| Local images that don't exist, code blocks that are never closed | MEDIUM |
| No (or empty) affected asset or remediation section, steps without numbers | LOW |

## Usage

No dependencies, just Python 3.8+.

```bash
# one or more reports
python3 report_lint.py report.md

# from stdin (local images are not checked)
cat report.md | python3 report_lint.py -

# JSON lines
python3 report_lint.py --json reports/*.md > issues.jsonl
```

Example output:

```
draft.md
  HIGH   line 10: value of cookie sid is not redacted
  MEDIUM line 3: severity says High, the vector gives 5.4 (medium)
  MEDIUM line 13: image not found: img/popup.png
  MEDIUM line 16: leftover placeholder: TODO
  LOW    no 'affected asset' section
  LOW    no 'remediation' section
```

Exit code is `1` if anything HIGH is found, `2` if a file couldn't be read,
otherwise `0`. Secrets are masked in the output.

## Tips

- Replace secrets with something obvious like `[REDACTED]` or `<token>`. The tool
  accepts those, and the triager can see where their own value goes.
- Secret detection is pattern based, so a clean result doesn't prove the report is
  clean. It can't see tokens inside screenshots either, so check those yourself.
- If the vector and the severity disagree, don't just edit the word. Go through
  the metrics again, one of them is usually wrong.
- Only CVSS 3.0 and 3.1 base scores are calculated. Vectors for 4.0 are ignored.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

They run offline against sample reports.

## Disclaimer

For authorized security testing only: write reports about your own systems, or
targets in scope of a bug bounty program / pentest engagement you have written
permission for. Don't test anything else.
