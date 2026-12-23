# workflow-lint

A GitHub Actions workflow runs code with a token for your repository, which
makes it a nice target. `workflow-lint` looks for the well-known mistakes before
somebody else does.

## What it checks

| Check | Severity |
|---|---|
| Issue titles, branch names and similar text pasted into a `run:` script | HIGH |
| `pull_request_target` that checks out the pull request code | HIGH |
| `permissions: write-all` | HIGH |
| `pull_request_target` at all, no `permissions:` block | MEDIUM |
| Third-party actions not pinned to a commit SHA (LOW for GitHub's own) | MEDIUM |
| Self-hosted runners | LOW |

## Usage

No dependencies, just Python 3.8+.

```bash
# a repository folder, finds .github/workflows by itself
python3 workflow_lint.py path/to/repo

# single files
python3 workflow_lint.py .github/workflows/ci.yml --json
```

Example output:

```
[HIGH] ci.yml:14  github.event.issue.title is pasted into a script, pass it through env: instead
[MEDIUM] ci.yml:9  someone/thing@v1 is not pinned to a commit SHA
```

Exit code is `1` on any HIGH.

## Notes

- The safe pattern is to put the value in `env:` and use `"$TITLE"` in the
  script. The tool knows that and stays quiet.
- It reads line by line instead of parsing YAML, so unusual formatting can hide
  something. Scripts passed to `actions/github-script` are not checked.

## Tests

They run fully offline:

```bash
python3 -m unittest discover -s tests -v
```

## Disclaimer

For authorized use only: your own systems, or systems you have explicit written
permission to test. Don't use it on anything else.
