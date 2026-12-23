# dockerfile-lint

A small security check for Dockerfiles, for the mistakes that keep coming back:
passwords in `ENV`, images on `latest`, and everything running as root.

It only reads files, so Docker doesn't have to be installed.

## What it checks

| Check | Severity |
|---|---|
| Secret-looking `ENV` or `ARG` (they stay readable in the image) | HIGH |
| `curl ... \| sh` | HIGH |
| Image without a version, or on `latest` | MEDIUM |
| Final stage runs as root | MEDIUM |
| `ADD` from a URL without a checksum, `chmod 777`, TLS checks turned off | MEDIUM |
| Port 22 exposed | LOW |

It follows multi-stage builds: stage names are not mistaken for images, and only
the final stage has to drop root.

## Usage

No dependencies, just Python 3.8+.

```bash
python3 dockerfile_lint.py Dockerfile
python3 dockerfile_lint.py services/*/Dockerfile --json
```

Example output:

```
[HIGH] Dockerfile:2  ENV DB_PASSWORD stays readable in the image, use a build secret
[HIGH] Dockerfile:3  pipes a download straight into a shell
[MEDIUM] Dockerfile:1  nginx is not pinned to a version
```

Exit code is `1` on any HIGH, so it works as a CI step.

## Notes

- Some base images already set a non-root user. The tool can't see that from the
  Dockerfile, so treat the root finding as a question.
- Heredoc `RUN` blocks are not parsed.

## Tests

They run fully offline:

```bash
python3 -m unittest discover -s tests -v
```

## Disclaimer

For authorized use only: your own systems, or systems you have explicit written
permission to test. Don't use it on anything else.
