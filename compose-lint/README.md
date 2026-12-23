# compose-lint

One line in a Compose file can hand a container the whole host. `compose-lint`
looks for those lines: the Docker socket, privileged mode, writable system
paths, databases published to the internet.

It reads the resolved project that Docker prints, so variables, overrides and
short syntax are already expanded.

## What it checks

| Check | Severity |
|---|---|
| `privileged`, powerful capabilities, Docker socket mounted | HIGH |
| System paths of the host mounted writable (MEDIUM if read-only) | HIGH |
| Database ports published on all interfaces | HIGH |
| Host network, process or IPC namespace, seccomp or AppArmor turned off | MEDIUM |
| Secrets in plain environment variables | MEDIUM |
| Image without a version, `no-new-privileges` not set | LOW |

## Usage

Python 3.8+ without extra packages, and Docker Compose v2 to print the project.

```bash
docker compose config --format json | python3 compose_lint.py

# or save the project first
docker compose config --format json > project.json
python3 compose_lint.py project.json --json
```

Example output:

```
[HIGH] agent: the Docker socket is mounted, that equals root on the host
[HIGH] db: port 5432 is published on all interfaces, bind it to 127.0.0.1
[LOW] db: no-new-privileges is not set
```

Exit code is `1` on any HIGH.

## Notes

- The resolved JSON contains the real values of your variables. Don't commit it.
- Some tools need the Docker socket to work. Then the finding is a reminder to
  protect that container well.

## Tests

They run fully offline:

```bash
python3 -m unittest discover -s tests -v
```

## Disclaimer

For authorized use only: your own systems, or systems you have explicit written
permission to test. Don't use it on anything else.
