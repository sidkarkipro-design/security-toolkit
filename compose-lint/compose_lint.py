#!/usr/bin/env python3
"""compose-lint: find risky settings in a Docker Compose project.

Reads the JSON that `docker compose config --format json` prints.
"""
import argparse
import json
import re
import sys

ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
SECRET = re.compile(r"(passw(or)?d|secret|token|api_?key|private_?key)", re.I)
BIG_CAPS = {"ALL", "SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE", "NET_ADMIN", "DAC_READ_SEARCH"}
HOST_PATHS = ("/etc", "/root", "/proc", "/sys", "/boot", "/dev", "/var/lib/docker")
DATA_PORTS = {"1433", "2375", "3306", "5432", "6379", "9200", "11211", "27017"}
LOOPBACK = ("127.", "::1", "localhost")


def lint_service(service):
    out = []

    def add(severity, message):
        out.append((severity, message))

    if service.get("privileged"):
        add("HIGH", "privileged mode gives the container full access to the host")
    for cap in service.get("cap_add") or []:
        cap = str(cap).upper()
        cap = cap[4:] if cap.startswith("CAP_") else cap
        if cap in BIG_CAPS:
            add("HIGH", f"capability {cap} is close to root on the host")
    for option, name in (("network_mode", "network"), ("pid", "process"), ("ipc", "IPC")):
        if service.get(option) == "host":
            add("MEDIUM", f"{option}: host shares the host {name} namespace")
    for option in service.get("security_opt") or []:
        if re.search(r"(seccomp|apparmor)[:=]unconfined", str(option)):
            add("MEDIUM", f"security_opt {option} turns a protection off")
    for volume in service.get("volumes") or []:
        if not isinstance(volume, dict) or volume.get("type") != "bind":
            continue
        source = str(volume.get("source", ""))
        if source.endswith("docker.sock"):
            add("HIGH", "the Docker socket is mounted, that equals root on the host")
        elif source == "/" or any(source == p or source.startswith(p + "/") for p in HOST_PATHS):
            readonly = volume.get("read_only")
            add("MEDIUM" if readonly else "HIGH",
                f"host path {source} is mounted {'read-only' if readonly else 'writable'}")
    for port in service.get("ports") or []:
        if not isinstance(port, dict) or not port.get("published"):
            continue
        if str(port.get("target")) in DATA_PORTS and not str(port.get("host_ip") or "").startswith(LOOPBACK):
            add("HIGH", f"port {port['target']} is published on all interfaces, bind it to 127.0.0.1"
                if not port.get("host_ip") else f"port {port['target']} is published on {port['host_ip']}")
    env = service.get("environment") or {}
    for key, value in env.items() if isinstance(env, dict) else ():
        if SECRET.search(key) and value and not key.upper().endswith("_FILE"):
            add("MEDIUM", f"{key} is a plain environment variable, use a Compose secret")
    image = str(service.get("image") or "")
    if image and "@sha256:" not in image and not service.get("build"):
        if image.rsplit("/", 1)[-1].partition(":")[2] in ("", "latest"):
            add("LOW", f"image {image} is not pinned to a version")
    if not any(str(o).startswith("no-new-privileges") and not str(o).endswith("false")
               for o in service.get("security_opt") or []):
        add("LOW", "no-new-privileges is not set")
    return sorted(out, key=lambda f: ORDER[f[0]])


def main(argv=None):
    ap = argparse.ArgumentParser(description="Find risky settings in a Docker Compose project.")
    ap.add_argument("file", nargs="?", default="-", help="JSON file (default: stdin)")
    ap.add_argument("--json", action="store_true", help="JSON lines output")
    args = ap.parse_args(argv)
    try:
        with (sys.stdin if args.file == "-" else open(args.file, encoding="utf-8")) as fh:
            services = json.load(fh)["services"]
        found = [(name, s, m) for name, svc in services.items() for s, m in lint_service(svc)]
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as err:
        ap.error(f"need the output of 'docker compose config --format json' ({err})")
    found.sort(key=lambda f: (ORDER[f[1]], f[0]))
    for name, severity, message in found:
        print(json.dumps({"service": name, "severity": severity, "message": message})
              if args.json else f"[{severity}] {name}: {message}")
    return 1 if any(f[1] == "HIGH" for f in found) else 0


if __name__ == "__main__":
    sys.exit(main())
