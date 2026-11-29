"""Programs accepting connections from beyond this machine (TCP, not loopback).

Allowed entries in the config: "command:port", "*:port" or "command:*". Anything else that
listens on a non-loopback address is a finding. Only processes visible to this user are seen.
"""
import fnmatch
import re

LOOPBACK = re.compile(r"^(127\.|\[::1\]|localhost)")


def enabled(cfg):
    return cfg["listeners"].get("enabled", True)


def parse(output):
    """{(command, port)} from `lsof -F pcn` output, non-loopback only."""
    found, command = set(), None
    for line in output.splitlines():
        if line.startswith("c"):
            command = line[1:]
        elif line.startswith("n") and command:
            addr, _, port = line[1:].rpartition(":")
            if port.isdigit() and not LOOPBACK.match(addr):
                found.add((command, int(port)))
    return found


def is_allowed(command, port, allowed):
    for rule in allowed:
        who, _, where = rule.rpartition(":")
        if fnmatch.fnmatch(command, who or "*") and where in ("*", str(port)):
            return True
    return False


def collect(ctx):
    out = ctx.run(["lsof", "+c", "0", "-nP", "-iTCP", "-sTCP:LISTEN", "-F", "pcn"], timeout=30, ok=(0, 1))
    allowed = ctx.cfg["listeners"].get("allowed", [])
    found = []
    for command, port in sorted(parse(out)):
        if is_allowed(command, port, allowed):
            continue
        found.append({
            "kind": "listener", "subject": "listener:%s:%d" % (command, port), "key": "", "severity": 3,
            "title": "%s accepts connections from the network on port %d" % (command, port),
            "detail": {"command": command, "port": port, "alert": True},
        })
    return found
