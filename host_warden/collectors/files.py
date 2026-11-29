"""File watches: a configuration file that changed stays a finding until accepted.

Config entry (file_watches): {"name", "title", "paths": [...], "severity": 3, "alert": false}
Only a SHA-256 of each file is kept. `host-warden ack files:<name>` accepts the current content.
The first run accepts what it sees. Each distinct unaccepted content is its own finding, so a
second change made before the first was accepted alerts again instead of hiding behind it.
"""
import hashlib
import json
import os

from .. import db


def enabled(cfg):
    return bool(cfg["file_watches"])


def digests(watch):
    out = {}
    for path in watch["paths"]:
        full = os.path.expanduser(path)
        try:
            with open(full, "rb") as fh:
                out[path] = hashlib.sha256(fh.read()).hexdigest()
        except OSError:
            out[path] = "missing"
    return out


def accept(conn, watch):
    db.put(conn, "files:baseline:" + watch["name"], digests(watch))


def collect(ctx):
    found = []
    for watch in ctx.cfg["file_watches"]:
        key = "files:baseline:" + watch["name"]
        current, baseline = digests(watch), db.get(ctx.conn, key)
        if baseline is None:
            db.put(ctx.conn, key, current)
            continue
        changed = [os.path.basename(p) for p in watch["paths"] if current.get(p) != baseline.get(p)]
        if changed:
            found.append({
                "kind": "file-changed", "subject": "files:%s" % watch["name"],
                "key": hashlib.sha256(json.dumps(current, sort_keys=True).encode()).hexdigest()[:16],
                "severity": watch.get("severity", 3),
                "title": "%s changed: %s (accept with: ack files:%s)" % (watch.get("title") or watch["name"],
                                                                        ", ".join(changed), watch["name"]),
                "detail": {"watch": watch["name"], "files": changed, "alert": bool(watch.get("alert"))},
            })
    return found
