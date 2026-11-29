"""Watches on sqlite databases owned by other programs, opened strictly read-only.

Two modes (config state_watches):
  rows:  {"name", "title", "db", "mode": "rows", "query", "key_columns": [...],
          "label_columns": [...], "severity_new": 4, "severity_removed": 1, "alert": true}
         The query's rows are compared with an accepted baseline: rows that appeared or
         disappeared are findings until accepted with `host-warden ack state:<name>`.
         Keys are stored hashed; titles use only label_columns (choose harmless ones).
  count: {"name", "title", "db", "mode": "count", "query" (with :since), "since_unit": "ms"|"s",
          "threshold", "window_minutes", "severity", "alert"}
         The query counts events newer than :since (the previous run); totals per window as
         for log patterns.
The first run of a watch accepts what it sees, so existing state never floods.
"""
import hashlib
import os
import sqlite3
import time
import urllib.parse

from .. import db
from .logs import add_event, window_findings


def enabled(cfg):
    return bool(cfg["state_watches"])


def open_ro(path):
    uri = "file:%s?mode=ro" % urllib.parse.quote(os.path.expanduser(path))
    conn = sqlite3.connect(uri, uri=True, timeout=5)
    conn.row_factory = sqlite3.Row
    return conn


def snapshot(watch):
    with open_ro(watch["db"]) as conn:
        rows = conn.execute(watch["query"]).fetchall()
    out = {}
    for row in rows:
        key = "|".join(str(row[c]) for c in watch["key_columns"])
        digest = hashlib.sha256(key.encode()).hexdigest()[:16]
        label = ", ".join(str(row[c]) for c in watch.get("label_columns", []) if row[c] not in (None, ""))
        out[digest] = label[:80]
    return out


def rows_findings(conn, watch):
    current = snapshot(watch)
    key = "state:baseline:" + watch["name"]
    baseline = db.get(conn, key)
    if baseline is None:
        db.put(conn, key, current)
        return []
    title = watch.get("title") or watch["name"]
    found = []
    for digest, label in sorted(current.items()):
        if digest not in baseline:
            found.append({"kind": "state-new", "subject": "state:%s" % watch["name"], "key": digest,
                          "severity": watch.get("severity_new", 4),
                          "title": "%s: new entry%s" % (title, " (%s)" % label if label else ""),
                          "detail": {"watch": watch["name"], "label": label, "alert": bool(watch.get("alert"))}})
    for digest, label in sorted(baseline.items()):
        if digest not in current:
            found.append({"kind": "state-removed", "subject": "state:%s" % watch["name"], "key": digest,
                          "severity": watch.get("severity_removed", 1),
                          "title": "%s: entry removed%s" % (title, " (%s)" % label if label else ""),
                          "detail": {"watch": watch["name"], "label": label}})
    return found


def count_findings(conn, watch, now):
    key = "state:since:" + watch["name"]
    since = db.get(conn, key)
    scale = 1000 if watch.get("since_unit", "ms") == "ms" else 1
    if since is not None:
        with open_ro(watch["db"]) as src:
            count = src.execute(watch["query"], {"since": since}).fetchone()[0] or 0
        add_event(conn, watch["name"], "", count, now)
    db.put(conn, key, int(now * scale))
    return window_findings(conn, watch, now)


def accept(conn, watch):
    db.put(conn, "state:baseline:" + watch["name"], snapshot(watch))


def collect(ctx):
    now = int(ctx.now or time.time())
    found, errors = [], []
    for watch in ctx.cfg["state_watches"]:
        try:
            found += rows_findings(ctx.conn, watch) if watch.get("mode", "rows") == "rows" \
                else count_findings(ctx.conn, watch, now)
        except sqlite3.Error as err:
            errors.append("%s: %s" % (watch["name"], type(err).__name__))
    if errors and len(errors) == len(ctx.cfg["state_watches"]):
        raise RuntimeError("; ".join(errors))
    return found
