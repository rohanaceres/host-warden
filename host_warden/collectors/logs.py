"""Log patterns: count matching lines per time window; never store or report the lines.

Config entry (log_patterns):
  {"name": "login-failures", "title": "board login failures", "paths": ["/path/to/app.log"],
   "regex": "route=/api/v1/login status=40[13]", "label_group": null,
   "threshold": 5, "window_minutes": 60, "severity": 3, "alert": true}

Each run reads only what was appended since the last run (offset and inode kept in the
database). A file seen for the first time is read from its end, so old history never floods.
A rotated or truncated file is read from its start. With "label_group", counts are kept per
value of that regex group (cleaned to letters, digits, dot, dash; at most 40 characters).
"""
import os
import re
import time

from .. import db

MAX_READ = 20 * 1024 * 1024
CLEAN = re.compile(r"[^A-Za-z0-9._-]")


def enabled(cfg):
    return bool(cfg["log_patterns"])


def new_lines(conn, path):
    """Text appended to path since the last call ("" the first time)."""
    key = "logs:offset:" + path
    try:
        st = os.stat(path)
    except OSError:
        return None
    seen = db.get(conn, key)
    if seen is None:
        db.put(conn, key, {"inode": st.st_ino, "offset": st.st_size})
        return ""
    start = seen["offset"] if seen["inode"] == st.st_ino and st.st_size >= seen["offset"] else 0
    begin = max(start, st.st_size - MAX_READ)    # a huge backlog: only the newest part
    with open(path, "rb") as fh:
        fh.seek(begin)
        data = fh.read(MAX_READ)
    end = data.rfind(b"\n") + 1                 # keep a half-written last line for next time
    db.put(conn, key, {"inode": st.st_ino, "offset": begin + end})
    return data[:end].decode("utf-8", "replace")


def add_event(conn, rule, label, count, now):
    if count:
        db.put_event(conn, rule, label, count, now)


def window_findings(conn, rule, now):
    """Findings for every label of rule whose count in the window reaches the threshold."""
    since = now - rule["window_minutes"] * 60
    found = []
    for label, total in db.event_totals(conn, rule["name"], since):
        if total < rule["threshold"]:
            continue
        who = " (%s)" % label if label else ""
        found.append({
            "kind": "log-pattern", "subject": "log:%s" % rule["name"], "key": label, "severity": rule["severity"],
            "title": "%s%s: %d in the last %d min" % (rule.get("title") or rule["name"], who, total,
                                                       rule["window_minutes"]),
            "detail": {"rule": rule["name"], "label": label, "count": total, "alert": bool(rule.get("alert"))},
        })
    return found


def collect(ctx):
    now = int(ctx.now or time.time())
    found, missing = [], []
    for rule in ctx.cfg["log_patterns"]:
        pattern = re.compile(rule["regex"])
        group = rule.get("label_group")
        counts = {}
        for path in rule["paths"]:
            path = os.path.expanduser(path)
            text = new_lines(ctx.conn, path)
            if text is None:
                missing.append(path)
                continue
            for line in text.splitlines():
                match = pattern.search(line)
                if match:
                    label = CLEAN.sub("", match.group(group) or "")[:40] if group is not None else ""
                    counts[label] = counts.get(label, 0) + 1
        for label, count in counts.items():
            add_event(ctx.conn, rule["name"], label, count, now)
        found += window_findings(ctx.conn, rule, now)
    if missing and len(missing) == sum(len(r["paths"]) for r in ctx.cfg["log_patterns"]):
        raise RuntimeError("no configured log file exists")
    return found
