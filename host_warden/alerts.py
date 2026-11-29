"""Immediate alerts: newly opened findings that matter, bundled into one short message.

What alerts: a finding whose detail says "alert", a critical advisory (severity 5, which
includes CISA's Known Exploited list), or any other finding at or above alerts.min_severity.
Package updates never alert. During quiet hours alerts wait (they are not dropped); at most
alerts.max_per_hour messages are sent. In shadow mode messages go only to alerts.log.
The first run only records the starting point, so nothing that already existed alerts.
"""
import json
import os
import time

from . import db, notify

MAX_LINES = 6


def wants(row, min_severity):
    detail = json.loads(row["detail"] or "{}")
    if row["kind"] == "outdated":
        return False
    if detail.get("alert"):
        return True
    if row["kind"] == "advisory":
        return row["severity"] >= 5
    return row["severity"] >= min_severity


def quiet(hours, now):
    start, end = hours
    hour = time.localtime(now).tm_hour
    return (start <= hour or hour < end) if start > end else (start <= hour < end)


def pending(conn, cfg):
    since = db.get(conn, "alerts:since")
    done = set(db.get(conn, "alerts:done", []))
    rows = conn.execute("SELECT * FROM findings WHERE state = 'open' AND first_seen >= ? ORDER BY severity DESC, id",
                        (since or 0,)).fetchall()
    return [r for r in rows if "%d:%d" % (r["id"], r["first_seen"]) not in done
            and wants(r, cfg["alerts"]["min_severity"])]


def run(conn, cfg, now=None, send=notify.send):
    """Send what is due. Returns the message sent (or logged), or None."""
    now = int(now or time.time())
    if db.get(conn, "alerts:since") is None:
        db.put(conn, "alerts:since", now)
        return None
    rows = pending(conn, cfg)
    if not rows or quiet(cfg["alerts"]["quiet_hours"], now):
        return None
    recent = [t for t in db.get(conn, "alerts:sent", []) if now - t < 3600]
    if len(recent) >= cfg["alerts"]["max_per_hour"]:
        return None
    lines = ["host-warden alert"] + ["• %s" % r["title"] for r in rows[:MAX_LINES]]
    if len(rows) > MAX_LINES:
        lines.append("+%d more in the digest" % (len(rows) - MAX_LINES))
    text = "\n".join(lines)
    path = os.path.join(cfg["state_dir"], "alerts.log")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as fh:
        fh.write("%s %s\n%s\n\n" % (time.strftime("%Y-%m-%d %H:%M", time.localtime(now)), cfg["mode"], text))
    send(cfg, text)
    db.put(conn, "alerts:sent", recent + [now])
    db.put(conn, "alerts:done", (db.get(conn, "alerts:done", []) + ["%d:%d" % (r["id"], r["first_seen"]) for r in rows])[-2000:])
    return text
