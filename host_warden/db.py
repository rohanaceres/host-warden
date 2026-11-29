"""The findings history (sqlite).

A finding is identified by a fingerprint (source, kind, subject, key). Each collector run
reports what it sees now; findings of that source that were open and are no longer seen are
closed. A collector that fails closes nothing, so an outage never looks like a fix.
"""
import json
import os
import sqlite3
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS findings (
  id INTEGER PRIMARY KEY,
  fingerprint TEXT UNIQUE NOT NULL,
  source TEXT NOT NULL,
  kind TEXT NOT NULL,
  subject TEXT NOT NULL,
  severity INTEGER NOT NULL,
  title TEXT NOT NULL,
  detail TEXT NOT NULL DEFAULT '{}',
  first_seen INTEGER NOT NULL,
  last_seen INTEGER NOT NULL,
  state TEXT NOT NULL DEFAULT 'open',
  closed_at INTEGER
);
CREATE INDEX IF NOT EXISTS findings_state ON findings(state, severity);
CREATE TABLE IF NOT EXISTS runs (
  id INTEGER PRIMARY KEY,
  source TEXT NOT NULL,
  started INTEGER NOT NULL,
  seconds REAL NOT NULL,
  ok INTEGER NOT NULL,
  count INTEGER NOT NULL DEFAULT 0,
  error TEXT
);
CREATE TABLE IF NOT EXISTS http_cache (url TEXT PRIMARY KEY, etag TEXT, body TEXT);
CREATE TABLE IF NOT EXISTS kv (key TEXT PRIMARY KEY, value TEXT, at INTEGER);
CREATE TABLE IF NOT EXISTS events (rule TEXT NOT NULL, label TEXT NOT NULL, at INTEGER NOT NULL, count INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS events_rule ON events(rule, at);
"""

EVENT_DAYS = 14


def connect(state_dir):
    os.makedirs(state_dir, mode=0o700, exist_ok=True)
    path = os.path.join(state_dir, "warden.db")
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA)
    os.chmod(path, 0o600)
    return conn


def put(conn, key, value):
    conn.execute("INSERT OR REPLACE INTO kv (key, value, at) VALUES (?, ?, ?)", (key, json.dumps(value), int(time.time())))


def get(conn, key, default=None, max_age=None):
    row = conn.execute("SELECT value, at FROM kv WHERE key = ?", (key,)).fetchone()
    if not row or (max_age is not None and time.time() - row["at"] > max_age):
        return default
    return json.loads(row["value"])


def record(conn, source, findings, now=None):
    """Store one successful run of a collector. Returns (new, closed) counts."""
    now = int(now or time.time())
    seen, new = set(), 0
    for f in findings:
        fp = "%s|%s|%s|%s" % (source, f["kind"], f["subject"], f.get("key", ""))
        seen.add(fp)
        row = conn.execute("SELECT id, state FROM findings WHERE fingerprint = ?", (fp,)).fetchone()
        detail = json.dumps(f.get("detail", {}), sort_keys=True)
        if row is None:
            conn.execute("INSERT INTO findings (fingerprint, source, kind, subject, severity, title, detail, first_seen, last_seen)"
                         " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                         (fp, source, f["kind"], f["subject"], f["severity"], f["title"], detail, now, now))
            new += 1
        else:
            reopened = row["state"] != "open"
            new += reopened
            conn.execute("UPDATE findings SET severity = ?, title = ?, detail = ?, last_seen = ?, state = 'open', closed_at = NULL"
                         + (", first_seen = ?" if reopened else "") + " WHERE id = ?",
                         (f["severity"], f["title"], detail, now) + ((now,) if reopened else ()) + (row["id"],))
    closed = 0
    for row in conn.execute("SELECT id, fingerprint FROM findings WHERE source = ? AND state = 'open'", (source,)).fetchall():
        if row["fingerprint"] not in seen:
            conn.execute("UPDATE findings SET state = 'closed', closed_at = ? WHERE id = ?", (now, row["id"]))
            closed += 1
    return new, closed


def log_run(conn, source, started, ok, count=0, error=None):
    conn.execute("INSERT INTO runs (source, started, seconds, ok, count, error) VALUES (?, ?, ?, ?, ?, ?)",
                 (source, int(started), round(time.time() - started, 2), 1 if ok else 0, count, error))


def open_findings(conn):
    return conn.execute("SELECT * FROM findings WHERE state = 'open' ORDER BY severity DESC, source, subject").fetchall()


def last_runs(conn):
    return conn.execute("SELECT r.* FROM runs r JOIN (SELECT source, MAX(id) AS id FROM runs GROUP BY source) m"
                        " ON r.id = m.id ORDER BY r.source").fetchall()


def put_event(conn, rule, label, count, at):
    conn.execute("INSERT INTO events (rule, label, at, count) VALUES (?, ?, ?, ?)", (rule, label, int(at), int(count)))
    conn.execute("DELETE FROM events WHERE at < ?", (int(at) - EVENT_DAYS * 86400,))


def event_totals(conn, rule, since):
    return conn.execute("SELECT label, SUM(count) FROM events WHERE rule = ? AND at >= ? GROUP BY label ORDER BY label",
                        (rule, int(since))).fetchall()
