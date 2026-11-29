import os
import sqlite3
import tempfile
import time
import unittest

from host_warden import alerts, cli, db
from host_warden.collectors import files, logs, services, state
from tests.helpers import make

NOW = 1_800_000_000


def append(path, *lines):
    with open(path, "a") as fh:
        fh.write("".join(l + "\n" for l in lines))


class Logs(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="warden-logs-")
        self.path = os.path.join(self.dir, "app.log")
        append(self.path, "old route=/login status=401 user=someone")
        rule = {"name": "logins", "title": "login failures", "paths": [self.path], "regex": r"route=/login status=40[13]",
                "threshold": 3, "window_minutes": 60, "severity": 3, "alert": True}
        self.ctx = make({"log_patterns": [rule]})

    def run_at(self, t):
        self.ctx.now = t
        return logs.collect(self.ctx)

    def test_history_is_skipped_and_bursts_counted_in_the_window(self):
        self.assertEqual(self.run_at(NOW), [])                    # first sight: start at the end
        append(self.path, "route=/login status=401", "route=/login status=403", "route=/login status=200")
        self.assertEqual(self.run_at(NOW + 60), [])               # 2 < 3
        append(self.path, "route=/login status=401")
        found = self.run_at(NOW + 120)
        self.assertEqual(found[0]["title"], "login failures: 3 in the last 60 min")
        self.assertNotIn("someone", str(found))
        self.assertEqual(self.run_at(NOW + 4000), [])             # the window moved on

    def test_rotation_reads_the_new_file_from_the_start(self):
        self.run_at(NOW)
        os.rename(self.path, self.path + ".1")
        append(self.path, *["route=/login status=401"] * 3)
        self.assertEqual(len(self.run_at(NOW + 60)), 1)

    def test_half_written_line_waits(self):
        self.run_at(NOW)
        with open(self.path, "a") as fh:
            fh.write("route=/login status=401\nroute=/login status=401\nroute=/login sta")
        self.assertEqual(self.run_at(NOW + 1), [])
        append(self.path, "tus=401")
        self.assertEqual(len(self.run_at(NOW + 2)), 1)

    def test_labels_are_cleaned(self):
        rule = {"name": "who", "paths": [self.path], "regex": r"identity (\S+): unknown", "label_group": 1,
                "threshold": 1, "window_minutes": 60, "severity": 3}
        self.ctx.cfg["log_patterns"] = [rule]
        self.run_at(NOW)
        append(self.path, "identity home<script>: unknown")
        self.assertEqual(self.run_at(NOW + 1)[0]["key"], "homescript")


class State(unittest.TestCase):
    def setUp(self):
        self.path = os.path.join(tempfile.mkdtemp(prefix="warden-state-"), "app.sqlite")
        with sqlite3.connect(self.path) as c:
            c.execute("CREATE TABLE paired (device_id TEXT, platform TEXT, token TEXT)")
            c.execute("INSERT INTO paired VALUES ('d1', 'MacIntel', 'secret-1')")
            c.execute("CREATE TABLE audit (at INTEGER, status TEXT)")
        self.ctx = make({"state_watches": [
            {"name": "devices", "title": "paired devices", "db": self.path, "query": "SELECT device_id, platform FROM paired",
             "key_columns": ["device_id"], "label_columns": ["platform"], "alert": True},
            {"name": "blocked", "title": "blocked tool calls", "db": self.path, "mode": "count",
             "query": "SELECT COUNT(*) FROM audit WHERE status = 'blocked' AND at > :since", "since_unit": "s",
             "threshold": 2, "window_minutes": 60, "severity": 3}]})

    def test_new_and_removed_rows_until_accepted(self):
        self.ctx.now = NOW
        self.assertEqual(state.collect(self.ctx), [])
        with sqlite3.connect(self.path) as c:
            c.execute("INSERT INTO paired VALUES ('d2', 'iPhone', 'secret-2')")
            c.execute("DELETE FROM paired WHERE device_id = 'd1'")
        found = state.collect(self.ctx)
        self.assertEqual(sorted(f["title"] for f in found),
                         ["paired devices: entry removed (MacIntel)", "paired devices: new entry (iPhone)"])
        self.assertNotIn("secret", str(found))
        self.assertNotIn("d2", str([f["key"] for f in found]))
        db.record(self.ctx.conn, "state", found)
        cli.ack(self.ctx, "state:devices", out=open(os.devnull, "w"))
        self.assertEqual(state.collect(self.ctx), [])
        self.assertEqual(db.open_findings(self.ctx.conn), [])

    def test_count_mode(self):
        self.ctx.now = NOW
        state.collect(self.ctx)
        with sqlite3.connect(self.path) as c:
            c.executemany("INSERT INTO audit VALUES (?, 'blocked')", [(NOW + 1,), (NOW + 2,)])
        self.ctx.now = NOW + 10
        self.assertEqual(state.collect(self.ctx)[0]["title"], "blocked tool calls: 2 in the last 60 min")

    def test_the_database_is_opened_read_only(self):
        with state.open_ro(self.path) as c:
            with self.assertRaises(sqlite3.OperationalError):
                c.execute("DELETE FROM paired")


class Files(unittest.TestCase):
    def test_change_stays_until_accepted(self):
        path = os.path.join(tempfile.mkdtemp(prefix="warden-files-"), "settings.json")
        append(path, "{}")
        ctx = make({"file_watches": [{"name": "settings", "title": "gateway settings", "paths": [path]}]})
        self.assertEqual(files.collect(ctx), [])
        append(path, "changed")
        found = files.collect(ctx)
        self.assertEqual(found[0]["title"], "gateway settings changed: settings.json (accept with: ack files:settings)")
        files.accept(ctx.conn, ctx.cfg["file_watches"][0])
        self.assertEqual(files.collect(ctx), [])

    def test_a_second_change_alerts_again_before_the_first_is_accepted(self):
        path = os.path.join(tempfile.mkdtemp(prefix="warden-files-"), "people.json")
        append(path, "{}")
        ctx = make({"file_watches": [{"name": "people", "paths": [path], "alert": True}]})
        files.collect(ctx)
        append(path, "first")
        self.assertEqual(db.record(ctx.conn, "files", files.collect(ctx), now=NOW), (1, 0))
        self.assertEqual(db.record(ctx.conn, "files", files.collect(ctx), now=NOW + 1), (0, 0))
        append(path, "second")
        self.assertEqual(db.record(ctx.conn, "files", files.collect(ctx), now=NOW + 2), (1, 1))


class Services(unittest.TestCase):
    LIST = "PID\tStatus\tLabel\n-\t0\tcom.example.web\n123\t0\tcom.example.api\n-\t1\tcom.example.job\n-\t-15\tcom.example.stopped\n-\t0\tother.thing\n"

    def test_down_failed_and_restarts(self):
        plists = tempfile.mkdtemp(prefix="warden-plists-")
        import plistlib
        for label in ("com.example.web", "com.example.api"):
            with open(os.path.join(plists, label + ".plist"), "wb") as fh:
                plistlib.dump({"Label": label, "KeepAlive": True}, fh)
        runs = {"n": 1}
        ctx = make({"services": {"labels": ["com.example.*"], "plist_dirs": [plists], "restart_threshold": 3}})
        ctx.run = lambda argv, **kw: self.LIST if argv[1] == "list" else "\truns = %d\n" % runs["n"]
        ctx.now = NOW
        kinds = sorted((f["kind"], f["subject"]) for f in services.collect(ctx))
        self.assertEqual(kinds, [("service-down", "service:com.example.web"), ("service-failed", "service:com.example.job")])
        runs["n"] = 5
        ctx.now = NOW + 60
        restarts = [f for f in services.collect(ctx) if f["kind"] == "service-restarts"]
        self.assertEqual(restarts[0]["title"], "com.example.api restarted 4 times in the last 60 min")


class Alerts(unittest.TestCase):
    def finding(self, subject, severity=4, kind="state-new", alert=False):
        return {"kind": kind, "subject": subject, "severity": severity, "title": subject,
                "detail": {"alert": alert}}

    def test_first_run_only_sets_the_start(self):
        ctx = make()
        db.record(ctx.conn, "state", [self.finding("old")], now=NOW - 10)
        self.assertIsNone(alerts.run(ctx.conn, ctx.cfg, now=NOW))
        self.assertIsNone(alerts.run(ctx.conn, ctx.cfg, now=NOW + 1))

    def test_what_alerts_quiet_hours_cap_and_shadow_log(self):
        ctx = make({"alerts": {"quiet_hours": [22, 7], "max_per_hour": 1}})
        noon = int(time.mktime((2026, 11, 28, 12, 0, 0, 0, 0, -1)))
        alerts.run(ctx.conn, ctx.cfg, now=noon)
        db.record(ctx.conn, "x", [self.finding("high-thing"), self.finding("minor", 2),
                                  self.finding("pkg", 5, "outdated"), self.finding("adv-high", 4, "advisory"),
                                  self.finding("listener", 3, "listener", alert=True)], now=noon + 1)
        sent = []
        text = alerts.run(ctx.conn, ctx.cfg, now=noon + 2, send=lambda cfg, t: sent.append(t))
        self.assertEqual(text, "host-warden alert\n• high-thing\n• listener")
        self.assertTrue(open(os.path.join(ctx.cfg["state_dir"], "alerts.log")).read())
        db.record(ctx.conn, "y", [self.finding("second")], now=noon + 3)
        self.assertIsNone(alerts.run(ctx.conn, ctx.cfg, now=noon + 4))          # one an hour
        self.assertIn("second", alerts.run(ctx.conn, ctx.cfg, now=noon + 3700))
        night = int(time.mktime((2026, 11, 28, 23, 0, 0, 0, 0, -1)))
        db.record(ctx.conn, "z", [self.finding("at-night")], now=night)
        self.assertIsNone(alerts.run(ctx.conn, ctx.cfg, now=night + 1))
        self.assertIn("at-night", alerts.run(ctx.conn, ctx.cfg, now=night + 9 * 3600))

    def test_a_reopened_finding_alerts_again(self):
        ctx = make()
        alerts.run(ctx.conn, ctx.cfg, now=NOW)
        q = {"quiet_hours": [0, 0], "max_per_hour": 10, "min_severity": 4}
        ctx.cfg["alerts"] = q
        db.record(ctx.conn, "logs", [self.finding("burst")], now=NOW + 1)
        self.assertTrue(alerts.run(ctx.conn, ctx.cfg, now=NOW + 2))
        db.record(ctx.conn, "logs", [], now=NOW + 3)
        db.record(ctx.conn, "logs", [self.finding("burst")], now=NOW + 4)
        self.assertTrue(alerts.run(ctx.conn, ctx.cfg, now=NOW + 5))


if __name__ == "__main__":
    unittest.main()
