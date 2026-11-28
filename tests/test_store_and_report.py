import json
import os
import unittest

from host_warden import cli, config, db, report
from host_warden.collectors import ALL
from tests.helpers import make


def finding(subject, severity=1, kind="outdated", title=None):
    return {"kind": kind, "subject": subject, "key": "", "severity": severity, "title": title or subject}


class Store(unittest.TestCase):
    def test_new_seen_again_and_closed(self):
        conn = make().conn
        self.assertEqual(db.record(conn, "brew", [finding("a"), finding("b")], now=100), (2, 0))
        self.assertEqual(db.record(conn, "brew", [finding("a")], now=200), (0, 1))
        self.assertEqual([r["subject"] for r in db.open_findings(conn)], ["a"])
        self.assertEqual(db.record(conn, "brew", [finding("a"), finding("b")], now=300), (1, 0))

    def test_a_failing_check_closes_nothing(self):
        ctx = make({"components": [{"name": "x", "version_command": ["missing-tool"], "github": "a/b"}],
                    "brew": {"enabled": False}, "npm": {"enabled": False}, "macos": {"enabled": False},
                    "listeners": {"enabled": False}})
        db.record(ctx.conn, "components", [finding("component:x")])
        out = cli.collect(ctx, names=["components"], out=open(os.devnull, "w"))
        self.assertTrue(out["components"].startswith("failed"))
        self.assertEqual(len(db.open_findings(ctx.conn)), 1)


class Report(unittest.TestCase):
    def test_digest_sections_and_new_marks(self):
        conn = make().conn
        db.record(conn, "osv", [finding("npm:ws@8.0.0", 4, "advisory", "ws 8.0.0: smuggling [CVE-2026-1111]")], now=50)
        db.record(conn, "brew", [finding("brew:tool", title="tool 1 → 2")], now=50)
        db.record(conn, "macos", [finding("macos:x", 3, "os-update", "macOS 26.7.3 offered (running 26.4)")], now=50)
        text = report.digest(conn, now=50 + 3 * 86400, since=10)
        self.assertIn("Serious advisories (1)\n• new · ws 8.0.0", text)
        self.assertIn("pending 3 days", text)
        self.assertIn("Updates available (1: brew 1)", text)
        self.assertEqual(report.status(conn)["level"], "alert")

    def test_status_file_is_readable_and_has_no_titles(self):
        ctx = make()
        db.record(ctx.conn, "osv", [finding("npm:secretpkg@1", 3, "advisory", "secretpkg title")])
        data = report.write_status(ctx.conn, ctx.cfg["state_dir"])
        text = open(os.path.join(ctx.cfg["state_dir"], "status.json")).read()
        self.assertNotIn("secretpkg", text)
        self.assertEqual(data["level"], "attention")

    def test_shadow_mode_never_sends(self):
        ctx = make({"notify": {"command": ["/bin/false", "{text}"]}})
        cli.send_digest(ctx, out=open(os.devnull, "w"))
        self.assertTrue(os.listdir(os.path.join(ctx.cfg["state_dir"], "digests")))


class Config(unittest.TestCase):
    def test_unknown_keys_and_bad_mode_are_refused(self):
        path = os.path.join(make().cfg["state_dir"], "bad.json")
        for body in ({"nope": 1}, {"mode": "loud"}, {"notify": {"command": "echo {text}"}}):
            with open(path, "w") as fh:
                json.dump(body, fh)
            with self.assertRaises(config.ConfigError):
                config.load(path)

    def test_every_collector_has_the_interface(self):
        for name, (module, interval) in ALL.items():
            self.assertTrue(callable(module.collect) and callable(module.enabled), name)


if __name__ == "__main__":
    unittest.main()
