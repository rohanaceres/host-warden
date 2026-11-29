import json
import os
import subprocess
import tempfile
import unittest

from host_warden import db
from host_warden.collectors import brew, checkouts, components, listeners, macos, npm, osv
from tests.helpers import FakeHttp, make

BREW = json.dumps({"formulae": [{"name": "tunnel-tool", "installed_versions": ["2026.11.1"],
                                 "current_version": "2026.11.2", "pinned": False}],
                   "casks": [{"name": "some-app", "installed_versions": "12.2.3", "current_version": "12.3.1"}]})
NPM_LS = json.dumps({"dependencies": {"gateway": {"version": "2026.9.2", "dependencies": {
    "left-pad": {"version": "1.0.0"}, "ws": {"version": "8.0.0", "dependencies": {"left-pad": {"version": "1.0.0"}}}}}}})


class Brew(unittest.TestCase):
    def test_formula_and_cask(self):
        ctx = make(answers={("brew", "outdated"): BREW})
        found = brew.collect(ctx)
        self.assertEqual([f["title"] for f in found], ["tunnel-tool 2026.11.1 → 2026.11.2", "some-app 12.2.3 → 12.3.1"])
        self.assertEqual(ctx.run.envs[0].get("HOMEBREW_NO_AUTO_UPDATE"), "1")


class Npm(unittest.TestCase):
    def test_outdated_skips_current(self):
        out = json.dumps({"gateway": {"current": "2026.9.2", "latest": "2026.11.11"},
                          "same": {"current": "1.0.0", "latest": "1.0.0"}})
        found = npm.collect(make(answers={("npm", "outdated"): out}))
        self.assertEqual([f["subject"] for f in found], ["npm:gateway"])

    def test_inventory_walks_the_tree_once_per_version(self):
        inv = npm.inventory(make(answers={("npm", "ls"): NPM_LS}))
        self.assertEqual(inv, [("gateway", "2026.9.2", "gateway"), ("left-pad", "1.0.0", "gateway"), ("ws", "8.0.0", "gateway")])


class Osv(unittest.TestCase):
    def ctx(self, kev=()):
        vuln = {"id": "GHSA-aaaa-bbbb-cccc", "summary": "Request smuggling", "aliases": ["CVE-2026-1111"],
                "database_specific": {"severity": "HIGH"},
                "affected": [{"package": {"ecosystem": "npm", "name": "ws"}, "ranges": [{"events": [{"introduced": "0"}, {"fixed": "8.1.0"}]}]}]}

        def post(payload):
            return {"results": [{"vulns": [{"id": "GHSA-aaaa-bbbb-cccc"}]} if q["package"]["name"] == "ws" else {}
                                for q in payload["queries"]]}
        http = FakeHttp(gets={osv.VULN_URL % "GHSA-aaaa-bbbb-cccc": vuln}, post=post)
        ctx = make(answers={("npm", "ls"): NPM_LS}, http=http)
        db.put(ctx.conn, "kev", list(kev))
        return ctx

    def test_advisory_on_a_transitive_package(self):
        found = osv.collect(self.ctx())
        self.assertEqual(len(found), 1)
        f = found[0]
        self.assertEqual((f["subject"], f["severity"]), ("npm:ws@8.0.0", 4))
        self.assertIn("(via gateway)", f["title"])
        self.assertIn("1 advisory (1 high)", f["title"])
        self.assertIn("[CVE-2026-1111]; fixed in 8.1.0", f["title"])

    def test_known_exploited_is_critical(self):
        found = osv.collect(self.ctx(kev=["CVE-2026-1111"]))
        self.assertEqual(found[0]["severity"], 5)
        self.assertEqual(found[0]["detail"]["kev"], ["CVE-2026-1111"])

    def test_same_cve_from_two_databases_counts_once_and_no_fix_range_is_low(self):
        a = {"id": "GHSA-1", "aliases": ["CVE-2026-7"], "summary": "Bad", "database_specific": {"severity": "CRITICAL"},
             "affected": [{"package": {"ecosystem": "Go", "name": "example.com/board"},
                           "ranges": [{"events": [{"introduced": "0.13"}]}]}]}
        b = dict(a, id="PYSEC-1", database_specific={})
        f = osv.summarise("Go", "example.com/board", "2.8.0", "board", [a, b], set())
        self.assertEqual(f["severity"], 2)
        self.assertIn("1 advisory (1 low)", f["title"])
        self.assertIn("no fixed version listed", f["title"])

    def test_details_are_cached(self):
        ctx = self.ctx()
        osv.collect(ctx)
        ctx.http.gets.clear()
        self.assertEqual(len(osv.collect(ctx)), 1)


class Components(unittest.TestCase):
    def test_newer_release(self):
        http = FakeHttp(gets={"https://api.github.com/repos/acme/tool/releases/latest":
                              {"tag_name": "v0.40.19", "html_url": "https://github.com/acme/tool/releases/x"}})
        ctx = make({"components": [{"name": "tool", "version_command": ["tool", "--version"], "github": "acme/tool"}]},
                   answers={("tool",): "tool version is 0.32.14\n"}, http=http)
        self.assertEqual(components.collect(ctx)[0]["title"], "tool 0.32.14 → 0.40.19")

    def test_up_to_date_is_quiet(self):
        http = FakeHttp(gets={"https://api.github.com/repos/acme/tool/releases/latest": {"tag_name": "1.2.3"}})
        ctx = make({"components": [{"name": "tool", "version_command": ["tool", "-v"], "github": "acme/tool"}]},
                   answers={("tool",): "1.2.3"}, http=http)
        self.assertEqual(components.collect(ctx), [])


class MacOS(unittest.TestCase):
    LISTING = ("Software Update found the following new or updated software:\n"
               "* Label: macOS Example 26.7.3-1\n\tTitle: macOS Example 26.7.3, Version: 26.7.3, Size: 1K, Recommended: YES, Action: restart,\n"
               "* Label: macOS Next 27.2.1-1\n\tTitle: macOS Next 27.2.1, Version: 27.2.1, Size: 1K, Recommended: YES, Action: restart,\n"
               "* Label: Browser 27.2-1\n\tTitle: Browser, Version: 27.2, Size: 1K, Recommended: YES, \n")

    def test_minor_update_matters_more_than_a_major_upgrade(self):
        found = macos.parse(self.LISTING, "26.4")
        self.assertEqual([(f["detail"]["offered"], f["severity"]) for f in found], [("26.7.3", 3), ("27.2.1", 1), ("27.2", 2)])

    def test_other_components_are_not_called_major_upgrades(self):
        listing = "\tTitle: Browser, Version: 27.2, Size: 1K, Recommended: YES,\n"
        self.assertEqual(macos.parse(listing, "26.4")[0]["title"], "Browser 27.2 offered")


class Listeners(unittest.TestCase):
    OUT = "p1\ncollama\nn*:11434\np2\ncbroker\nn127.0.0.1:3456\np3\ncScreenAgent\nn*:3283\nn[::1]:3283\np4\ncweb\nn[fe80::1]:6881\n"

    def test_loopback_ignored_and_allowed_rules(self):
        self.assertEqual(listeners.parse(self.OUT), {("ollama", 11434), ("ScreenAgent", 3283), ("web", 6881)})
        ctx = make({"listeners": {"allowed": ["ScreenAgent:3283", "*:6881"]}}, answers={("lsof",): self.OUT})
        self.assertEqual([f["subject"] for f in listeners.collect(ctx)], ["listener:ollama:11434"])


class Checkouts(unittest.TestCase):
    def git(self, *args, cwd):
        subprocess.run(["git"] + list(args), cwd=cwd, check=True, capture_output=True,
                       env=dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.com",
                                GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.com"))

    def test_upstream_moved_and_drift(self):
        from host_warden.util import run
        base = tempfile.mkdtemp(prefix="warden-git-")
        origin, clone = os.path.join(base, "origin.git"), os.path.join(base, "clone")
        self.git("init", "-q", "--bare", "-b", "main", origin, cwd=base)
        self.git("clone", "-q", origin, clone, cwd=base)
        self.git("commit", "-q", "--allow-empty", "-m", "one", cwd=clone)
        self.git("push", "-q", "origin", "HEAD:main", cwd=clone)
        self.git("branch", "-q", "--set-upstream-to=origin/main", cwd=clone)
        ctx = make({"git_checkouts": [{"name": "office", "path": clone, "patched": True}]})
        ctx.run = run
        self.assertEqual(checkouts.collect(ctx), [])
        other = os.path.join(base, "other")
        self.git("clone", "-q", origin, other, cwd=base)
        self.git("commit", "-q", "--allow-empty", "-m", "two", cwd=other)
        self.git("push", "-q", "origin", "HEAD:main", cwd=other)
        found = checkouts.collect(ctx)
        self.assertEqual([(f["kind"], f["severity"]) for f in found], [("upstream-moved", 2)])
        with open(os.path.join(clone, "local.txt"), "w") as fh:
            fh.write("x")
        ctx.cfg["git_checkouts"][0]["patched"] = False
        self.assertEqual(sorted(f["kind"] for f in checkouts.collect(ctx)), ["drift", "upstream-moved"])


if __name__ == "__main__":
    unittest.main()
