"""The daily digest (plain text, phone-sized) and status.json (for a dashboard card)."""
import json
import os
import time

from . import __version__, db

MAX_LINES = 8
NAMES = {5: "critical", 4: "high", 3: "medium", 2: "low", 1: "info"}


def _ago(seconds):
    days = int(seconds // 86400)
    return "today" if days == 0 else "1 day" if days == 1 else "%d days" % days


def digest(conn, now=None, since=None):
    now = now or time.time()
    rows = db.open_findings(conn)
    since = since if since is not None else (db.get(conn, "last_digest_at") or 0)

    def line(r):
        mark = "new · " if r["first_seen"] > since else ""
        return "• %s%s" % (mark, r["title"])

    def section(title, items, extra=None):
        if not items:
            return []
        out = ["%s (%d)" % (title, len(items))] + [line(r) for r in items[:MAX_LINES]]
        if len(items) > MAX_LINES:
            out.append("  +%d more" % (len(items) - MAX_LINES))
        return out + (extra or []) + [""]

    adv = [r for r in rows if r["kind"] == "advisory"]
    serious = [r for r in adv if r["severity"] >= 4]
    lesser = [r for r in adv if r["severity"] < 4]
    os_updates = [r for r in rows if r["kind"] == "os-update"]
    listeners = [r for r in rows if r["kind"] == "listener"]
    checkouts = [r for r in rows if r["kind"] in ("upstream-moved", "drift")]
    outdated = [r for r in rows if r["kind"] == "outdated"]
    activity = [r for r in rows if r["kind"] in ("state-new", "state-removed", "file-changed", "log-pattern",
                                                 "service-down", "service-failed", "service-restarts")]

    out = ["host-warden · %s" % time.strftime("%d/%m %H:%M", time.localtime(now)), ""]
    out += section("Activity", activity)
    out += section("Serious advisories", serious)
    if os_updates:
        out += ["Operating system"] + ["• %s, pending %s" % (r["title"], _ago(now - r["first_seen"]))
                                       for r in os_updates] + [""]
    out += section("Open to the network", listeners)
    out += section("Checkouts", checkouts)
    if outdated:
        by = {}
        for r in outdated:
            by.setdefault(r["subject"].split(":")[0], []).append(r)
        first = [r for r in outdated if r["subject"].startswith("component:")] + \
                [r for r in outdated if not r["subject"].startswith("component:")]
        counts = ", ".join("%s %d" % (k, len(v)) for k, v in sorted(by.items()))
        out += ["Updates available (%d: %s)" % (len(outdated), counts)] + [line(r) for r in first[:5]]
        if len(outdated) > 5:
            out.append("  +%d more" % (len(outdated) - 5))
        out.append("")
    if lesser:
        counts = ", ".join("%s %d" % (NAMES[s], sum(1 for r in lesser if r["severity"] == s)) for s in (3, 2)
                           if any(r["severity"] == s for r in lesser))
        out += ["Other advisories: %s" % counts, ""]
    failing = [r["source"] for r in db.last_runs(conn) if not r["ok"]]
    if failing:
        out += ["Checks that failed: %s" % ", ".join(failing), ""]
    if len(out) == 2:
        out += ["Nothing open.", ""]
    return "\n".join(out).strip() + "\n"


def status(conn, now=None):
    now = now or time.time()
    rows = db.open_findings(conn)
    top = max([r["severity"] for r in rows if r["kind"] != "outdated"] or [0])
    runs = db.last_runs(conn)
    return {
        "version": __version__,
        "level": "alert" if top >= 4 else "attention" if top >= 3 else "ok",
        "generated": int(now),
        "last_run": max([r["started"] for r in runs] or [0]),
        "open": {NAMES[s]: sum(1 for r in rows if r["severity"] == s and r["kind"] != "outdated") for s in (5, 4, 3, 2)},
        "updates_available": sum(1 for r in rows if r["kind"] == "outdated"),
        "failing_checks": [r["source"] for r in runs if not r["ok"]],
    }


def write_private(path, text):
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)
    os.replace(tmp, path)


def write_status(conn, state_dir, now=None):
    data = status(conn, now)
    path = os.path.join(state_dir, "status.json")
    write_private(path, json.dumps(data, indent=1) + "\n")
    os.chmod(path, 0o644)                 # holds no names, paths or secrets; a dashboard may read it
    return data
