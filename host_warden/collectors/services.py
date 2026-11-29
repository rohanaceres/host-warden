"""launchd services: down when they should stay up, failing, or restarting repeatedly.

Config (services): {"enabled": true, "labels": ["com.example.*"], "plist_dirs": ["~/Library/LaunchAgents"],
                    "restart_threshold": 3, "window_minutes": 60}
A job whose plist sets KeepAlive must have a process. Any job whose last exit code is not 0 is
reported, except -15 (a normal stop by SIGTERM). Restarts of KeepAlive jobs are counted per window.
"""
import fnmatch
import os
import plistlib
import re
import time

from .. import db
from .logs import add_event, window_findings


def enabled(cfg):
    return cfg["services"].get("enabled", True) and bool(cfg["services"].get("labels"))


def keep_alive(cfg, label):
    for folder in cfg["services"].get("plist_dirs", ["~/Library/LaunchAgents"]):
        path = os.path.join(os.path.expanduser(folder), label + ".plist")
        try:
            with open(path, "rb") as fh:
                value = plistlib.load(fh).get("KeepAlive", False)
            return bool(value)
        except (OSError, ValueError, plistlib.InvalidFileException):
            continue
    return False


def parse_list(text):
    """{label: (pid or None, last exit status)} from `launchctl list`."""
    out = {}
    for line in text.splitlines()[1:]:
        parts = line.split("\t") if "\t" in line else line.split()
        if len(parts) < 3:
            continue
        pid, status, label = parts[0].strip(), parts[1].strip(), parts[2].strip()
        out[label] = (int(pid) if pid.isdigit() else None, int(status) if re.fullmatch(r"-?\d+", status) else 0)
    return out


def runs(ctx, label):
    text = ctx.run(["launchctl", "print", "gui/%d/%s" % (os.getuid(), label)], timeout=10)
    match = re.search(r"^\s*runs = (\d+)", text, re.M)
    return int(match.group(1)) if match else None


def collect(ctx):
    cfg = ctx.cfg["services"]
    now = int(ctx.now or time.time())
    jobs = parse_list(ctx.run(["launchctl", "list"], timeout=20))
    wanted = sorted(l for l in jobs if any(fnmatch.fnmatch(l, p) for p in cfg["labels"]))
    rule = {"name": "service-restarts", "title": "restarts", "threshold": cfg.get("restart_threshold", 3),
            "window_minutes": cfg.get("window_minutes", 60), "severity": 2}
    found = []
    for label in wanted:
        pid, status = jobs[label]
        stays_up = keep_alive(ctx.cfg, label)
        if stays_up and pid is None:
            found.append({"kind": "service-down", "subject": "service:%s" % label, "key": "", "severity": 3,
                          "title": "%s is not running" % label, "detail": {"label": label, "alert": True}})
        if status not in (0, -15):               # -15: stopped with SIGTERM, a normal stop
            found.append({"kind": "service-failed", "subject": "service:%s" % label, "key": str(status),
                          "severity": 2, "title": "%s last exited with %d" % (label, status),
                          "detail": {"label": label, "status": status}})
        if stays_up:
            count = runs(ctx, label)
            key = "services:runs:" + label
            before = db.get(ctx.conn, key)
            if count is not None:
                if before is not None and count > before:
                    add_event(ctx.conn, rule["name"], label, count - before, now)
                db.put(ctx.conn, key, count)
    for f in window_findings(ctx.conn, rule, now):
        f.update(kind="service-restarts", subject="service:%s" % f["key"],
                 title="%s restarted %d times in the last %d min" % (f["key"], f["detail"]["count"], rule["window_minutes"]))
        found.append(f)
    return found
