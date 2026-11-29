"""host-warden command line.

  python3 -m host_warden collect [--force] [--only a,b]   run the checks that are due
  python3 -m host_warden daily                            refresh package lists and KEV, run all, send the digest
  python3 -m host_warden digest [--send]                  print the digest
  python3 -m host_warden findings [--all]                 list findings
  python3 -m host_warden ack files:<name>|state:<name>    accept a change you made yourself
  python3 -m host_warden check-config                     validate the config file
"""
import argparse
import os
import sys
import time

from . import alerts, config, db, notify, report
from .collectors import ALL, Context, brew, files, osv, state
from .util import Http, run


def make_context(cfg, conn):
    token = ""
    if cfg.get("github_token_file"):
        try:
            token = open(os.path.expanduser(cfg["github_token_file"])).read().strip()
        except OSError:
            token = ""
    return Context(cfg, run, Http(conn, timeout=cfg["http_timeout"], token=token), conn, time.time())


def due(conn, name, interval):
    row = conn.execute("SELECT MAX(started) FROM runs WHERE source = ? AND ok = 1", (name,)).fetchone()
    return not row[0] or time.time() - row[0] >= interval


def collect(ctx, names=None, force=False, out=sys.stdout):
    results = {}
    for name, (module, interval) in ALL.items():
        if names and name not in names:
            continue
        if not module.enabled(ctx.cfg) or (not force and not names and not due(ctx.conn, name, interval)):
            continue
        started = time.time()
        try:
            found = module.collect(ctx)
        except Exception as err:          # one broken check must not stop the others
            message = str(err)[:300] or type(err).__name__
            db.log_run(ctx.conn, name, started, False, error=message)
            ctx.conn.commit()
            results[name] = "failed: %s" % message
            continue
        new, closed = db.record(ctx.conn, name, found)
        db.log_run(ctx.conn, name, started, True, len(found))
        ctx.conn.commit()
        results[name] = "%d open, %d new, %d closed" % (len(found), new, closed)
    for name, text in results.items():
        print("%-10s %s" % (name, text), file=out)
    report.write_status(ctx.conn, ctx.cfg["state_dir"])
    sent = alerts.run(ctx.conn, ctx.cfg)
    ctx.conn.commit()
    if sent:
        print("alert      %s" % ("sent" if ctx.cfg["mode"] == "live" else "logged (shadow mode)"), file=out)
    return results


def ack(ctx, target, out=sys.stdout):
    """Accept the current state of a file or state watch: its open findings close."""
    kind, _, name = target.partition(":")
    modules = {"files": (files, "file_watches"), "state": (state, "state_watches")}
    if kind not in modules:
        raise SystemExit("ack takes files:<name> or state:<name>")
    module, key = modules[kind]
    watch = next((w for w in ctx.cfg[key] if w["name"] == name), None)
    if watch is None:
        raise SystemExit("no %s watch named %s" % (kind, name))
    module.accept(ctx.conn, watch)
    closed = ctx.conn.execute("UPDATE findings SET state = 'closed', closed_at = ? WHERE state = 'open' AND subject = ?",
                              (int(time.time()), "%s:%s" % (kind, name))).rowcount
    ctx.conn.commit()
    print("accepted %s (%d finding(s) closed)" % (target, closed), file=out)
    return closed


def daily(ctx, out=sys.stdout):
    if ctx.cfg["brew"].get("enabled", True) and ctx.cfg["brew"].get("refresh_daily", True):
        try:
            brew.refresh(ctx)
        except Exception as err:
            print("brew refresh failed: %s" % err, file=out)
    if ctx.cfg["kev"].get("enabled", True):
        try:
            print("kev        %d known exploited" % osv.refresh_kev(ctx), file=out)
            ctx.conn.commit()
        except Exception as err:
            print("kev refresh failed: %s" % type(err).__name__, file=out)
    collect(ctx, force=True, out=out)
    return send_digest(ctx, out)


def send_digest(ctx, out=sys.stdout):
    text = report.digest(ctx.conn)
    day = time.strftime("%Y-%m-%d")
    report.write_private(os.path.join(ctx.cfg["state_dir"], "digests", day + ".txt"), text)
    sent = notify.send(ctx.cfg, text)
    db.put(ctx.conn, "last_digest_at", int(time.time()))
    ctx.conn.commit()
    print("digest     %s" % ("sent" if sent else "written (%s mode)" % ctx.cfg["mode"]), file=out)
    return text


def main(argv=None):
    p = argparse.ArgumentParser(prog="host-warden")
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("collect")
    c.add_argument("--force", action="store_true")
    c.add_argument("--only", default="")
    sub.add_parser("daily")
    d = sub.add_parser("digest")
    d.add_argument("--send", action="store_true")
    f = sub.add_parser("findings")
    f.add_argument("--all", action="store_true")
    sub.add_parser("check-config")
    a = sub.add_parser("ack")
    a.add_argument("target", help="files:<name> or state:<name>")
    args = p.parse_args(argv)
    try:
        cfg = config.load()
    except config.ConfigError as err:
        print("config: %s" % err, file=sys.stderr)
        return 2
    if args.cmd == "check-config":
        print("ok: %s" % ", ".join(n for n, (m, _) in ALL.items() if m.enabled(cfg)))
        return 0
    conn = db.connect(cfg["state_dir"])
    ctx = make_context(cfg, conn)
    if args.cmd == "collect":
        only = [x for x in args.only.split(",") if x]
        unknown = [x for x in only if x not in ALL]
        if unknown:
            print("unknown check: %s" % ", ".join(unknown), file=sys.stderr)
            return 2
        collect(ctx, only or None, args.force)
    elif args.cmd == "ack":
        ack(ctx, args.target)
    elif args.cmd == "daily":
        daily(ctx)
    elif args.cmd == "digest":
        print(send_digest(ctx) if args.send else report.digest(conn), end="")
    elif args.cmd == "findings":
        sql = "SELECT * FROM findings %s ORDER BY state, severity DESC, subject" % ("" if args.all else "WHERE state = 'open'")
        for r in conn.execute(sql):
            print("%s  %d  %-10s %s" % (r["state"][:4], r["severity"], r["source"], r["title"]))
    return 0
