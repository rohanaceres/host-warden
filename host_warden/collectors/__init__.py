"""Collectors look at one thing each and return findings; they never change the machine.

A finding is a dict: kind, subject, key (optional, makes the fingerprint unique), severity
(1 info .. 5 critical), title (one line, no secrets), detail (small dict).

Each collector is collect(ctx) -> [finding]. ctx carries cfg, run (command runner), http and
conn, so tests can replace every outside call.
"""
from . import brew, checkouts, components, files, listeners, logs, macos, npm, osv, services, state

# name -> (module, how often it may run in seconds)
ALL = {
    "brew": (brew, 3600),
    "npm": (npm, 3600),
    "components": (components, 6 * 3600),
    "osv": (osv, 6 * 3600),
    "macos": (macos, 24 * 3600 - 600),
    "checkouts": (checkouts, 6 * 3600),
    "listeners": (listeners, 0),
    "logs": (logs, 0),
    "state": (state, 0),
    "files": (files, 0),
    "services": (services, 0),
}


class Context:
    def __init__(self, cfg, run, http, conn, now):
        self.cfg, self.run, self.http, self.conn, self.now = cfg, run, http, conn, now
