"""Homebrew: installed formulae and casks with a newer version available."""
import json


def enabled(cfg):
    return cfg["brew"].get("enabled", True)


def refresh(ctx):
    """Update Homebrew's package list (metadata only; nothing installed changes)."""
    ctx.run([ctx.cfg["brew"]["path"], "update", "--quiet"], timeout=300,
            env={"HOMEBREW_NO_ANALYTICS": "1", "HOMEBREW_NO_ENV_HINTS": "1"})


def collect(ctx):
    out = ctx.run([ctx.cfg["brew"]["path"], "outdated", "--json=v2"], timeout=180,
                  env={"HOMEBREW_NO_AUTO_UPDATE": "1", "HOMEBREW_NO_ANALYTICS": "1"})
    data = json.loads(out or "{}")
    found = []
    for kind, items in (("formula", data.get("formulae", [])), ("cask", data.get("casks", []))):
        for item in items:
            installed = item.get("installed_versions") or "?"
            have = ", ".join(installed) if isinstance(installed, list) else str(installed)
            want = str(item.get("current_version", "?"))
            found.append({
                "kind": "outdated", "subject": "brew:%s" % item["name"], "key": want, "severity": 1,
                "title": "%s %s → %s" % (item["name"], have, want),
                "detail": {"manager": "brew", "type": kind, "installed": have, "latest": want,
                           "pinned": bool(item.get("pinned"))},
            })
    return found
