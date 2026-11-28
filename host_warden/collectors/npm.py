"""npm global packages: newer versions, and the installed tree for advisory lookups."""
import json


def enabled(cfg):
    return cfg["npm"].get("enabled", True)


def collect(ctx):
    # npm exits 1 when something is outdated; the JSON is on stdout either way.
    out = ctx.run([ctx.cfg["npm"]["path"], "outdated", "-g", "--json"], timeout=180, ok=(0, 1))
    data = json.loads(out or "{}")
    found = []
    for name, info in sorted(data.items()):
        have, want = info.get("current"), info.get("latest")
        if not have or not want or have == want:
            continue
        found.append({
            "kind": "outdated", "subject": "npm:%s" % name, "key": want, "severity": 1,
            "title": "%s %s → %s" % (name, have, want),
            "detail": {"manager": "npm", "installed": have, "latest": want},
        })
    return found


def inventory(ctx):
    """[(name, version, top_level_package)] for every installed package (or only the globals)."""
    whole = ctx.cfg["npm"].get("advisories", "all") == "all"
    args = [ctx.cfg["npm"]["path"], "ls", "-g", "--json"] + (["--all"] if whole else ["--depth=0"])
    out = ctx.run(args, timeout=180, ok=(0, 1))          # exits 1 on peer-dependency warnings
    seen = {}

    def walk(deps, top):
        for name, info in (deps or {}).items():
            version = info.get("version")
            if version and (name, version) not in seen:
                seen[(name, version)] = top or name
            walk(info.get("dependencies"), top or name)

    walk(json.loads(out or "{}").get("dependencies"), None)
    return [(n, v, t) for (n, v), t in sorted(seen.items())]
