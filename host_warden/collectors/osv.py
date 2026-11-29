"""Known vulnerabilities in installed versions, from the OSV database (osv.dev).

Packages come from npm (the whole global tree, or only the globals), Python environments
listed in the config, and components that name an OSV package. Each vulnerability found
becomes one finding per package version. A vulnerability on CISA's Known Exploited list
(refreshed daily, see refresh_kev) is raised to the top severity.
"""
import json

from .. import db
from ..util import version_key
from . import components, npm

QUERY_URL = "https://api.osv.dev/v1/querybatch"
VULN_URL = "https://api.osv.dev/v1/vulns/%s"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
BATCH = 500
NAMES = {5: "critical", 4: "high", 3: "medium", 2: "low", 1: "info"}
LEVELS = {"LOW": 2, "MODERATE": 3, "MEDIUM": 3, "HIGH": 4, "CRITICAL": 5}


def enabled(cfg):
    return True


def refresh_kev(ctx):
    data = ctx.http.get_json(KEV_URL)
    ids = sorted({v["cveID"] for v in data.get("vulnerabilities", []) if v.get("cveID")})
    db.put(ctx.conn, "kev", ids)
    return len(ids)


def python_inventory(ctx):
    out = []
    for env in ctx.cfg["python_envs"]:
        listing = json.loads(ctx.run([env["python"], "-m", "pip", "list", "--format=json",
                                      "--disable-pip-version-check"], timeout=120) or "[]")
        out += [(p["name"].lower(), p["version"], env["name"]) for p in listing]
    return out


def packages(ctx):
    """[(ecosystem, name, version, where)] — where is the top-level owner, for the report."""
    out = []
    if ctx.cfg["npm"].get("enabled", True):
        out += [("npm", n, v, t) for n, v, t in npm.inventory(ctx)]
    out += [("PyPI", n, v, "python:%s" % e) for n, v, e in python_inventory(ctx)]
    for item, version in components.inventory(ctx):
        if item.get("osv"):
            out.append((item["osv"]["ecosystem"], item["osv"]["name"], version, item["name"]))
    return out


def details(ctx, vuln_id):
    cached = db.get(ctx.conn, "osv:" + vuln_id, max_age=30 * 86400)
    if cached is None:
        cached = ctx.http.get_json(VULN_URL % vuln_id)
        keep = {k: cached.get(k) for k in ("id", "summary", "aliases", "severity", "database_specific", "affected")}
        db.put(ctx.conn, "osv:" + vuln_id, keep)
        cached = keep
    return cached


def severity(vuln, kev):
    if set(vuln.get("aliases") or []) & kev or vuln.get("id") in kev:
        return 5
    level = ((vuln.get("database_specific") or {}).get("severity") or "").upper()
    return LEVELS.get(level, 3)


def ranges(vuln, ecosystem, name):
    """(fixed versions, bounded) for this package: bounded is False when no range has an end."""
    fixes, bounded = [], False
    for aff in vuln.get("affected") or []:
        pkg = aff.get("package") or {}
        if pkg.get("ecosystem") != ecosystem or pkg.get("name", "").lower() != name.lower():
            continue
        if aff.get("versions"):
            bounded = True                       # an explicit list of affected versions
        for rng in aff.get("ranges") or []:
            for event in rng.get("events", []):
                if "fixed" in event:
                    fixes.append(event["fixed"])
                    bounded = True
                elif "last_affected" in event:
                    bounded = True
    return fixes, bounded


def label(vuln):
    cves = sorted(a for a in vuln.get("aliases") or [] if a.startswith("CVE-"))
    return cves[0] if cves else vuln["id"]


def summarise(eco, name, ver, where, vulns, kev):
    """One finding for one installed package version and all the advisories that hit it."""
    by_label = {}
    for vuln in vulns:                           # the same CVE often arrives as GHSA and PYSEC records
        by_label.setdefault(label(vuln), []).append(vuln)
    rows = []
    for key, same in by_label.items():
        fixes, bounded = [], False
        for vuln in same:
            f, b = ranges(vuln, eco, name)
            fixes += f
            bounded = bounded or b
        level = max(severity(v, kev) for v in same)
        exploited = level == 5 and any(set(v.get("aliases") or []) & kev or v["id"] in kev for v in same)
        if not bounded and not exploited:
            level = min(level, 2)                # no fixed version listed: unreliable for this install
        rows.append({"label": key, "level": level, "fixes": fixes, "bounded": bounded, "kev": exploited,
                     "summary": (same[0].get("summary") or "no summary")[:90]})
    rows.sort(key=lambda r: (-r["level"], r["label"]))
    worst = rows[0]
    fixes = sorted({f for r in rows if r["bounded"] for f in r["fixes"]}, key=version_key)
    unbounded = sum(1 for r in rows if not r["bounded"])
    counts = ", ".join("%d %s" % (n, NAMES[l]) for l, n in
                       sorted(((l, sum(1 for r in rows if r["level"] == l)) for l in {r["level"] for r in rows}),
                              reverse=True))
    via = "" if where == name else " (via %s)" % where
    title = "%s %s%s: %d advisor%s (%s); worst: %s [%s]" % (
        name, ver, via, len(rows), "y" if len(rows) == 1 else "ies", counts, worst["summary"], worst["label"])
    if fixes:
        title += "; fixed in %s" % fixes[-1]
    if unbounded == len(rows):
        title += "; no fixed version listed, check by hand"
    return {
        "kind": "advisory", "subject": "%s:%s@%s" % (eco.lower(), name, ver), "key": "",
        "severity": worst["level"], "title": title,
        "detail": {"ecosystem": eco, "package": name, "version": ver, "via": where,
                   "advisories": [r["label"] for r in rows], "kev": [r["label"] for r in rows if r["kev"]],
                   "fixed": fixes[-1] if fixes else None, "without_fix_range": unbounded},
    }


def collect(ctx):
    kev = set(db.get(ctx.conn, "kev", []))
    pkgs = packages(ctx)
    found = []
    for start in range(0, len(pkgs), BATCH):
        chunk = pkgs[start:start + BATCH]
        queries = [{"package": {"ecosystem": eco, "name": name}, "version": ver} for eco, name, ver, _ in chunk]
        results = ctx.http.post_json(QUERY_URL, {"queries": queries}).get("results", [])
        for (eco, name, ver, where), result in zip(chunk, results):
            hits = result.get("vulns") or []
            if hits:
                found.append(summarise(eco, name, ver, where, [details(ctx, h["id"]) for h in hits], kev))
    return found
