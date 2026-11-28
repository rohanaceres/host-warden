"""Known vulnerabilities in installed versions, from the OSV database (osv.dev).

Packages come from npm (the whole global tree, or only the globals), Python environments
listed in the config, and components that name an OSV package. Each vulnerability found
becomes one finding per package version. A vulnerability on CISA's Known Exploited list
(refreshed daily, see refresh_kev) is raised to the top severity.
"""
import json

from .. import db
from . import components, npm

QUERY_URL = "https://api.osv.dev/v1/querybatch"
VULN_URL = "https://api.osv.dev/v1/vulns/%s"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
BATCH = 500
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
    cached = db.get(ctx.conn, "osv:" + vuln_id, max_age=7 * 86400)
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


def fixed_in(vuln, ecosystem, name):
    fixes = []
    for aff in vuln.get("affected") or []:
        pkg = aff.get("package") or {}
        if pkg.get("ecosystem") != ecosystem or pkg.get("name", "").lower() != name.lower():
            continue
        for rng in aff.get("ranges") or []:
            fixes += [e["fixed"] for e in rng.get("events", []) if "fixed" in e]
    return fixes


def collect(ctx):
    kev = set(db.get(ctx.conn, "kev", []))
    pkgs = packages(ctx)
    found = []
    for start in range(0, len(pkgs), BATCH):
        chunk = pkgs[start:start + BATCH]
        queries = [{"package": {"ecosystem": eco, "name": name}, "version": ver} for eco, name, ver, _ in chunk]
        results = ctx.http.post_json(QUERY_URL, {"queries": queries}).get("results", [])
        for (eco, name, ver, where), result in zip(chunk, results):
            for hit in result.get("vulns") or []:
                vuln = details(ctx, hit["id"])
                level = severity(vuln, kev)
                fixes = fixed_in(vuln, eco, name)
                cves = [a for a in vuln.get("aliases") or [] if a.startswith("CVE-")]
                label = cves[0] if cves else vuln["id"]
                via = "" if where == name else " (via %s)" % where
                found.append({
                    "kind": "advisory", "subject": "%s:%s@%s" % (eco.lower(), name, ver), "key": vuln["id"],
                    "severity": level,
                    "title": "%s %s%s: %s [%s]%s" % (name, ver, via, (vuln.get("summary") or "no summary")[:90],
                                                      label, ", fixed in %s" % fixes[-1] if fixes else ""),
                    "detail": {"ecosystem": eco, "package": name, "version": ver, "via": where, "id": vuln["id"],
                               "aliases": vuln.get("aliases") or [], "fixed": fixes, "kev": level == 5 and bool(
                                   set(vuln.get("aliases") or []) & kev)},
                })
    return found
