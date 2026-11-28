"""Named components: the installed version (from a command) against the latest GitHub release.

Config entry: {"name": "tunnel", "version_command": ["cloudflared", "--version"],
"version_regex": "(\\d+\\.\\d+\\.\\d+)", "github": "owner/repo",
"osv": {"ecosystem": "Go", "name": "github.com/owner/repo"}}
"github" and "osv" are optional; without "github" only the installed version is recorded.
"""
import re

from ..util import CommandError, newer

DEFAULT_REGEX = r"v?(\d+(?:\.\d+)+)"


def enabled(cfg):
    return bool(cfg["components"])


def installed(ctx, item):
    out = ctx.run(item["version_command"], timeout=30)
    match = re.search(item.get("version_regex") or DEFAULT_REGEX, out)
    if not match:
        raise CommandError("%s: version not found in output" % item["name"])
    return match.group(1)


def latest_release(ctx, repo):
    data = ctx.http.get_json("https://api.github.com/repos/%s/releases/latest" % repo, auth=True)
    return (data.get("tag_name") or "").lstrip("vV"), data.get("html_url", "")


def inventory(ctx):
    """[(component, version)]; components whose version cannot be read are left out."""
    out = []
    for item in ctx.cfg["components"]:
        try:
            out.append((item, installed(ctx, item)))
        except CommandError:
            continue
    return out


def collect(ctx):
    found, errors = [], []
    for item in ctx.cfg["components"]:
        try:
            have = installed(ctx, item)
        except CommandError as err:
            errors.append(str(err))
            continue
        if not item.get("github"):
            continue
        try:
            want, url = latest_release(ctx, item["github"])
        except Exception as err:                    # one repository failing must not hide the others
            errors.append("%s: %s" % (item["name"], type(err).__name__))
            continue
        if want and newer(want, have):
            found.append({
                "kind": "outdated", "subject": "component:%s" % item["name"], "key": want, "severity": 1,
                "title": "%s %s → %s" % (item["name"], have, want),
                "detail": {"manager": "component", "installed": have, "latest": want, "release": url},
            })
    if errors and not found and len(errors) == len(ctx.cfg["components"]):
        raise CommandError("; ".join(errors)[:300])
    return found
