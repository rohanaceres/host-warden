"""macOS: the running version and the updates Software Update offers (read-only listing)."""
import re


def enabled(cfg):
    return cfg["macos"].get("enabled", True)


def parse(listing, current):
    found = []
    major = current.split(".")[0]
    for title, version in re.findall(r"Title: ([^,]+), Version: ([^,]+),", listing):
        if not title.strip().lower().startswith("macos"):      # Safari and other components
            found.append({
                "kind": "os-update", "subject": "macos:%s" % title.strip(), "key": version.strip(), "severity": 2,
                "title": "%s %s offered" % (title.strip(), version.strip()),
                "detail": {"current": current, "offered": version.strip(), "same_major": None},
            })
            continue
        same_major = version.split(".")[0] == major
        found.append({
            "kind": "os-update", "subject": "macos:%s" % title.strip(), "key": version.strip(),
            "severity": 3 if same_major else 1,
            "title": "%s offered (running %s)%s" % (title.strip(), current,
                                                  "" if same_major else ", a major upgrade"),
            "detail": {"current": current, "offered": version.strip(), "same_major": same_major},
        })
    return found


def collect(ctx):
    current = ctx.run(["sw_vers", "-productVersion"], timeout=10).strip()
    listing = ctx.run(["softwareupdate", "--list"], timeout=240)
    return parse(listing, current)
