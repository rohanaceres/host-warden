#!/usr/bin/env python3
"""Refuse anything site-specific or secret in this repository.

host-warden is public by design: everything about a particular machine (host names, people,
numbers, paths, tokens) lives in a local config file outside the repository. This scanner is
the guard. It runs as a test, as a git pre-commit hook (tools/install-hooks.sh) and in CI.

  scan_forbidden.py                 scan every tracked file (git ls-files)
  scan_forbidden.py --staged        scan what is about to be committed
  scan_forbidden.py --commits       also check author/committer addresses and trailers
  scan_forbidden.py FILE...         scan the given files

A private word list (names, domains, anything you never want published) is read from an
untracked file: $HOST_WARDEN_DENYLIST, else ~/.config/host-warden/denylist.txt. One entry per
line, either a plain word (matched anywhere, case-insensitive) or "sha256:<hex>" (matched
against whole words, so CI can hold the list without revealing it).

Exit 0 when clean, 1 when something was found (each hit printed as file:line: rule).
The matched text itself is never printed, so the output is safe to share.
"""
import hashlib
import os
import re
import subprocess
import sys

ALLOWED_DOMAINS = {
    "example.com", "example.org", "example.net", "github.com", "api.github.com", "docs.github.com",
    "raw.githubusercontent.com", "osv.dev", "api.osv.dev", "google.github.io", "cisa.gov",
    "www.cisa.gov", "apache.org", "www.apache.org", "python.org", "docs.python.org", "brew.sh",
    "npmjs.com", "www.npmjs.com", "pypi.org", "nvd.nist.gov", "cve.org", "www.cve.org",
    "users.noreply.github.com", "anthropic.com", "apple.com", "www.apple.com", "claude.com", "gitleaks.io", "first.org", "ghcr.io",
}
ALLOWED_EMAILS = re.compile(r"^[\w.+-]+@(example\.(com|org|net)|users\.noreply\.github\.com)$|^noreply@anthropic\.com$", re.I)
ALLOWED_IPS = {"127.0.0.1", "0.0.0.0", "255.255.255.255"}
DOC_NETS = ("192.0.2.", "198.51.100.", "203.0.113.")
ALLOWED_PHONE = {"+10000000000"}

RULES = [
    ("email", re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)*\.[A-Za-z]{2,}\b")),
    ("phone", re.compile(r"(?<![\w+])\+\d{10,15}\b")),
    ("ipv4", re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")),
    ("home-path", re.compile(r"/(?:Users|home)/(?!example\b|runner\b|\$|\{|<)[A-Za-z0-9._-]+")),
    ("domain", re.compile(r"\b(?:[a-z0-9-]+\.)+(?:com|dev|org|net|io|br|ai|gov|me|xyz|cloud|tech)\b", re.I)),
    ("github-token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})")),
    ("api-key", re.compile(r"\b(?:sk-[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|xox[abpr]-[A-Za-z0-9-]{10,})")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}")),
    ("private-key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("long-hex", re.compile(r"\b[0-9a-f]{40,}\b", re.I)),
    ("assigned-secret", re.compile(r"(?i)\b(?:password|passwd|secret|token|api[_-]?key)\b\s*[:=]\s*[\"'][^\"'\s]{8,}[\"']")),
]
WORD = re.compile(r"[A-Za-z0-9._@+-]{3,}")
SKIP_SUFFIXES = (".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".zip", ".gz")


def allowed(rule, text):
    if rule == "email":
        return bool(ALLOWED_EMAILS.match(text))
    if rule == "phone":
        return text in ALLOWED_PHONE
    if rule == "ipv4":
        parts = text.split(".")
        if any(int(p) > 255 for p in parts):
            return True                      # not an address (a version string, say)
        return text in ALLOWED_IPS or text.startswith(DOC_NETS)
    if rule == "domain":
        low = text.lower()
        return low in ALLOWED_DOMAINS or any(low.endswith("." + d) for d in ("example.com", "example.org", "example.net"))
    return False


def denylist():
    path = os.environ.get("HOST_WARDEN_DENYLIST") or os.path.expanduser("~/.config/host-warden/denylist.txt")
    plain, hashed = [], set()
    try:
        lines = open(path, encoding="utf-8").read().splitlines()
    except OSError:
        lines = []
    lines += [x for x in os.environ.get("HOST_WARDEN_DENY_HASHES", "").replace(",", " ").split() if x]
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("sha256:"):
            hashed.add(line[7:].lower())
        else:
            plain.append(line.lower())
    return plain, hashed


def scan_text(text, plain=(), hashed=()):
    """[(line_number, rule)] for everything not allowed in text."""
    hits = []
    for number, line in enumerate(text.splitlines(), 1):
        for rule, pattern in RULES:
            for match in pattern.finditer(line):
                if rule == "domain" and "@" in line[max(0, match.start() - 1):match.start()]:
                    continue                 # the domain part of an email; the email rule decides
                if not allowed(rule, match.group(0)):
                    hits.append((number, rule))
                    break
        low = line.lower()
        if any(word in low for word in plain):
            hits.append((number, "denylist"))
        elif hashed and any(hashlib.sha256(m.group(0).lower().strip(".").encode()).hexdigest() in hashed
                            for m in WORD.finditer(line)):
            hits.append((number, "denylist"))
    return hits


def git(*args):
    return subprocess.run(["git"] + list(args), capture_output=True, text=True, check=True).stdout


def scan_files(paths, plain, hashed, staged=False):
    found = 0
    for path in paths:
        if path.lower().endswith(SKIP_SUFFIXES) or path == "LICENSE":
            continue
        try:
            if staged:
                text = git("show", ":" + path)
            else:
                with open(path, encoding="utf-8", errors="replace") as fh:
                    text = fh.read()
        except (OSError, subprocess.CalledProcessError):
            continue
        for number, rule in scan_text(path + "\n" + text, plain, hashed):
            print("%s:%d: %s" % (path, max(number - 1, 0), rule))
            found += 1
    return found


def scan_commits(plain, hashed):
    found = 0
    log = git("log", "--format=%H%x00%ae%x00%ce%x00%B%x1e")
    for record in filter(None, (r.strip() for r in log.split("\x1e"))):
        sha, author, committer, body = record.split("\x00", 3)
        for who in (author, committer):
            if not ALLOWED_EMAILS.match(who):
                print("commit %s: address" % sha[:10])
                found += 1
        for number, rule in scan_text(body, plain, hashed):
            if rule != "long-hex":
                print("commit %s message line %d: %s" % (sha[:10], number, rule))
                found += 1
    return found


def main(argv):
    plain, hashed = denylist()
    staged = "--staged" in argv
    files = [a for a in argv if not a.startswith("--")]
    if not files:
        listing = git("diff", "--cached", "--name-only", "--diff-filter=ACMR") if staged else git("ls-files")
        files = [f for f in listing.splitlines() if f]
    found = scan_files(files, plain, hashed, staged=staged)
    if "--commits" in argv:
        found += scan_commits(plain, hashed)
    if found:
        print("%d problem(s). This repository is public: keep site data in the local config file." % found)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
