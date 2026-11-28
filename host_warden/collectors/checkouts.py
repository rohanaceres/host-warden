"""Git checkouts the machine runs from: local changes and whether upstream has moved.

Only reads: `git status`, `git rev-parse` and `git ls-remote` (no fetch, no refs written).
A checkout marked "patched" carries local changes on purpose, so it can only be updated by hand.
"""
import os

from ..util import CommandError


def enabled(cfg):
    return bool(cfg["git_checkouts"])


def one(ctx, item):
    path = os.path.expanduser(item["path"])
    git = ["git", "-C", path]
    dirty = len([l for l in ctx.run(git + ["status", "--porcelain"], timeout=30).splitlines() if l.strip()])
    head = ctx.run(git + ["rev-parse", "HEAD"], timeout=10).strip()
    moved, upstream = None, ""
    try:
        upstream = ctx.run(git + ["rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}"], timeout=10).strip()
        remote, _, branch = upstream.partition("/")
        remote_head = ctx.run(git + ["ls-remote", remote, "refs/heads/" + branch], timeout=60).split()[:1]
        if remote_head:
            moved = not _is_ancestor(ctx, git, remote_head[0])
    except CommandError:
        moved = None
    found = []
    if moved:
        found.append({
            "kind": "upstream-moved", "subject": "checkout:%s" % item["name"], "key": "",
            "severity": 2 if item.get("patched") else 1,
            "title": "%s: upstream has new commits%s" % (item["name"], ", local patches need re-applying"
                                                         if item.get("patched") else ""),
            "detail": {"head": head[:12], "upstream": upstream, "patched": bool(item.get("patched"))},
        })
    if dirty and not item.get("patched"):
        found.append({
            "kind": "drift", "subject": "checkout:%s" % item["name"], "key": "", "severity": 1,
            "title": "%s: %d uncommitted change(s)" % (item["name"], dirty),
            "detail": {"dirty": dirty},
        })
    return found


def _is_ancestor(ctx, git, sha):
    """True when sha is already in HEAD's history (we have it). Unknown objects count as new."""
    try:
        ctx.run(git + ["merge-base", "--is-ancestor", sha, "HEAD"], timeout=10)
        return True
    except CommandError:
        return False


def collect(ctx):
    found = []
    for item in ctx.cfg["git_checkouts"]:
        found += one(ctx, item)
    return found
