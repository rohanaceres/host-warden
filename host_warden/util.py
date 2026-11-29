"""Small helpers: running commands without a shell, HTTP with caching, comparing versions."""
import json
import os
import re
import subprocess
import urllib.error
import urllib.request

from . import __version__

USER_AGENT = "host-warden/%s" % __version__
BASE_PATH = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"


class CommandError(RuntimeError):
    pass


def run(argv, timeout=120, env=None, ok=(0,)):
    """stdout of argv. Raises CommandError on a missing program, a timeout or an exit code not in ok."""
    merged = dict(os.environ)
    merged["PATH"] = merged.get("PATH", "") + ":" + BASE_PATH
    merged.update(env or {})
    try:
        res = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, env=merged,
                             stdin=subprocess.DEVNULL)
    except FileNotFoundError:
        raise CommandError("%s: not found" % os.path.basename(argv[0]))
    except subprocess.TimeoutExpired:
        raise CommandError("%s: timed out" % os.path.basename(argv[0]))
    if res.returncode not in ok:
        tail = (res.stderr or res.stdout).strip().splitlines()[-1:] or [""]
        raise CommandError("%s exited %d: %s" % (os.path.basename(argv[0]), res.returncode, tail[0][:160]))
    return res.stdout


class Http:
    """JSON over HTTPS with ETag caching kept in the database (table http_cache)."""

    def __init__(self, conn, timeout=30, token=""):
        self.conn, self.timeout, self.token = conn, timeout, token

    def _open(self, req):
        return urllib.request.urlopen(req, timeout=self.timeout)

    def get_json(self, url, auth=False):
        row = self.conn.execute("SELECT etag, body FROM http_cache WHERE url = ?", (url,)).fetchone()
        headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
        if row and row[0]:
            headers["If-None-Match"] = row[0]
        if auth and self.token:
            headers["Authorization"] = "Bearer " + self.token
        try:
            with self._open(urllib.request.Request(url, headers=headers)) as res:
                body = res.read().decode("utf-8")
                etag = res.headers.get("ETag", "")
        except urllib.error.HTTPError as err:
            if err.code == 304 and row:
                return json.loads(row[1])
            raise
        self.conn.execute("INSERT OR REPLACE INTO http_cache (url, etag, body) VALUES (?, ?, ?)", (url, etag, body))
        return json.loads(body)

    def post_json(self, url, payload):
        data = json.dumps(payload).encode()
        req = urllib.request.Request(url, data=data, method="POST",
                                     headers={"User-Agent": USER_AGENT, "Content-Type": "application/json"})
        with self._open(req) as res:
            return json.loads(res.read().decode("utf-8"))


def version_key(text):
    """A sortable key for version strings such as v2.8.0, 2026.11.2, 1.0.0-rc1."""
    text = (text or "").strip().lstrip("vV")
    match = re.match(r"([\d.]*\d)[-_.]?((?:a|b|c|rc|alpha|beta|pre|preview|dev)\d*)?", text, re.I)
    main, pre = (match.group(1), match.group(2) or "") if match else (text, "")
    nums = tuple(int(x) for x in re.findall(r"\d+", main))
    while nums and nums[-1] == 0:                # 1.0 == 1.0.0
        nums = nums[:-1]
    return (nums, 0 if pre else 1, pre)


def newer(candidate, current):
    return version_key(candidate) > version_key(current)
