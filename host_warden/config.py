"""Site configuration: everything specific to one machine lives here, outside the repository.

The file is JSON, found at $HOST_WARDEN_CONFIG, else ~/.config/host-warden/config.json.
See config.example.json for every key. Missing keys take the defaults below.
"""
import copy
import json
import os
import re

DEFAULTS = {
    "state_dir": "~/.local/state/host-warden",
    "mode": "shadow",                 # shadow: write the digest to a file only; live: also send it
    "notify": {"command": []},        # argv; "{text}" is replaced by the message, no shell involved
    "brew": {"enabled": True, "path": "brew", "refresh_daily": True},
    "npm": {"enabled": True, "path": "npm", "advisories": "all"},   # all | top (globals only)
    "python_envs": [],                # [{"name", "python"}]
    "components": [],                 # [{"name", "version_command", "version_regex", "github", "osv"}]
    "git_checkouts": [],              # [{"name", "path", "patched"}]
    "listeners": {"enabled": True, "allowed": []},   # ["command:port", "*:port", "command:*"]
    "macos": {"enabled": True},
    "kev": {"enabled": True},
    "log_patterns": [],               # [{"name", "title", "paths", "regex", "threshold", "window_minutes", "severity", "alert"}]
    "state_watches": [],              # [{"name", "title", "db", "mode": "rows"|"count", "query", ...}]
    "file_watches": [],               # [{"name", "title", "paths", "severity", "alert"}]
    "services": {"enabled": True, "labels": [], "plist_dirs": ["~/Library/LaunchAgents"],
                 "restart_threshold": 3, "window_minutes": 60},
    "alerts": {"min_severity": 4, "quiet_hours": [22, 7], "max_per_hour": 1},
    "github_token_file": "",
    "http_timeout": 30,
}

KNOWN = set(DEFAULTS)


class ConfigError(ValueError):
    pass


def _need(item, what, keys):
    missing = [k for k in keys if k not in item]
    if missing:
        raise ConfigError("%s %s: missing %s" % (what, item.get("name", "?"), ", ".join(missing)))


def path():
    return os.environ.get("HOST_WARDEN_CONFIG") or os.path.expanduser("~/.config/host-warden/config.json")


def _merge(base, extra):
    out = copy.deepcopy(base)
    for key, value in extra.items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = _merge(out[key], value)
        else:
            out[key] = value
    return out


def load(file=None):
    file = file or path()
    try:
        with open(file, encoding="utf-8") as fh:
            raw = json.load(fh)
    except FileNotFoundError:
        raw = {}
    except ValueError as err:
        raise ConfigError("config is not valid JSON: %s" % err)
    if not isinstance(raw, dict):
        raise ConfigError("config must be a JSON object")
    unknown = sorted(k for k in raw if k not in KNOWN and not k.startswith("_"))
    if unknown:
        raise ConfigError("unknown config keys: %s" % ", ".join(unknown))
    cfg = _merge(DEFAULTS, raw)
    if cfg["mode"] not in ("shadow", "live"):
        raise ConfigError("mode must be shadow or live")
    if not isinstance(cfg["notify"].get("command", []), list):
        raise ConfigError("notify.command must be a list of arguments")
    for item in cfg["components"]:
        if not item.get("name") or not isinstance(item.get("version_command", []), list):
            raise ConfigError("each component needs a name and a version_command list")
    for rule in cfg["log_patterns"]:
        _need(rule, "log pattern", ("name", "paths", "regex", "threshold", "window_minutes", "severity"))
        try:
            re.compile(rule["regex"])
        except re.error as err:
            raise ConfigError("log pattern %s: bad regex: %s" % (rule["name"], err))
    for watch in cfg["state_watches"]:
        _need(watch, "state watch", ("name", "db", "query"))
        if watch.get("mode", "rows") == "rows":
            _need(watch, "state watch", ("key_columns",))
        elif watch["mode"] == "count":
            _need(watch, "state watch", ("threshold", "window_minutes", "severity"))
            if ":since" not in watch["query"]:
                raise ConfigError("state watch %s: a count query must use :since" % watch["name"])
        else:
            raise ConfigError("state watch %s: mode must be rows or count" % watch["name"])
        if not watch["query"].lstrip().lower().startswith("select"):
            raise ConfigError("state watch %s: only SELECT queries" % watch["name"])
    for watch in cfg["file_watches"]:
        _need(watch, "file watch", ("name", "paths"))
    names = [x["name"] for x in cfg["log_patterns"] + cfg["state_watches"] + cfg["file_watches"]]
    if len(names) != len(set(names)):
        raise ConfigError("log pattern, state watch and file watch names must be unique")
    cfg["state_dir"] = os.path.expanduser(cfg["state_dir"])
    return cfg
