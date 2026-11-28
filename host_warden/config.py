"""Site configuration: everything specific to one machine lives here, outside the repository.

The file is JSON, found at $HOST_WARDEN_CONFIG, else ~/.config/host-warden/config.json.
See config.example.json for every key. Missing keys take the defaults below.
"""
import copy
import json
import os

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
    "github_token_file": "",
    "http_timeout": 30,
}

KNOWN = set(DEFAULTS)


class ConfigError(ValueError):
    pass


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
    cfg["state_dir"] = os.path.expanduser(cfg["state_dir"])
    return cfg
