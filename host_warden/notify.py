"""Sending a message: run the configured command, with {text} replaced. No shell is used."""
from .util import run


def send(cfg, text):
    command = cfg["notify"].get("command") or []
    if cfg["mode"] != "live" or not command:
        return False
    run([part.replace("{text}", text) for part in command], timeout=120)
    return True
