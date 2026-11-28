"""Fakes for every outside call: commands, HTTP, time."""
import json
import os
import tempfile

from host_warden import config, db
from host_warden.collectors import Context
from host_warden.util import CommandError


class FakeRun:
    """Answers commands by their first words; anything unknown is an error, like a missing tool."""

    def __init__(self, answers):
        self.answers, self.calls, self.envs = answers, [], []

    def __call__(self, argv, timeout=120, env=None, ok=(0,)):
        self.calls.append(list(argv))
        self.envs.append(env or {})
        for prefix, answer in self.answers.items():
            if tuple(argv[:len(prefix)]) == prefix:
                if isinstance(answer, Exception):
                    raise answer
                return answer
        raise CommandError("%s: not found" % argv[0])


class FakeHttp:
    def __init__(self, gets=None, post=None):
        self.gets, self.post, self.posted = gets or {}, post, []

    def get_json(self, url, auth=False):
        if url not in self.gets:
            raise RuntimeError("unexpected GET " + url)
        return self.gets[url]

    def post_json(self, url, payload):
        self.posted.append(payload)
        return self.post(payload) if callable(self.post) else self.post


def make(cfg_extra=None, answers=None, http=None):
    state = tempfile.mkdtemp(prefix="warden-test-")
    path = os.path.join(state, "config.json")
    with open(path, "w") as fh:
        json.dump(dict({"state_dir": state}, **(cfg_extra or {})), fh)
    cfg = config.load(path)
    conn = db.connect(state)
    return Context(cfg, FakeRun(answers or {}), http or FakeHttp(), conn, 0)
