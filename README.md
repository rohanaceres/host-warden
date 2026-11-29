# host-warden

Watches a small self-hosted machine (a home server, a Mac mini behind a tunnel) for the two
things that usually go wrong quietly: **missing patches** and **unexpected exposure**.

It is a set of plain, scheduled checks, not an AI agent. Every check only reads; nothing on
the machine is installed, upgraded or reconfigured by host-warden. Findings go into a small
sqlite history, a daily digest (plain text, phone-sized) and a `status.json` a dashboard can
show.

Python 3.9+ standard library only. Tested on macOS; most checks also work on Linux.

## What it checks

| Check | Looks at | Finds |
|---|---|---|
| `brew` | `brew outdated --json=v2` | formulae and casks with newer versions |
| `npm` | `npm outdated -g` | global packages with newer versions |
| `components` | a version command you name, plus the project's latest GitHub release | anything installed by hand (a downloaded binary, a service) that is behind |
| `osv` | the whole global npm tree, Python environments you list, components that name an OSV package | known vulnerabilities in the installed versions ([OSV](https://osv.dev)); on CISA's Known Exploited list → critical |
| `macos` | `softwareupdate --list` | OS updates waiting, and for how long |
| `checkouts` | git checkouts you run from (`status`, `ls-remote`, no fetch) | upstream moved on; local changes |
| `listeners` | `lsof` TCP listeners | programs accepting connections from beyond the machine that you have not allowed |
| `logs` | log files you name (only the part added since the last run) | bursts of a pattern in a time window, e.g. failed logins, tunnel errors; counts only, lines are never stored |
| `state` | sqlite databases of other programs, opened read-only | rows that appeared or vanished (paired devices, allow lists) and counts of events (blocked actions) |
| `files` | configuration files you name (SHA-256 only) | changes, until you accept them with `ack` |
| `services` | `launchctl list` / `print` | services that should stay up but are down, failed exits, repeated restarts |

**Alerts.** After every run, newly opened findings that matter go out as one short message:
anything a rule marks `"alert": true`, critical advisories (including CISA's Known Exploited
list), and anything else at `alerts.min_severity` or above. Package updates never alert.
Quiet hours hold alerts until morning; `alerts.max_per_hour` caps them. In shadow mode they
are written to `state_dir/alerts.log` only. The first run of every check accepts what already
exists, so installing never floods you.

Accept a change you made yourself: `python3 -m host_warden ack files:<name>` or `state:<name>`.

A check that fails (network down, tool missing) is reported as failing and closes nothing, so
an outage never looks like a fix.

## Install

```bash
git clone https://github.com/OWNER/host-warden && cd host-warden
mkdir -p ~/.config/host-warden && cp config.example.json ~/.config/host-warden/config.json
chmod 600 ~/.config/host-warden/config.json   # then edit it
python3 -m host_warden check-config
python3 -m host_warden collect --force
python3 -m host_warden digest
```

Schedule it with the two launchd templates in `launchd/` (fill in the paths) or cron:
`collect` every 15 minutes (each check keeps its own interval), `daily` once in the morning. `daily`
refreshes Homebrew's package list and the Known Exploited list, runs every check and writes
the digest.

## Configuration

Everything about your machine lives in the config file, never in this repository. See
[`config.example.json`](config.example.json). Notable keys:

- `mode`: `shadow` (default) writes the digest to `state_dir/digests/` only; `live` also runs
  `notify.command`, an argument list where `{text}` is replaced by the digest. No shell is used.
- `components`: `{"name", "version_command", "version_regex", "github": "owner/repo",
  "osv": {"ecosystem", "name"}}`.
- `listeners.allowed`: `"command:port"`, `"*:port"` or `"command:*"`.
- `github_token_file`: optional; a fine-grained token with no permissions raises GitHub's rate
  limit. Responses are cached with ETags either way.

## Public by design

This repository is meant to be public, and is built so that it stays free of anything
site-specific:

- `tools/scan_forbidden.py` refuses email addresses, phone numbers, IP addresses, home-folder
  paths, domains outside a short allowlist, token shapes and private keys, plus a private word
  list kept outside the repository (`~/.config/host-warden/denylist.txt`, or hashed words in
  CI). It runs as a test, as a pre-commit hook (`tools/install-hooks.sh`) and in CI, where it
  also checks commit addresses.
- CI also runs gitleaks.
- Test data is made up; examples use `example.com`, `+10000000000` and documentation IP ranges.

## Roadmap

1. ✅ Observe: versions, advisories, digest, status.
2. ✅ Log, state, file and service checks with alerts.
3. Health checks and an owner-only approval page; proposals, rehearsed only.
4. Approved updates with snapshot and rollback, one tool at a time.
5. Automatic patch-level updates for a short allowlist of low-risk tools.

## License

Apache-2.0
