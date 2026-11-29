# Changelog

## 0.2.2

- files: each distinct unaccepted content is its own finding, so a second change made before
  the first was accepted alerts again instead of hiding behind the open finding.

## 0.2.1

- services: a last exit of -15 (stopped by SIGTERM) is a normal stop, not a failure.

## 0.2.0

- New checks: log patterns (bursts in a window, counts only), read-only sqlite watches (new or
  removed rows, event counts), file watches (SHA-256, accepted with `ack`), launchd services.
- Alerts after every run: bundled, quiet hours, hourly cap, shadow mode writes alerts.log.
- `ack files:<name>` / `ack state:<name>`; an Activity section in the digest.
- collect template runs every 15 minutes.

## 0.1.3

- Software Update items other than macOS itself (Safari, say) are no longer called major upgrades.

## 0.1.2

- Version comparison handles different lengths (1.0 vs 1.0.1) and Python pre-releases (13.0.0rc1).

## 0.1.1

- Advisories are grouped per installed package version, counted once per CVE, and those with no
  fixed version listed are shown as low ("check by hand"). Advisory details cached 30 days.

## 0.1.0

- Observe-only checks: Homebrew, npm, named components (GitHub releases), OSV advisories with
  CISA KEV escalation, macOS updates, git checkouts, network listeners.
- sqlite findings history, daily digest, status.json, shadow/live notify.
- Public-repository guard: forbidden-pattern scanner, pre-commit hook, CI.
