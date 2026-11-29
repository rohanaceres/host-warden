# Changelog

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
