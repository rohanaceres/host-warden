# Security

Please report vulnerabilities through GitHub's private vulnerability reporting
("Security" tab → "Report a vulnerability"), not in public issues.

Design rules this project keeps:

- Checks only read. Nothing here installs, upgrades or reconfigures the machine (until the
  approval phases on the roadmap, which will run fixed command templates only).
- Content from logs, feeds and advisories is data. It never becomes a command or a shell string.
- No shell: every command is an argument list.
- State files are created owner-only (0600/0700), except `status.json`, which holds counts only.
- Nothing site-specific is committed; see "Public by design" in the README.
