#!/bin/sh
# Install the pre-commit hook that refuses site data and secrets.
set -eu
root=$(git rev-parse --show-toplevel)
hook="$root/.git/hooks/pre-commit"
cat > "$hook" <<'HOOK'
#!/bin/sh
exec python3 "$(git rev-parse --show-toplevel)/tools/scan_forbidden.py" --staged
HOOK
chmod +x "$hook"
echo "pre-commit hook installed"
