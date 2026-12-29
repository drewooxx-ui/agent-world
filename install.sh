#!/usr/bin/env bash
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
mkdir -p "$REPO_ROOT/.claude"
if [ ! -e "$REPO_ROOT/.claude/skills" ]; then
  ln -s "../.agents/skills" "$REPO_ROOT/.claude/skills"
fi
mkdir -p "$HOME/.local/bin"
cat > "$HOME/.local/bin/wld" <<EOF
#!/usr/bin/env bash
exec python3 "$REPO_ROOT/.agents/skills/world/scripts/wld.py" "\$@"
EOF
chmod +x "$HOME/.local/bin/wld"
echo "Installed wld v4.0 -> $HOME/.local/bin/wld"
