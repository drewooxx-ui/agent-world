#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GLOBAL=0
for arg in "$@"; do
  if [ "$arg" = "--global" ]; then
    GLOBAL=1
  fi
done

# 1. Local Claude Code skills bridge
mkdir -p "$REPO_ROOT/.claude"
if [ ! -e "$REPO_ROOT/.claude/skills" ]; then
  ln -s "../.agents/skills" "$REPO_ROOT/.claude/skills"
fi

# 2. Install `wld` binary shim into ~/.local/bin
mkdir -p "$HOME/.local/bin"
cat > "$HOME/.local/bin/wld" <<EOF
#!/usr/bin/env bash
exec python3 "$REPO_ROOT/.agents/skills/world/scripts/wld.py" "\$@"
EOF
chmod +x "$HOME/.local/bin/wld"
echo "Installed wld CLI -> $HOME/.local/bin/wld"

# 3. Optional --global skills install so agents in brand-new EMPTY repos see WORLD on Turn 1
if [ "$GLOBAL" = "1" ]; then
  mkdir -p "$HOME/.agents/skills" "$HOME/.claude/skills"
  for skill_dir in "$REPO_ROOT/.agents/skills"/*; do
    [ -d "$skill_dir" ] || continue
    sname="$(basename "$skill_dir")"
    ln -sfn "$skill_dir" "$HOME/.agents/skills/$sname"
    ln -sfn "$skill_dir" "$HOME/.claude/skills/$sname"
  done
  echo "Installed global WORLD skills -> ~/.agents/skills/ & ~/.claude/skills/ (ready in any empty repo)"
fi
