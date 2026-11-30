#!/usr/bin/env sh
# Create a reversible symlink to the repository's command-line launcher.
# To undo: rm "$HOME/.local/bin/harness-export"
set -eu
here="$(cd "$(dirname "$0")" && pwd)"
target="$here/bin/harness-export"
chmod +x "$target"
case ":$PATH:" in
  *":$HOME/.local/bin:"*) ;;
  *) printf 'Warning: %s is not in your PATH\n' "$HOME/.local/bin" >&2 ;;
esac
mkdir -p "$HOME/.local/bin"
ln -sfn "$target" "$HOME/.local/bin/harness-export"
printf 'Installed: %s -> %s\n' "$HOME/.local/bin/harness-export" "$target"
printf 'To undo: rm %s\n' "$HOME/.local/bin/harness-export"
printf 'Verify with: %s --version\n' "$HOME/.local/bin/harness-export"
