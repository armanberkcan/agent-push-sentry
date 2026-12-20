#!/bin/sh
# Removes agent-push-sentry for the current user on Linux/macOS (Windows: uninstall.ps1). Run: sh uninstall.sh [--trash-dir <folder>]
# 1) only our entry is removed from ~/.claude/settings.json (other content kept)
# 2) global core.hooksPath goes back to the value saved at install (unset if there was none), only if it still points at us
# 3) installed files are moved (not deleted) to ~/.agent-push-sentry-removed-<time>; your blocklist.txt is kept in place.
#    --trash-dir <folder>: create that removed-files folder inside <folder> instead of ~ (used by the tests).
# Exit: 0 removed, 1 not installed / failed, 2 settings.json is not valid JSON (nothing changed).
umask 077
fail() { echo "ERROR: $1" >&2; exit "${2:-1}"; }
[ -n "${HOME:-}" ] && [ -d "$HOME" ] || fail 'HOME is not set to an existing folder.'
trash_parent=$HOME
if [ "${1:-}" = --trash-dir ] && [ -n "${2:-}" ]; then trash_parent=$2
elif [ $# -ne 0 ]; then fail 'usage: sh uninstall.sh [--trash-dir <folder>]'
fi
dest="$HOME/.agent-push-sentry"
settings="$HOME/.claude/settings.json"
state="$dest/state.json"
hooks_dir="$dest/git-hooks"

[ -f "$state" ] || fail "not installed ($state not found)."
py=$(command -v python3 2>/dev/null) || fail 'python3 is required to edit settings.json.'
helper="$dest/claude_settings.py"
"$py" -I "$helper" check "$settings" >/dev/null || fail "fix $settings first; nothing was changed." 2
state_get() { "$py" -I -c 'import json, sys; v = json.load(open(sys.argv[1], encoding="utf-8")).get(sys.argv[2]); print("1" if v is True else (v or ""))' "$state" "$1"; }
prev=$(state_get previousHooksPath) && existed=$(state_get settingsExisted) && bak=$(state_get settingsBackup) || fail "$state is broken."

# 1) settings.json ('-': it did not exist before install, so an empty result deletes it; 'none': no backup to compare)
if [ -n "$existed" ]; then arg=${bak:-none}; else arg=-; fi
r=$("$py" -I "$helper" remove "$settings" "$arg") || fail 'settings.json update failed.'
echo "Claude Code hook: $r"

# 2) core.hooksPath
cur_path=$(git config --global --type=path --get core.hooksPath)
if [ -n "$cur_path" ] && [ "${cur_path%/}" = "$hooks_dir" ]; then
    if [ -n "$prev" ]; then git config --global core.hooksPath "$prev"; else git config --global --unset core.hooksPath; fi || fail 'git config failed.'
    echo "Global core.hooksPath restored: ${prev:-(unset)}"
else
    echo "WARNING: global core.hooksPath no longer points at agent-push-sentry ($cur_path); left as is." >&2
fi

# 3) files -> removed-files folder, except blocklist.txt (nothing is deleted)
trash="$trash_parent/.agent-push-sentry-removed-$(date +%Y%m%d-%H%M%S)-$$"
mkdir -p "$trash_parent" && mkdir "$trash" || fail "could not create $trash."
for f in "$dest"/* "$dest"/.[!.]* "$dest"/..?*; do
    [ -e "$f" ] || [ -L "$f" ] || continue
    [ "$(basename "$f")" = blocklist.txt ] && continue
    mv "$f" "$trash/" || fail "could not move $f to $trash."
done
list="$dest/blocklist.txt"
if [ -e "$list" ]; then echo "Kept your blocklist: $list (delete it yourself if you no longer need it)"
else rmdir "$dest"
fi
echo "Installed files moved to $trash (delete it yourself if you no longer need it)"
echo 'agent-push-sentry removed.'
