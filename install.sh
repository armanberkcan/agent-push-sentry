#!/bin/sh
# Installs agent-push-sentry for the current user on Linux/macOS (Windows: install.ps1). Run: sh install.sh
# Same three layers as install.ps1:
# 1) copies src/ to ~/.agent-push-sentry (blocklist.txt is created from the template once, never overwritten)
# 2) points the global core.hooksPath at its git-hooks; the previous value is saved in state.json and chained (_chain.sh)
# 3) registers the Claude Code PreToolUse hook (onFailure: block) in ~/.claude/settings.json (timestamped backup first, never twice)
# Exit: 0 installed, 1 prerequisite missing / install failed (rolled back), 2 settings.json is not valid JSON (nothing changed).
umask 077  # installed files (blocklist, state, settings backup) are readable by this user only
here=$(cd "$(dirname "$0")" && pwd -P) || exit 1
src="$here/src"
fail() { echo "ERROR: $1" >&2; exit "${2:-1}"; }

# --- prerequisites: checked before anything is changed ---
case "$(uname -s 2>/dev/null)" in MINGW*|MSYS*|CYGWIN*) fail 'on Windows run install.ps1.' ;; esac
[ -n "${HOME:-}" ] && [ -d "$HOME" ] || fail 'HOME is not set to an existing folder.'
dest="$HOME/.agent-push-sentry"
settings="$HOME/.claude/settings.json"
state="$dest/state.json"
hooks_dir="$dest/git-hooks"
# the hook command line is run by a shell: refuse paths that need more than double quotes
case "$dest" in *[\"\$\`\\]*) fail "HOME contains a quote, \$, \` or \\ character: $HOME" ;; esac
command -v git >/dev/null 2>&1 || fail 'git is required.'
py=$(command -v python3 2>/dev/null)
case "$py" in /*) ;; *) fail 'python3 (3.9 or newer) is required on PATH.' ;; esac
case "$py" in *[\"\$\`\\]*) fail "python3 path contains a quote, \$, \` or \\ character: $py" ;; esac
"$py" -I -c 'import sys; sys.exit(sys.version_info < (3, 9))' 2>/dev/null || fail 'Python 3.9 or newer is required (python3).'
"$py" -I "$src/claude_settings.py" check "$settings" >/dev/null || fail "fix $settings first; nothing was changed." 2

# state.json helpers (sh cannot parse JSON; python3 is a prerequisite anyway)
state_get() { "$py" -I -c 'import json, sys; v = json.load(open(sys.argv[1], encoding="utf-8")).get(sys.argv[2]); print("1" if v is True else (v or ""))' "$state" "$1"; }
state_put() {  # previousHooksPath (empty = was unset), settingsExisted (1/empty), settingsBackup (empty = none)
    "$py" -I -c 'import json, sys
p, e, b = sys.argv[2:5]
open(sys.argv[1], "w", encoding="utf-8").write(json.dumps({"previousHooksPath": p or None, "settingsExisted": e == "1", "settingsBackup": b or None}, indent=2))' "$state" "$1" "$2" "$3"
}

# --- install ---
had_state=; [ -f "$state" ] && had_state=1
cur=$(git config --global --get core.hooksPath); cur_rc=$?
cur_path=$(git config --global --type=path --get core.hooksPath)
ours=; [ -n "$cur_path" ] && [ "${cur_path%/}" = "$hooks_dir" ] && ours=1
new_dest=; [ -e "$dest" ] || new_dest=1
r=

do_install() {
    mkdir -p "$dest" || return 1
    for f in "$src"/*; do
        [ "$(basename "$f")" = __pycache__ ] && continue
        cp -R "$f" "$dest/" || return 1
    done
    chmod 700 "$hooks_dir"/* || return 1  # a zip download or a checkout without file modes loses the executable bit
    list="$dest/blocklist.txt"
    [ -e "$list" ] || cp "$here/blocklist.example.txt" "$list" || return 1
    if [ -n "$had_state" ]; then
        prev_saved=$(state_get previousHooksPath) && existed=$(state_get settingsExisted) && bak=$(state_get settingsBackup) || return 1
    else
        prev_saved=; existed=; bak=; [ -e "$settings" ] && existed=1
    fi
    if [ -z "$had_state" ] || [ -z "$ours" ]; then
        # first install, or core.hooksPath was changed since: remember the current value
        prev_saved=; [ "$cur_rc" -eq 0 ] && prev_saved=$cur
    fi
    # _chain.sh reads the previous hooks folder from this one-line file (empty = none)
    prev=; [ -n "$prev_saved" ] && [ -z "$ours" ] && prev=${cur_path%/}
    if [ -n "$prev" ]; then printf '%s\n' "$prev" > "$dest/previous_hooks_path" || return 1
    elif [ -z "$ours" ]; then : > "$dest/previous_hooks_path" || return 1
    fi
    if [ -n "$prev" ] && [ -d "$prev" ]; then
        missing=
        for f in "$prev"/*; do
            [ -f "$f" ] || continue
            n=$(basename "$f")
            case "$n" in *.sample) continue ;; esac
            [ -e "$hooks_dir/$n" ] || missing="$missing $n"
        done
        [ -z "$missing" ] || echo "WARNING: not chained (no wrapper for this hook name):$missing" >&2
    fi
    if [ -z "$ours" ]; then git config --global core.hooksPath "$hooks_dir" || return 1; fi

    backup="$settings.agent-push-sentry-$(date +%Y%m%d-%H%M%S).bak"
    r=$("$py" -I "$dest/claude_settings.py" add "$settings" "\"$py\" -I \"$dest/claude_hook.py\"" "$backup") || return 1
    [ "$r" = added ] && [ -e "$backup" ] && bak=$backup
    state_put "$prev_saved" "$existed" "$bak" || return 1
}

if ! do_install; then
    # roll back what this run changed
    if [ -z "$ours" ]; then
        if [ "$cur_rc" -eq 0 ]; then git config --global core.hooksPath "$cur"; else git config --global --unset core.hooksPath; fi
    fi
    # settings.json back as it was (before the folder goes: the helper lives there; a hook entry left pointing at a removed
    # script blocks every Bash call because of onFailure block)
    case "$r" in added|updated)
        if [ -e "$backup" ]; then cp "$backup" "$settings"; else "$py" -I "$dest/claude_settings.py" remove "$settings" - > /dev/null; fi ;;
    esac
    [ -n "$new_dest" ] && rm -rf "$dest"  # only a folder this run created
    fail 'install failed and was rolled back.'
fi
echo "agent-push-sentry installed in $dest"
echo "Claude Code hook: $r. Global core.hooksPath: $hooks_dir${prev:+ (previous hooks chained: $prev)}"
echo "Next: put your own words (real name, company, private paths) in $list"
