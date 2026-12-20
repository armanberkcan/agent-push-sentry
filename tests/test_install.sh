#!/bin/sh
# install.sh / uninstall.sh tests in a throwaway HOME: HOME and GIT_CONFIG_GLOBAL point into a temp folder, so the real
# ~/.claude/settings.json, ~/.agent-push-sentry and global git config are never touched (checked at the end).
# Run: sh tests/test_install.sh   (Linux/macOS; on Git for Windows it fakes uname=Linux and a python3, for local runs)
root=$(cd "$(dirname "$0")/.." && pwd -P) || exit 1
die() { echo "FAIL: $1" >&2; [ -f "$t/out" ] && cat "$t/out" >&2; exit 1; }
sig() { { cat "$1/.claude/settings.json" 2>/dev/null; ls -A "$1/.agent-push-sentry" 2>/dev/null; cat "$1/.agent-push-sentry/state.json" 2>/dev/null; git config --global --list 2>/dev/null; } | cksum; }
real_home=$HOME; had_gcg=${GIT_CONFIG_GLOBAL+x}; old_gcg=${GIT_CONFIG_GLOBAL-}
real_sig=$(sig "$real_home")
t=$(mktemp -d "${TMPDIR:-/tmp}/aps_inst.XXXXXX") || exit 1
trap 'rm -rf "$t"' EXIT  # only this run's temp folder
mkdir "$t/bin"
win=; case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) win=1 ;; esac
upath() { if [ -n "$win" ]; then cygpath -u "$1"; else printf '%s\n' "$1"; fi; }  # PATH entries cannot hold C:
if [ -n "$win" ]; then
    t=$(cygpath -m "$t")  # C:/... form: Git for Windows rewrites /c/... arguments, so paths would not compare equal
    pyexe=$(cygpath -u "$(py -3 -c 'import sys; print(sys.executable)')")
    # Windows Python writes CRLF; dash keeps the CR in $(...), so the shim drops it
    printf '#!/bin/sh\no=$("%s" "$@"); rc=$?; [ -z "$o" ] || printf "%%s\\n" "$o" | tr -d "\\r"; exit $rc\n' "$pyexe" > "$t/bin/python3"
    printf '#!/bin/sh\necho Linux\n' > "$t/bin/uname"
    chmod +x "$t/bin/python3" "$t/bin/uname"
fi
# gitleaks is optional and tested elsewhere; left out so the result does not depend on it
set -f; p=$(upath "$t/bin"); IFS=:; for d in $PATH; do [ -x "$d/gitleaks" ] || [ -x "$d/gitleaks.exe" ] || p="$p:$d"; done; unset IFS; set +f
export PATH="$p" GIT_CONFIG_NOSYSTEM=1 USERNAME="usr""fake7" COMPUTERNAME="HOST""FAKE9"
py=$(command -v python3) || die 'python3 not found'

profile() {  # fresh fake HOME with an empty global git config
    HOME="$t/$1"; GIT_CONFIG_GLOBAL="$HOME/.gitconfig"; export HOME GIT_CONFIG_GLOBAL
    [ "$HOME" != "$real_home" ] || die 'test HOME not isolated'
    [ -n "$win" ] && export USERPROFILE="$HOME"  # Windows Python reads ~ from USERPROFILE
    mkdir -p "$HOME/.claude" && : > "$GIT_CONFIG_GLOBAL"
    dest="$HOME/.agent-push-sentry"; settings="$HOME/.claude/settings.json"
}
# MSYS2_ARG_CONV_EXCL (Git for Windows only): keep the hook command line (starts with ") as written, not its /c/... paths rewritten
inst() { MSYS2_ARG_CONV_EXCL='"' sh "$root/install.sh" > "$t/out" 2>&1; }
uninst() { sh "$root/uninstall.sh" --trash-dir "$t/trash" > "$t/out" 2>&1; }
hp() { git config --global --get core.hooksPath; }
state() { "$py" -I -c 'import json, sys; sys.stdout.write(json.load(open(sys.argv[1]))[sys.argv[2]] or "")' "$dest/state.json" "$1"; }
sh_hook() { printf '#!/bin/sh\n%s\n' "$2" > "$1" && chmod +x "$1"; }
g() { git -C "$repo" "$@" > /dev/null 2>&1 || die "git $*"; }

# --- A) existing global hooksPath + existing settings.json with other content ---
profile a
prev="$HOME/prev-hooks"; mkdir "$prev"
sh_hook "$prev/pre-push" "cat > '$t/prev.mark'"
sh_hook "$prev/pre-rebase" 'exit 3'
git config --global core.hooksPath "$prev"
printf '{\n  "model": "x",\n  "hooks": {\n    "PreToolUse": [\n      {\n        "matcher": "Bash",\n        "hooks": [\n          {\n            "type": "command",\n            "command": "other"\n          }\n        ]\n      }\n    ]\n  }\n}\n' > "$settings"
cp "$settings" "$t/orig.json"

inst || die 'install'
[ "$(hp)" = "$dest/git-hooks" ] || die 'hooksPath not set'
[ "$(state previousHooksPath)" = "$prev" ] || die 'previous hooksPath not saved'
cmp -s "$dest/blocklist.txt" "$root/blocklist.example.txt" || die 'blocklist not copied from the template'
cmp -s "$(state settingsBackup)" "$t/orig.json" || die 'settings backup missing'
grep -q '"onFailure": "block"' "$settings" || die 'hook entry is not fail-closed (onFailure block)'
grep -qF "\\\"$py\\\" -I \\\"$dest/claude_hook.py\\\"" "$settings" || die 'hook command does not use the found python3 and the installed hook'
if [ -z "$win" ]; then
    case "$(ls -l "$dest/blocklist.txt")" in -rw-------*) ;; *) die 'blocklist is readable by others' ;; esac
fi
printf '# mine\nmy-own-word\n' > "$dest/blocklist.txt"; cp "$dest/blocklist.txt" "$t/list.txt"
inst || die 'second install'
cmp -s "$dest/blocklist.txt" "$t/list.txt" || die 'second install overwrote the user blocklist'
[ "$(grep -c 'claude_hook\.py' "$settings")" -eq 1 ] || die 'hook entry count is not 1 after two installs'
grep -q '"command": "other"' "$settings" || die 'other settings content lost'
[ "$(state previousHooksPath)" = "$prev" ] || die 'second install overwrote previous hooksPath'

# chaining: a failing previous hook keeps its exit code
sh "$dest/git-hooks/pre-rebase" < /dev/null; rc=$?
[ $rc -eq 3 ] || die "failing previous hook exit code not kept: $rc"

# end to end push: scan, then previous global hook, then repo hook (same stdin)
repo="$t/repo"; git init -q -b main "$repo" && git init -q --bare "$t/remote.git" || die 'git init'
g config user.name Test; g config user.email "1+test@users.""noreply.github.com"; g config commit.gpgsign false
g remote add origin "$t/remote.git"
sh_hook "$repo/.git/hooks/pre-push" "cat > '$t/local.mark'"
printf 'owner: %s\n' "$USERNAME" > "$repo/a.txt"; g add -A; g commit -q -m dirty
git -C "$repo" push -q origin HEAD > "$t/out" 2>&1 && die 'push with personal data was not denied'
grep -q 'local user name' "$t/out" && grep -q '(code 1)' "$t/out" || die 'push denied, but not for the finding'
[ -e "$t/prev.mark" ] || [ -e "$t/local.mark" ] && die 'hooks ran before the scan denied the push'
printf 'clean\n' > "$repo/a.txt"; g add -A; g commit -q --amend -m clean
git -C "$repo" push -q origin HEAD > "$t/out" 2>&1 || die 'clean push denied'
sha=$(git -C "$repo" rev-parse HEAD)
for m in "$t/prev.mark" "$t/local.mark"; do grep -q "$sha" "$m" 2>/dev/null || die "chained hook did not get stdin: $m"; done

# Claude hook: a plain push of a personal data commit is scanned and denied; --no-verify is denied as well
printf 'owner: %s\n' "$USERNAME" > "$repo/b.txt"; g add -A; g commit -q -m dirty2
claude() { printf '{"tool_name": "Bash", "tool_input": {"command": "%s"}, "cwd": "%s"}' "$1" "$repo" | "$py" -I "$dest/claude_hook.py" > "$t/out" 2>&1; }
claude 'git push'; rc=$?
[ $rc -eq 2 ] && grep -q 'personal data/secret found' "$t/out" || die "Claude hook did not deny the push for the finding: $rc"
claude 'git push --no-verify'; rc=$?
[ $rc -eq 2 ] || die "Claude hook did not deny --no-verify push: $rc"

uninst || die 'uninstall'
cmp -s "$dest/blocklist.txt" "$t/list.txt" || die 'uninstall changed the user blocklist'
ls "$t"/trash/.agent-push-sentry-removed-*/claude_hook.py > /dev/null 2>&1 || die 'files not moved to the trash folder'
ls "$t"/trash/.agent-push-sentry-removed-*/blocklist.txt > /dev/null 2>&1 && die 'blocklist moved'
[ "$(hp)" = "$prev" ] || die 'hooksPath not restored'
cmp -s "$settings" "$t/orig.json" || die 'settings.json not byte-identical after uninstall'
[ "$(ls -A "$dest")" = blocklist.txt ] || die 'uninstall left files or deleted the blocklist'

# --- B) clean profile: no hooksPath, no settings.json -> install/uninstall leaves both absent ---
profile b
inst || die 'clean install'
[ -f "$settings" ] || die 'settings.json not created'
uninst || die 'clean uninstall'
hp > /dev/null && die 'hooksPath not unset'
[ -e "$settings" ] && die 'settings.json not removed'
[ -f "$dest/blocklist.txt" ] || die 'blocklist removed on clean uninstall'

# --- C) hooksPath changed by the user after install: uninstall leaves it; not installed -> exit 1 ---
profile c
inst || die 'install c'
git config --global core.hooksPath "$t/other"
uninst || die 'uninstall c'
[ "$(hp)" = "$t/other" ] || die 'uninstall changed a hooksPath it did not set'
uninst && die 'second uninstall did not fail (not installed)'

# --- D) broken settings.json: exit 2, nothing changed ---
profile d
printf '{ "hooks": ' > "$settings"
inst; [ $? -eq 2 ] || die 'broken JSON did not exit 2'
[ "$(cat "$settings")" = '{ "hooks": ' ] && [ ! -e "$dest" ] && ! hp > /dev/null || die 'broken JSON: something changed'

# --- E) too old Python: exit 1, nothing changed ---
profile e
mkdir "$t/oldpy"; printf '#!/bin/sh\nexit 1\n' > "$t/oldpy/python3"; chmod +x "$t/oldpy/python3"
PATH="$(upath "$t/oldpy"):$PATH" sh "$root/install.sh" > "$t/out" 2>&1; rc=$?
[ $rc -eq 1 ] && grep -q 'Python 3.9 or newer is required' "$t/out" || die "old Python not reported: $rc"
[ ! -e "$dest" ] && [ ! -e "$settings" ] && [ ! -s "$GIT_CONFIG_GLOBAL" ] || die 'old Python: something changed'

# --- F) failure after settings.json was changed (state.json write fails): rolled back, settings.json as before ---
mkdir "$t/failpy"; printf '#!/bin/sh\nfor a; do case "$a" in */state.json) exit 1 ;; esac; done\nexec "%s" "$@"\n' "$py" > "$t/failpy/python3"
chmod +x "$t/failpy/python3"
for f in f1 f2; do
    profile $f
    [ $f = f1 ] && printf '{\n  "model": "x"\n}\n' > "$settings"
    op=$PATH; PATH="$(upath "$t/failpy"):$PATH"; inst; rc=$?; PATH=$op
    [ $rc -eq 1 ] && grep -q 'rolled back' "$t/out" || die "$f: failed install not reported: $rc"
    if [ $f = f1 ]; then [ "$(cat "$settings")" = "$(printf '{\n  "model": "x"\n}')" ] || die "$f: settings.json not restored"
    else [ ! -e "$settings" ] || die "$f: settings.json created by the failed run not removed"; fi
    [ ! -e "$dest" ] && ! hp > /dev/null || die "$f: folder or hooksPath left"
done

# --- real HOME untouched ---
HOME=$real_home; unset GIT_CONFIG_NOSYSTEM; if [ -n "$had_gcg" ]; then GIT_CONFIG_GLOBAL=$old_gcg; else unset GIT_CONFIG_GLOBAL; fi
[ "$(sig "$real_home")" = "$real_sig" ] || die 'REAL settings.json / ~/.agent-push-sentry / global git config changed'
echo 'OK: install.sh tests passed'
