# Sourced by every wrapper: a global core.hooksPath must not disable other hooks. Hands over, with the same arguments/stdin,
# 1) to the same-named hook in the previous global core.hooksPath (saved by install.ps1 in ../previous_hooks_path),
# 2) to the repo's own .git/hooks/<name> (--git-path hooks returns core.hooksPath, so git-common-dir is used).
# The first failing hook stops the chain and its exit code is returned.
name=$(basename "$0")
here_dir=$(dirname "$0")
[ -n "${input+x}" ] || input=$(cat) || exit 1
send() { [ -z "$input" ] || printf '%s\n' "$input"; }
prev=""
[ -f "$here_dir/../previous_hooks_path" ] && IFS= read -r prev < "$here_dir/../previous_hooks_path"
last=""
for h in ${prev:+"$prev/$name"} "$(git rev-parse --git-common-dir 2>/dev/null)/hooks/$name"; do
    [ -x "$h" ] && [ -f "$h" ] || continue
    [ "$h" -ef "$0" ] && continue  # never call ourselves
    [ -n "$last" ] && [ "$h" -ef "$last" ] && continue  # previous hooksPath may be the repo's .git/hooks
    last=$h
    send | "$h" "$@" || exit $?
done
exit 0
