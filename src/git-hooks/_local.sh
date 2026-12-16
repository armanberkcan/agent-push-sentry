# A global core.hooksPath must not disable repo hooks: if .git/hooks/<name> exists, hand over with the same arguments/stdin.
# (--git-path hooks returns core.hooksPath, so git-common-dir is used.)
local_hook="$(git rev-parse --git-common-dir 2>/dev/null)/hooks/$(basename "$0")"
