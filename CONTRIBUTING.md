# Contributing

Türkçe: [CONTRIBUTING.tr.md](CONTRIBUTING.tr.md). Security issues: see [SECURITY.md](SECURITY.md), not public issues.

## Issues and pull requests
1. **Open an issue first** for bugs or ideas (what happened, steps, OS, PowerShell/Python/git versions). Small, obvious fixes can go straight to a PR.
2. **Branch:** fork, then `git switch -c <name>/<short-topic>`; no direct commits to `main`.
3. **Change:** the smallest complete change. A scanning rule goes in `src/patterns.json`, so `push_scan.ps1` (Windows) and `push_scan.py` (Linux/macOS) stay the same; add a test with made-up data for every new rule or bypass fix.
4. **Test:** all tests must pass.
   - Windows: `powershell -NoProfile -ExecutionPolicy Bypass -File tests\run_tests.ps1` (ends with `OK: all tests passed`).
   - Linux/macOS: `python3 -I tests/test_hook.py` and `sh tests/test_install.sh` (the decision tests in `test_hook.py` need `pwsh`).
   - CI runs them on Ubuntu, macOS and Windows; a PR must be green on all three.
5. **PR:** describe what changed, why, and paste the last line of the test output.

## Changes needing explicit owner approval
`install.*`, `uninstall.*`, `src/` and `.githooks/` run on the user's machine and change their global git config and `~/.claude/settings.json`. No network access, file deletion, writes outside the install folder or secret reading may be added there without the owner's explicit approval. The hook must stay fail-closed: an error denies the push.

## Never commit
API keys, tokens, passwords, personal data, your own `blocklist.txt` (only the made-up `blocklist.example.txt` belongs here). Test data must be made up. The pre-commit hook runs gitleaks; don't bypass it with `--no-verify`.

## Setup
Windows: Windows PowerShell 5.1, Git for Windows, Python 3.9+ with `py`. Linux/macOS: `sh`, git, `python3` 3.9+. Enable the gitleaks pre-commit gate once per clone (see the comment at the top of `.githooks/pre-commit`); gitleaks must be on `PATH`.

## Code style
Follow the surrounding code: plain PowerShell 5.1 / Python 3 standard library / POSIX sh, no new dependencies, short comments only for the "why". Commit messages may be in English or Turkish.
