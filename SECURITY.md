# Security Policy

## Supported versions
Only the latest release ([latest](https://github.com/armanberkcan/agent-push-sentry/releases/latest)) receives security fixes.

## Reporting a vulnerability
Please do **not** open a public issue. Report privately through GitHub:
**Security** tab → **Report a vulnerability** ([direct link](https://github.com/armanberkcan/agent-push-sentry/security/advisories/new)).

Include the affected file or command, your OS (Windows/Linux/macOS), steps to reproduce and the impact. You will get a reply on the advisory; please keep details private until a fix is released.

Of special interest:
- A way to make `git push` publish personal data or a secret that the rules should catch, without `--no-verify` or the other bypasses already listed under "Known limitations" in the README.
- A way for the pushed repo to run code or silence a finding during a scan (git config, attributes, `.gitleaks*` files).
- Anything in `install.ps1`, `install.sh`, `uninstall.ps1`, `uninstall.sh` or `src/` that could run unexpected commands, delete files, write outside the install folder, damage `settings.json` or the global git config, or leak the blocklist.
