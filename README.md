# agent-push-sentry

[![License: MIT](https://img.shields.io/github/license/armanberkcan/agent-push-sentry)](LICENSE)
[![tests](https://github.com/armanberkcan/agent-push-sentry/actions/workflows/tests.yml/badge.svg)](https://github.com/armanberkcan/agent-push-sentry/actions/workflows/tests.yml)

Stops `git push` from publishing your **personal data** (Windows user name, machine name, e-mail, local
`C:\Users\<you>` paths, your own blocklist words) and common **secrets** (GitHub/AWS/Stripe/Slack/Google tokens,
`sk-` keys, private keys, passwords in URLs). It checks every commit you are about to push, whether you or an AI
coding agent (Claude Code) runs the push.

Windows, Linux and macOS. No network access: nothing is sent anywhere.

## Three layers

| Layer | What it does |
|---|---|
| 1. Claude Code hook (`src/claude_hook.py`) | A `PreToolUse` hook for the Bash and PowerShell tools. Any `git push` the agent runs (also inside `&&` chains, `bash -c`, `cmd /c`, `powershell -Command`) is scanned first. It also denies `git push --no-verify` and a push next to a `core.hooksPath` change in the same command (`-c`, `--config-env`, `git config`, `GIT_CONFIG*` variables), which skip git hooks. Errors, timeouts and an unclear repo (a `GIT_DIR`/`GIT_WORK_TREE` setting, `popd`) deny the push (fail-closed). |
| 2. Global git hooks (`src/git-hooks/`) | Install sets the global `core.hooksPath`. `pre-push` scans the exact range git is about to send: every commit not yet on the remote, annotated tag messages included. Then it calls your previous global hook and the repo's own `.git/hooks/<name>` with the same arguments and stdin, so existing hooks keep working. |
| 3. Scanner (`src/push_scan.ps1`; Linux/macOS: `src/push_scan.py`, same rules from `src/patterns.json`) | Scans commit diffs, commit messages, author/committer lines, file names and tag messages. Findings are masked (first 3 characters). Settings in the repo that can run code (fsmonitor, textconv, external diff, signature programs, replace refs) are turned off while it runs. |

**gitleaks (optional, recommended).** If [gitleaks](https://github.com/gitleaks/gitleaks) is on your `PATH`, the
same commit range is also scanned with gitleaks and its findings deny the push. If gitleaks fails or times out,
the push is denied too. If gitleaks is not installed you get a one-line note and the built-in rules still run.

```powershell
winget install --id Gitleaks.Gitleaks -e
```

## Requirements

- Windows: Windows PowerShell 5.1, Git for Windows, Python 3.9+ with the `py` launcher.
- Linux/macOS: `sh`, git, `python3` (3.9+) on your `PATH`; nothing else.
- Claude Code (only for layer 1).

## Install

```powershell
git clone <this repo>
cd agent-push-sentry
powershell -NoProfile -ExecutionPolicy Bypass -File install.ps1
```

- The files are copied to `%USERPROFILE%\.agent-push-sentry\`.
- Your blocklist is created from the template (only if you do not have one yet) and opened in Notepad.
- The global `core.hooksPath` is pointed there. The previous value is saved in `state.json` and chained.
- `%USERPROFILE%\.claude\settings.json` is backed up (timestamped copy), then the hook entry is added once.
  If the file is not valid JSON, install stops with exit 2 and changes nothing.
- If a prerequisite is missing, install stops with a clear message and changes nothing.

### Linux / macOS

```sh
git clone <this repo>
cd agent-push-sentry
sh install.sh
```

The same three layers: files go to `~/.agent-push-sentry/` (readable by you only), the global `core.hooksPath` is
pointed there (the previous value is saved and chained), and `~/.claude/settings.json` gets the hook entry (backup
first, `onFailure: block`, added once). The hook entry runs the `python3` found at install time by its full path;
if you remove that Python, agent pushes are denied until you run `install.sh` again. Running it twice is safe.
The blocklist is created from the template but not opened: edit `~/.agent-push-sentry/blocklist.txt` yourself.
Your user name (`USER`) and machine name (`hostname`) are checked automatically, as on Windows.

Next: [configure your blocklist](#configure-your-blocklist).

## Configure your blocklist

The blocklist holds the words that are personal to you and that no rule can guess: your real name, your company,
your customers. It is only read on your machine.

**1. Where it is.** `%USERPROFILE%\.agent-push-sentry\blocklist.txt` (for example `C:\Users\<you>\.agent-push-sentry\blocklist.txt`).
It lives outside every repo, so it is never committed or pushed. Only the made-up template `blocklist.example.txt`
is in this repo.

**2. How it is created.** If the file does not exist, `install.ps1` copies the made-up template
`blocklist.example.txt` there and opens it in Notepad when the install finishes. Replace the examples with your own
values and save. If the file already exists, install never overwrites it, and uninstall keeps it.
Use `install.ps1 -NoOpen` if you do not want Notepad to open. To open it later or create it by hand:

```powershell
New-Item -ItemType Directory -Force "$env:USERPROFILE\.agent-push-sentry" | Out-Null
notepad "$env:USERPROFILE\.agent-push-sentry\blocklist.txt"
```

Save it as UTF-8. If the file is missing, every scan stops with exit 2 and the push is denied.

**3. Line format.**

- One entry per line. Spaces at the start and end of a line are ignored. Empty lines are ignored.
- A line starting with `#` is a comment.
- Matching is case-insensitive (`jane` also matches `JANE` and `Jane`).
- Each line is a **regular expression** (.NET syntax), not plain text. Most words work as they are. Put a `\` before
  the special characters `. \ + * ? ( ) [ ] { } | ^ $` if you mean them literally: `example\.com`, not `example.com`.
  A line that is not a valid regex stops the scan with exit 2 and names the line number.
- A line starting with `!` is an exception: `!<repo folder name>/<path>` mutes **only blocklist matches** in that
  one file of that one repo (for example `!my-repo/LICENSE` for a license that must carry your name).
  E-mails, paths and tokens are still reported there.

**4. What to add.** Examples (all made up, replace them with your own values):

```text
# full name, also without the space
Jane Example
Jane\s*Example
# personal and work e-mail (e-mails are found anyway; listing them helps for exact matches)
jane\.example@mail\.example
# company and customer names
Example Corp
Acme Client Ltd\.
# internal server and domain names
build01\.corp\.example
intranet\.example\.internal
# phone number with or without spaces/dashes
555[ -]?123[ -]?4567
```

**5. Found automatically (no need to list them).**

- Your Windows user name (`%USERNAME%`) and machine name (`%COMPUTERNAME%`). They are read at run time and never
  written to a file. Names shorter than 3 characters are skipped to avoid false hits.
- Any e-mail address, except `noreply` addresses, `git@...`, `example.com/org/net` and image names like `logo@2x.png`.
- Home folder paths such as `C:\Users\<name>\...` or `/home/<name>/...`. Placeholders like `<name>`, `%USERNAME%`,
  `Public` or `Default` are not reported.
- Common secrets: GitHub, AWS, Stripe, Slack, Google, GitLab, npm and Hugging Face tokens, `sk-` keys,
  private key blocks, passwords inside URLs, long values assigned to `api_key`/`secret`/`token`/`password`.

**6. Test it without pushing.** Run the scanner on any repo. It reads only, it changes nothing:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File "$env:USERPROFILE\.agent-push-sentry\push_scan.ps1" -Path C:\path\to\repo
```

This checks the tracked files and the commits that are not pushed yet. Exit codes: `0` clean, `1` findings
(masked, for example `notes.txt:3: blocklist line 4 (Jan***)`), `2` error (a push would be denied).
To check that a new entry works, put the word in a file of a test repo, `git add` it and run the command.

**7. Never commit your blocklist.** It is the list of exactly the things you want to keep private. Keep it in
`%USERPROFILE%\.agent-push-sentry\`. Do not copy it into a repo, a gist or an issue. This repo's `.gitignore`
ignores any file named `blocklist.txt`, but other repos will not.

## Uninstall

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File uninstall.ps1
```

- The global `core.hooksPath` goes back to its previous value, or is unset if there was none.
- Only our entry is removed from `settings.json`. If nothing else changed, the original bytes are restored.
- The installed files go to the Recycle Bin. Your `blocklist.txt` is kept; delete it yourself if you want.

Linux / macOS:

```sh
sh uninstall.sh
```

Same steps, but nothing is deleted: the installed files are moved to `~/.agent-push-sentry-removed-<time>-<id>/`
(delete that folder yourself when you no longer need it). Your `blocklist.txt` stays in `~/.agent-push-sentry/`.

## How it compares

Based on each project's README as read on 2026-12-16. Their features may have changed since then.

| | agent-push-sentry | [git-customs](https://github.com/jackchuka/git-customs) | [push-guard](https://github.com/Dragon-Lady/push-guard) | [agent-guard](https://github.com/JeongJaeSoon/agent-guard) |
|---|---|---|---|---|
| Agent hook before `git push` | Yes (Claude Code) | No | No | Yes (Claude Code, Codex) |
| What the agent hook scans | Every commit not yet on the target remote | n/a | n/a | Staged lines only |
| Global install, chains existing hooks | Yes | Yes (also lefthook/husky) | No (per repo, by design) | Not documented |
| Pre-push scan of the full push range | Yes | Yes (public remotes only) | Yes | No (pre-commit) |
| User name / machine name, detected automatically | Yes | Not documented | Yes | Not documented |
| Local home paths and e-mail | Yes | E-mail via optional LLM; paths not documented | Home paths not documented; e-mail by manual list | Not documented |
| Secrets | Built-in rules + gitleaks if installed | gitleaks or LLM | Not checked | Yes |
| Network / LLM | None | Optional LLM | Not checked | Optional provider for PII |
| Windows / Linux / macOS | All three | Windows binary (others too) | Not documented | Not documented |

[GitHub push protection](https://docs.github.com/en/code-security/secret-scanning/introduction/about-push-protection)
works on the server, so it cannot see your local user name or paths. Turn it on anyway: it is a good extra layer
for secrets.

## Known limitations

These are the honest gaps of v1:

- **Only ZIP-based files and PNG are read inside.** Pushed `.docx`/`.xlsx`/`.pptx`/`.odt`/`.zip` (any ZIP, found by
  content) and PNG text chunks (`tEXt`/`zTXt`/`iTXt`/`eXIf`) are scanned. A broken, encrypted or too large one
  (over 50 MB, or over 16 MB per entry / 64 MB in total unpacked) blocks the push; add `!<repo>/<path>` to the
  blocklist to accept that file. Nested archives, JPEG/PDF metadata and old `.doc`/password-protected Office files
  are not read. Files already tracked are not read in full-scan mode, only in pushed commits.
- **You can still push on purpose.** In your own terminal, `git push --no-verify` or a repo-local
  `core.hooksPath` skips the git hook. Layer 1 denies a push with `--no-verify` or with a `core.hooksPath` change
  in the same command (`-c`, `--config-env`, `git config`, `GIT_CONFIG*`), and only when the agent runs it.
- **Some changes skip only the git hook.** A `core.hooksPath` change in an earlier, separate command, `HOME=`,
  `include.path` or a hand edit of `.git/config` is not seen by layer 1; it still scans the working folder on push.
- **The agent hook only reads the command text.** A git alias (`git p`), `wsl git push`, `Start-Process`, `eval`
  or similar indirection is not recognised as a push. `gh repo create --push` is not seen by layer 1, but the
  global pre-push hook still scans it (unless it is skipped as above).
- **Pattern-based.** The rules catch common token formats and the values you list. A bare random secret with no
  known prefix and no key-like name in front of it can get through. gitleaks helps here.
- **gitleaks uses its default rules only.** The pushed repo cannot silence it: its `.gitleaks.toml`, a
  `.gitleaksignore` in the repo or current folder and `gitleaks:allow` comments are ignored. To accept a known
  finding, put a `.gitleaksignore` in the install folder (`%USERPROFILE%\.agent-push-sentry`).
  A `.git/.gitleaksignore` cannot be switched off, so if that file exists the push is denied until you remove it.
- **`cd -`, `popd` and `pushd` without a folder are not tracked.** A `git push` after them in the same command is
  denied; use `git -C <path> push`.
- **A named remote with a different `pushurl` is not told apart.** On `git push <name>`, commits already fetched from
  that remote's `url` are skipped, even if its `pushurl` is another repo that does not have them yet.
- **Linux/macOS: blocklist lines are Python regexes.** There the scanner is `push_scan.py`, which reads each
  blocklist line with Python's `re`. .NET-only syntax (for example `\p{L}`) is not valid there: the scan stops with
  exit 2 and the push is denied until you fix the line. Plain words and simple regexes work the same on all systems.
- **Linux/macOS install is new.** It is tested in CI (Ubuntu and macOS runners) with a throwaway `HOME`; the
  Windows install has been used longer.

## Changes

- **v1.0.2:** Linux and macOS support (`install.sh`, `uninstall.sh`, `push_scan.py`). Text inside ZIP-based files
  (`.docx`, `.xlsx`, `.pptx`, `.zip`) and PNG text chunks in pushed commits is scanned, and so is text after a lone
  carriage return. The Claude Code hook now denies the call if it cannot load, crashes or times out
  (`onFailure: block`). Redirections (`git push 2>&1`) are no longer mistaken for the push target. A push to a URL
  skips commits already on a remote only if it equals that remote's `url`, not its `pushurl`. A
  `.git/.gitleaksignore` stops the push when gitleaks is installed. `cd -` and `pushd` without a folder before a
  push in the same command are denied.
- **v1.0.1:** the agent hook also denies a push when the same command changes `core.hooksPath` through
  `--config-env`, `git config` or `GIT_CONFIG*` variables (before, only `-c` was caught).

## Tests

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File tests\run_tests.ps1
```

On Linux/macOS: `python3 -I tests/test_hook.py` and `sh tests/test_install.sh` (the decision tests in `test_hook.py`
need `pwsh`, preinstalled on GitHub runners). CI runs all of them on Ubuntu, macOS and Windows.

The tests use made-up data, temporary repos and a throwaway profile (temporary `USERPROFILE`, `HOME`,
`GIT_CONFIG_GLOBAL`). Your real settings, global git config and Recycle Bin are not touched. gitleaks is simulated
by a fake script. If the real gitleaks is installed, it is tested as well.

## Contributing and security

- Contribution workflow: [CONTRIBUTING.md](CONTRIBUTING.md) (Türkçe: [CONTRIBUTING.tr.md](CONTRIBUTING.tr.md)).
- Security reports: [SECURITY.md](SECURITY.md) (private vulnerability reporting).

## License

MIT, see [LICENSE](LICENSE).
