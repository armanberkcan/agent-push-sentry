"""Claude Code PreToolUse hook (Bash|PowerShell): every `git push` must pass a personal data scan (push_scan.ps1 -Quick;
Linux/macOS: push_scan.py --quick).

Detection uses shell_lex.lex: quoted text/heredoc is data; &&/;/| chains, git global options (-C, -c), $(...),
bash/sh -c, cmd /c, powershell -Command and iex are followed. Repo path: git -C > cd/Set-Location/pushd in the chain >
cwd from the hook input. Scanner exit: 0 allow; 1 deny (masked findings); 2/timeout/unknown path/UNC/--git-dir -> FAIL-CLOSED (exit 2).
Ambiguous repo context is unknown too: GIT_DIR/GIT_WORK_TREE/GIT_COMMON_DIR anywhere in the command, popd/Pop-Location, cd -, pushd without a folder.
The push target (`git push <remote>`/--repo) goes to the scanner as -Remote, so only commits already on THAT remote are skipped.
No escape hatch (no env var or flag to skip, on purpose). The real gate is the global git pre-push hook
(src/git-hooks/pre-push); this hook is an extra layer against hook bypasses: `--no-verify`, or core.hooksPath changed in the
same command (-c, --config-env, git config, GIT_CONFIG* variables). A change made in an earlier, separate command is not seen.
The hook never runs git itself; the scanner calls git with hardened -c options.
shortcut: a .gitconfig alias (git p), Start-Process or wsl push is not detected; add those callers if needed.
"""
import sys

try:  # a missing/broken module must deny (exit 2), not exit 1 and let the call through
    import json
    import os
    import re
    import subprocess
    import time

    HERE = os.path.dirname(os.path.abspath(__file__))
    sys.path.insert(0, HERE)  # -I does not put the script folder on sys.path
    from shell_lex import GIT_VALUED, PS_VALUED, UNIX_SHELLS, WRAPPERS, lex
except BaseException as e:
    print(f"agent-push-sentry hook could not load ({type(e).__name__}); command denied. Reinstall it.", file=sys.stderr)
    sys.exit(2)

POWERSHELL = "C:/Windows/System32/WindowsPowerShell/v1.0/powershell.exe"
SCANNER = os.path.join(HERE, "push_scan.ps1")
SCANNER_PY = os.path.join(HERE, "push_scan.py")  # Linux/macOS twin, same rules (patterns.json)
WINDOWS = os.name == "nt"
BUDGET = 50  # s; total budget for ALL scans in a chain; the settings.json hook timeout (60) must be larger
MAX_LEN = 500_000  # characters; longer commands are denied without parsing
CD = {"cd", "chdir", "pushd", "set-location", "sl", "push-location"}
PUSHD = {"pushd", "push-location"}
POPD = {"popd", "pop-location"}
PUSH_VALUED = {"-o", "--push-option", "--receive-pack", "--exec", "--repo"}
GIT_ENV = re.compile(r"(?i)\bGIT_(DIR|WORK_TREE|COMMON_DIR)\b")  # set inline, export, $env:, set ...: the scanner would see another repo
UNKNOWN = object()
NOPATH = (UNKNOWN, None)
NOVERIFY = "NOVERIFY"
HOOKSPATH = "HOOKSPATH"  # the command changes git config (hooksPath) for a push in the same command
GIT_CFG_ENV = re.compile(r"(?i)\bGIT_CONFIG\w*")  # GIT_CONFIG_COUNT/KEY_n/PARAMETERS/GLOBAL...: can set core.hooksPath


def resolve(cwd, p):
    """Make a path absolute relative to cwd; UNKNOWN if it cannot be resolved, 'UNC' for network paths."""
    if cwd is UNKNOWN or cwd == "UNC":
        return cwd
    p = os.path.expanduser(p.strip().replace("\\", "/"))
    if p.startswith("//"):
        return "UNC"
    if re.search(r"[$%`*?]", p) or p == "-":
        return UNKNOWN  # variable/wildcard/previous dir: cannot be resolved safely
    m = WINDOWS and re.match(r"^/([a-zA-Z])(/|$)", p)  # Git Bash /c/x (on Linux/macOS /c/x is a real path)
    if m:
        p = f"{m.group(1)}:/{p[3:]}"
    return os.path.normpath(os.path.join(cwd, p))


def unescaped(w):
    return re.sub(r"[\\^]", "", w).lower()


def push_remote(rest):
    """Target of `git push <rest>`: first positional, else --repo; None = git's default push remote."""
    repo, k = None, 0
    while k < len(rest):
        a = rest[k]
        m = re.match(r"(\d+|[&*])?(>>?|<)", a)  # redirection (2>&1, >out, 2> file) is not the push target
        if m:
            k += 1 if a[m.end():] else 2
            continue
        if not a.startswith("-"):
            return a
        if a.startswith("--repo="):
            repo = a[7:]
        elif a == "--repo" and k + 1 < len(rest):
            repo = rest[k + 1]
        k += 2 if a in PUSH_VALUED else 1
    return repo


def pushes(command, ps, cwd, depth=0):
    """(repo path: str / UNKNOWN / 'UNC', target remote or None) for every real git push in the command."""
    if depth > 4:
        return [NOPATH]
    commands, _, inner = lex(command, ps)
    found = [y for x in inner for y in pushes(x, ps, cwd, depth + 1)]
    for _, t in commands:
        cwd, hits = command_push(t, ps, cwd, depth)
        found += hits + ([(HOOKSPATH, None)] if sets_config(t) else [])
    return found


def unwrap(t):
    """Command words without leading wrappers (sudo, env ...) and VAR=value assignments."""
    wrapped = False
    while t and (t[0].lower() in WRAPPERS or re.match(r"^[A-Za-z_]\w*=", t[0]) or wrapped and (t[0].startswith("-") or "=" in t[0])):
        wrapped = True
        t = t[1:]
    return t


def head_of(w):
    if unescaped(w) in ("git", "git.exe"):
        return "git"  # g\it, g^it: lex does not resolve unquoted \ and ^ escapes
    return os.path.basename(w.replace("\\", "/")).lower().removesuffix(".exe")


def sets_config(t):
    """True if the command sets a GIT_CONFIG* variable or runs `git config ... core.hooksPath` (git keys ignore case).
    Inside a git command only its leading assignments count, so a commit message naming these is not a match."""
    rest = unwrap(t)
    if not rest or head_of(rest[0]) != "git":
        return any(GIT_CFG_ENV.search(a) for a in t)  # export/set/$env:/Set-Item...; fail-closed on any mention
    args = [unescaped(a) for a in rest[1:]]
    return any(GIT_CFG_ENV.search(a) for a in t[:len(t) - len(rest)]) or (
        "config" in args and any(a.startswith("core.hookspath") for a in args))


def command_push(t, ps, cwd, depth):
    t = unwrap(t)
    if not t:
        return cwd, []
    head = head_of(t[0])
    arg = t[1:]
    low = [a.lower() for a in arg]
    inner = None  # (text, ps) of a wrapped command
    if head in POPD:
        return UNKNOWN, []  # the directory it returns to is not tracked
    if head in CD:
        target = [a for a in arg if not a.startswith("-")]
        if "-" in arg or head in PUSHD and (not target or target[0].startswith("+") or "-n" in arg):
            return UNKNOWN, []  # cd -, pushd, pushd +N/-N/-n: depends on the directory history, which is not tracked
        return (resolve(cwd, target[0]) if target else os.path.expanduser("~")), []
    if head in ("iex", "invoke-expression"):
        text = " ".join(arg)
        if not text or text.startswith("$"):
            return cwd, ([NOPATH] if "push" in text.lower() else [])
        inner = (text, True)
    elif head == "cmd":
        k = next((k for k, a in enumerate(low) if a in ("/c", "/k", "//c", "//k")), None)
        inner = (" ".join(arg[k + 1:]), False) if k is not None else None
    elif head in ("powershell", "pwsh"):
        k = 0
        while k < len(low):
            a = low[k]
            if a == "-ec" or len(a) >= 2 and "encodedcommand".startswith(a[1:]):
                return cwd, [NOPATH]  # encoded command cannot be inspected
            if a in ("-file", "-f"):
                break
            if len(a) >= 2 and a.startswith("-") and "command".startswith(a[1:]):
                inner = (" ".join(arg[k + 1:]), True)
                break
            if not a.startswith("-"):
                inner = (" ".join(arg[k:]), True)
                break
            k += 2 if a in PS_VALUED else 1
    elif head in UNIX_SHELLS:
        k = next((k for k, a in enumerate(low) if re.fullmatch(r"-[a-z]*c[a-z]*", a)), None)
        inner = (arg[k + 1], False) if k is not None and k + 1 < len(arg) else None
    elif head == "git":
        path, alias, bypass = cwd, False, False
        k = 0
        while k < len(arg) and arg[k].startswith("-"):
            a = arg[k]
            if a == "-C" and k + 1 < len(arg):
                path = resolve(path, arg[k + 1])
            elif low[k] == "-c" and k + 1 < len(arg) and re.match(r"(?i)alias\.[^=]*=.*\bpush\b", arg[k + 1]):
                alias = True
            elif low[k] in ("-c", "--config-env") and k + 1 < len(arg) and unescaped(arg[k + 1]).startswith("core.hookspath") \
                    or unescaped(a).startswith("--config-env=core.hookspath"):
                bypass = True  # replaces the global pre-push hook, same bypass as --no-verify
            elif re.match(r"--(git-dir|work-tree)", low[k]):
                path = UNKNOWN  # repo is elsewhere: cannot be passed to the scanner safely
            k += 2 if low[k] in GIT_VALUED or a == "-C" else 1
        if k < len(arg) and re.search(r"[$%`]", arg[k]):
            return cwd, [NOPATH]  # git $x: subcommand unknown (x could be push)
        if k < len(arg) and (unescaped(arg[k]) == "push" or alias):
            if bypass or any(len(a) >= 7 and "--no-verify".startswith(unescaped(a)) for a in arg[k + 1:]):
                return cwd, [(NOVERIFY, None)]  # git accepts unambiguous prefixes (--no-veri); push has no short form
            return cwd, [(path, push_remote(arg[k + 1:]))]
        return cwd, []
    if inner:  # the wrapped command runs in its own shell: a cd inside does not leak out
        return cwd, pushes(inner[0], inner[1], cwd, depth + 1)
    return cwd, []


def scan(path, remote=None, left=None):
    """(allowed, message). Scanner exit 0 -> allow; anything else -> deny."""
    left = BUDGET if left is None else left
    if left <= 0:
        return False, f"Push scan exceeded the total {BUDGET} s budget ({path}); push denied. Run the scan by hand."
    try:
        if WINDOWS:
            cmd = [POWERSHELL, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", SCANNER,
                   "-Quick", "-Path", path] + (["-Remote", remote] if remote else [])
        else:  # same interpreter as this hook: no PATH lookup; --x=value so a value starting with '-' stays a value
            cmd = [sys.executable, "-I", SCANNER_PY, "--quick", f"--path={path}"] + ([f"--remote={remote}"] if remote else [])
        p = subprocess.run(cmd, capture_output=True, timeout=left)
    except subprocess.TimeoutExpired:
        return False, f"Push scan did not finish in {BUDGET} s ({path}); push denied. Run the scan by hand."
    except OSError as e:
        return False, f"Push scan could not start ({type(e).__name__}); push denied."
    out = p.stdout.decode("utf-8", "replace").strip()
    err = p.stderr.decode("utf-8", "replace").strip()
    if p.returncode == 0:
        return True, ""
    if p.returncode == 1:
        return False, f"Push denied: personal data/secret found ({path}). Fix it or clean the history:\n{out[-3000:]}"
    return False, f"Push scan failed (code {p.returncode}, {path}); push denied:\n{(err or out)[-1500:]}"


def check(data):
    """(exit code, message)."""
    command = (data.get("tool_input") or {}).get("command") or ""
    if not isinstance(command, str):
        raise TypeError(command)
    plain = re.sub(r"[\"'`\\^]", "", command).lower()  # p''ush, pu`sh, p^ush must not skip the fast path
    if "push" not in plain and "git" not in plain:
        return 0, ""  # fast path: commands without git/push are not parsed
    if len(command) > MAX_LEN:
        return 2, f"Command too long ({len(command)} characters), git push could not be checked; denied."
    cwd = data.get("cwd") or UNKNOWN
    cwd = resolve(os.getcwd(), cwd) if isinstance(cwd, str) else UNKNOWN
    try:
        hits = pushes(command, data.get("tool_name") == "PowerShell", cwd)
    except Exception as e:  # command mentions push and could not be parsed: fail-closed
        return 2, f"git push check parse error ({type(e).__name__}); denied."
    marks = {path for path, _ in hits if isinstance(path, str)}
    hits = [h for h in hits if h[0] != HOOKSPATH]
    if NOVERIFY in marks or HOOKSPATH in marks and hits:  # before repo/env resolution: split variables cannot redirect it
        return 2, ("git push with --no-verify, a core.hooksPath change (-c, --config-env, git config) or GIT_CONFIG* "
                   "variables skips the pre-push scan; denied. Push without it, as a separate command.")
    if hits and GIT_ENV.search(command):
        return 2, "git push with GIT_DIR/GIT_WORK_TREE/GIT_COMMON_DIR in the command: the repo being pushed is unclear; denied. Use a plain `git -C <path> push`."
    deadline = time.monotonic() + BUDGET  # total budget: several pushes must not exceed the hook timeout and fail open
    for path, remote in dict.fromkeys(hits):
        if path is UNKNOWN:
            return 2, "Could not determine the repo path for git push (variable/--git-dir/cd -/pushd/popd/encoded command); push denied. Use a plain `git -C <path> push`."
        if path == "UNC":
            return 2, "Push to a repo on a UNC network path is not checked; denied."
        allowed, message = scan(path, remote, deadline - time.monotonic())
        if not allowed:
            return 2, message
    return 0, ""


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
    try:
        data = json.loads(sys.stdin.buffer.read().decode("utf-8"))
        code, message = check(data)
    except Exception:
        code, message = 2, "Could not read hook input (broken/truncated JSON); git push was not checked, denied."
    if message:
        print(message, file=sys.stderr)
    sys.exit(code)


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except BaseException as e:  # any unexpected error denies; exit 1 would let the call through
        print(f"agent-push-sentry hook error ({type(e).__name__}); command denied.", file=sys.stderr)
        sys.exit(2)
