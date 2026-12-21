"""claude_hook.py tests (stdlib unittest, fake scanners, no real scan). Run: py -3 -I tests/test_hook.py"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src")
sys.path.insert(0, SRC)
import claude_hook as ph  # noqa: E402

C = os.path.realpath(tempfile.mkdtemp())
SUB = os.path.join(C, "sub")
FAKES = tempfile.mkdtemp()
if not ph.WINDOWS:  # Linux/macOS: the decision tests drive the PowerShell branch with pwsh (preinstalled on GitHub runners)
    ph.WINDOWS, ph.POWERSHELL = True, shutil.which("pwsh") or "pwsh"


def fake_scanner(body):
    y = os.path.join(FAKES, f"s{len(os.listdir(FAKES))}.ps1")
    with open(y, "w", encoding="utf-8") as f:
        f.write("param([string]$Path, [switch]$Quick)\n" + body)
    return y


CLEAN_S = fake_scanner("if (-not $Quick) { exit 2 }; Write-Output \"CLEAN $Path\"; exit 0")
FOUND_S = fake_scanner("Write-Output 'a.txt:2: email (jan***)'; Write-Output 'FINDINGS: 1'; exit 1")
ERROR_S = fake_scanner("[Console]::Error.WriteLine('ERROR: not a git repository'); exit 2")
SLOW_S = fake_scanner("Start-Sleep 30; exit 0")


def paths(command, ps=False, cwd=C):
    return [p for p, _ in ph.pushes(command, ps, cwd)]


def run_hook(stdin):
    p = subprocess.run([sys.executable, "-I", os.path.join(SRC, "claude_hook.py")], input=stdin.encode("utf-8"),
                       capture_output=True)
    return p.returncode, p.stdout.decode("utf-8"), p.stderr.decode("utf-8")


class Parse(unittest.TestCase):
    def test_positive(self):
        cases = {  # command -> expected repo paths
            "git push": [C], "git push origin main": [C], "git -C sub push": [SUB], f'git -C "{SUB}" push -u origin x': [SUB],
            "git -c user.name=x --no-pager push": [C], "git add . && git commit -m x && git push": [C], "cd sub && git push": [SUB],
            "cd sub; git -C .. push": [C], "bash -c 'git push'": [C], 'bash -lc "cd sub && git push"': [SUB],
            "cmd /c git push": [C], 'powershell -Command "git push"': [C], "/usr/bin/git push": [C], "git.exe push": [C],
            'echo "$(git push)"': [C], "sudo git push": [C], "GIT_TRACE=1 git push": [C], "git p\\ush": [C], "g\\it push": [C],
            "git -c alias.p=push p": [C], "x=1 && git push --force": [C], "cd sub && bash -c 'cd ..' && git push": [SUB],
        }
        for k, v in cases.items():
            self.assertEqual(paths(k), v, k)
        self.assertEqual(paths("Set-Location sub; git push", True), [SUB])

    def test_negative(self):
        for k in ["git log", "git status", 'echo "git push"', "echo 'git push later'", 'git commit -m "push scan"',
                  "cat <<'EOF'\ngit push\nEOF", "git push-nothing", "ls push", "npm run push", "grep -rn 'git push' ."]:
            self.assertEqual(paths(k), [], k)
        self.assertEqual(paths("Write-Host 'git push'", True), [])

    def test_unknown_and_unc(self):
        for k in ("git -C $D push", "cd $HOME/x && git push", "git --git-dir=x/.git push", "x=push; git $x",
                  "powershell -enc abc push", "iex $k # push"):
            self.assertEqual(paths(k, k.startswith("iex")), [ph.UNKNOWN], k)
        self.assertEqual(paths("git -C //server/share push"), ["UNC"])

    def test_ambiguous_repo_context(self):
        # popd / Pop-Location return to an untracked directory: the repo is unknown (fail-closed)
        self.assertEqual(paths("pushd sub && popd && git push"), [ph.UNKNOWN])
        self.assertEqual(paths("Push-Location sub; Pop-Location; git push", True), [ph.UNKNOWN])
        # cd - and pushd without a folder depend on the directory history; they were taken as the home folder
        for k in ("cd sub && cd - && git push", "cd -- - && git push", "pushd && git push", "pushd +1 && git push",
                  "pushd -1 && git push", "pushd -n sub && git push"):
            self.assertEqual(paths(k), [ph.UNKNOWN], k)
        self.assertEqual(paths("pushd sub && git push"), [SUB])
        self.assertEqual(paths("cd && git push"), [os.path.expanduser("~")])

    def test_push_target_remote(self):
        cases = {"git push": None, "git push public main": "public", "git push -f -u public": "public",
                 "git push -o ci.skip origin": "origin", "git push --repo=pub": "pub", "git push --repo pub x": "x",
                 "git -c alias.p=push p mirror": "mirror",
                 # redirections are not the target: "2>" as remote excluded nothing and old pushed commits were denied
                 "git push 2>&1 | tail -3": None, "git push >out.txt": None, "git push 2> e.txt pub": "pub",
                 "git push origin main 1>&2": "origin"}
        for k, v in cases.items():
            self.assertEqual(ph.pushes(k, False, C), [(C, v)], k)
            self.assertEqual(ph.pushes(k, True, C), [(C, v)], k)
        repo = os.path.join(C, "AGENT - GELİŞTİRME", "agent-harness")  # exact command from the denied Bash call
        self.assertEqual(ph.pushes(f'git -C "{repo}" push 2>&1 | tail -3', False, C), [(repo, None)])
        self.assertEqual(paths("echo \\>&git push"), [C])  # escaped > : & still separates (push found)
        if os.name == "nt":
            self.assertEqual(ph.resolve("C:/x", "/c/Users/username"), os.path.normpath("c:/Users/username"))
        else:  # /c/x is a real path off Windows
            old = ph.WINDOWS
            try:
                ph.WINDOWS = False
                self.assertEqual(ph.resolve("/x", "/c/Users/username"), "/c/Users/username")
            finally:
                ph.WINDOWS = old


class Decide(unittest.TestCase):
    def decide(self, command, scanner, cwd=C, ps=False):
        ph.SCANNER = scanner
        return ph.check({"tool_name": "PowerShell" if ps else "Bash", "tool_input": {"command": command}, "cwd": cwd})

    def test_clean_and_no_push(self):
        self.assertEqual(self.decide("git push", CLEAN_S), (0, ""))
        self.assertEqual(self.decide("git status", FOUND_S), (0, ""))  # no push: scanner not called
        self.assertEqual(self.decide("ls", ERROR_S), (0, ""))

    def test_remote_passed_to_scanner(self):
        s = os.path.join(FAKES, "remote.ps1")
        with open(s, "w", encoding="utf-8") as f:
            f.write("param([string]$Path, [switch]$Quick, [string]$Remote)\nif ($Remote -eq 'public') { exit 0 }; exit 2")
        self.assertEqual(self.decide("git push public main", s), (0, ""))
        self.assertEqual(self.decide("git push", s)[0], 2)  # no target given: -Remote not passed

    def test_linux_macos_calls_python_scanner(self):
        s, log = os.path.join(FAKES, "scan.py"), os.path.join(FAKES, "argv.json")
        with open(s, "w", encoding="utf-8") as f:
            f.write(f"import json, sys\njson.dump(sys.argv[1:], open({log!r}, 'w'))\nsys.exit(0 if '--remote=public' in sys.argv else 1)\n")
        old = ph.WINDOWS, ph.SCANNER_PY
        try:
            ph.WINDOWS, ph.SCANNER_PY = False, s
            self.assertEqual(self.decide("git push public main", ERROR_S), (0, ""))  # the .ps1 is not used off Windows
            with open(log, encoding="utf-8") as f:
                self.assertEqual(json.load(f), ["--quick", f"--path={C}", "--remote=public"])
            code, m = self.decide("git push", ERROR_S)
            self.assertTrue(code == 2 and "personal data" in m, m)  # scanner exit 1 -> denied
            ph.SCANNER_PY = os.path.join(FAKES, "missing.py")
            self.assertEqual(self.decide("git push public", CLEAN_S)[0], 2)  # scanner file missing: fail-closed
        finally:
            ph.WINDOWS, ph.SCANNER_PY = old

    def test_findings_and_errors_fail_closed(self):
        code, m = self.decide("git -C sub push", FOUND_S)
        self.assertTrue(code == 2 and "personal data" in m and "(jan***)" in m and SUB in m, m)
        code, m = self.decide("git push", ERROR_S)
        self.assertTrue(code == 2 and "failed (code 2" in m and "not a git repository" in m, m)
        code, m = self.decide("cd sub && git push", FOUND_S, ps=True)
        self.assertTrue(code == 2 and SUB in m, m)
        self.assertEqual(self.decide("git push", os.path.join(FAKES, "missing.ps1"))[0], 2)  # no scanner: fail-closed
        for k in ("git -C $D push", "git push", "git -C //s/p push"):
            code, m = self.decide(k, CLEAN_S, cwd=None if k == "git push" else C)
            self.assertTrue(code == 2 and ("determine" in m or "UNC" in m), (k, m))
        for k, ps in (("GIT_DIR=x/.git git push", False), ("$env:GIT_DIR='x'; git push", True),
                      ("export GIT_WORK_TREE=x && git push", False), ("pushd sub && popd && git push", False)):
            code, m = self.decide(k, CLEAN_S, ps=ps)
            self.assertTrue(code == 2 and ("unclear" in m or "determine" in m), (k, m))
        code, m = self.decide("echo x && " + "a" * 600_000 + " git push", CLEAN_S)
        self.assertTrue(code == 2 and "too long" in m)

    def test_no_verify_denied_before_repo_resolution(self):
        # split variable names dodge the GIT_DIR check; --no-verify must still be denied with a clean scanner
        for k, ps in (("a=GIT_; export ${a}DIR=/tmp/x; git push --no-verify", False), ("git push --no-veri origin", False),
                      ("env ${a}DIR=x git push origin --no-verify", False), ("bash -c 'git push --no-verify'", False),
                      ("Set-Item ('env:GIT_'+'DIR') x; git push --no-verify", True), ("git -c alias.p=push p --no-verify", False),
                      ("git -c core.hooksPath=/dev/null -C sub push", False)):
            code, m = self.decide(k, CLEAN_S, ps=ps)
            self.assertTrue(code == 2 and "--no-verify" in m, (k, m))
        self.assertEqual(self.decide("git push -n origin", CLEAN_S), (0, ""))  # -n is --dry-run, not --no-verify
        self.assertEqual(self.decide("git commit --no-verify -m x && git push", CLEAN_S), (0, ""))

    def test_hookspath_change_with_push_denied(self):
        # every way to set core.hooksPath (keys ignore case) next to a push skips the git hook: deny like -c
        for k, ps in (("git --config-env=core.hooksPath=V push", False), ("git --config-env CORE.HOOKSPATH=V push", False),
                      ("GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.hooksPath GIT_CONFIG_VALUE_0=/x git push", False),
                      ("export GIT_CONFIG_PARAMETERS=\"'core.hooksPath=/x'\" && git push", False),
                      ("$env:GIT_CONFIG_COUNT=1; $env:GIT_CONFIG_KEY_0='core.hookspath'; git push", True),
                      ("env GIT_CONFIG_GLOBAL=/dev/null git push", False), ("git config core.hooksPath /x && git push", False),
                      ("git config --local core.HooksPath /x; git push", False), ("git config --global core.hookspath x && git push", False),
                      ("git -C sub config --worktree core.hooksPath x && git -C sub push", False),
                      ("bash -c 'git config core.hooksPath x' && git push", False)):
            code, m = self.decide(k, CLEAN_S, ps=ps)
            self.assertTrue(code == 2 and "core.hooksPath" in m, (k, m))
        for k in ("git config core.hooksPath /x", "GIT_CONFIG_COUNT=1 git log",  # no push: not this hook's job
                  'git commit -m "fix GIT_CONFIG_COUNT and git config core.hooksPath, --config-env" && git push',
                  "git config user.name x && git push"):
            self.assertEqual(self.decide(k, CLEAN_S), (0, ""), k)

    def test_timeout_and_budget(self):
        old = ph.BUDGET
        try:
            ph.BUDGET = 2
            code, m = self.decide("git push", SLOW_S)
            self.assertTrue(code == 2 and "did not finish" in m, m)
            ph.BUDGET = 3  # two pushes exceed the total budget: fail-closed
            code, m = self.decide("cd sub && git push && cd .. && git push", fake_scanner("Start-Sleep 2; exit 0"))
            self.assertTrue(code == 2 and ("budget" in m or "did not finish" in m), m)
        finally:
            ph.BUDGET = old


class Main(unittest.TestCase):
    def test_broken_input_fail_closed(self):
        for bad in ("broken json", "[1]", json.dumps({"tool_input": {"command": ["git", "push"]}})):
            code, _, err = run_hook(bad)
            self.assertTrue(code == 2 and "Could not read" in err, (bad, code))
        self.assertEqual(run_hook(json.dumps({"tool_name": "Bash", "tool_input": {"command": "git status"}}))[0], 0)

    def test_load_error_fail_closed(self):
        d = tempfile.mkdtemp()  # hook copy without shell_lex.py next to it: import fails -> exit 2, not 1
        shutil.copy(os.path.join(SRC, "claude_hook.py"), d)
        p = subprocess.run([sys.executable, "-I", os.path.join(d, "claude_hook.py")], input=b"{}", capture_output=True)
        self.assertEqual(p.returncode, 2, p.stderr)
        self.assertIn(b"could not load", p.stderr)

    def test_no_env_escape_hatch(self):
        with open(os.path.join(SRC, "claude_hook.py"), encoding="utf-8") as f:
            self.assertNotIn("environ", f.read())


class Settings(unittest.TestCase):
    def test_add_writes_and_upgrades_on_failure(self):
        import claude_settings as cs
        d = tempfile.mkdtemp()
        path, bak = os.path.join(d, "settings.json"), os.path.join(d, "s.bak")
        cmd = "py -3 -I C:/Users/username/.agent-push-sentry/claude_hook.py"
        self.assertEqual(cs.add(path, cmd, bak), "added")
        self.assertEqual(cs.load(path)[0]["hooks"]["PreToolUse"][0]["hooks"][0]["onFailure"], "block")
        self.assertEqual(cs.add(path, cmd, bak), "unchanged")
        old = {"x": 1, "hooks": {"PreToolUse": [{"matcher": "Bash|PowerShell",
                                                 "hooks": [{"type": "command", "command": cmd, "timeout": 60}]}]}}
        with open(path, "w", encoding="utf-8") as f:
            json.dump(old, f)
        self.assertEqual(cs.add(path, cmd, bak), "updated")  # older install without onFailure gets it, not a 2nd entry
        new = cs.load(path)[0]
        self.assertEqual(len(new["hooks"]["PreToolUse"]), 1)
        self.assertEqual(new["hooks"]["PreToolUse"][0]["hooks"][0], {"type": "command", "command": cmd, "timeout": 60, "onFailure": "block"})
        self.assertEqual(cs.load(bak)[0], old)
        self.assertEqual(cs.add(path, cmd, bak), "unchanged")


if __name__ == "__main__":
    unittest.main()
