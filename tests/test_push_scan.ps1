# push_scan.ps1 tests. Run: powershell -NoProfile -ExecutionPolicy Bypass -File tests\test_push_scan.ps1 [-Script <push_scan.ps1>] [-Python]
# -Python: every case runs against push_scan.py (the Linux/macOS scanner) AND push_scan.ps1; exit code and output must match.
# All values are made up and assembled from pieces (so this file does not flag itself when scanned).
param([string]$Script = (Join-Path $PSScriptRoot '..\src\push_scan.ps1'), [switch]$Python)
$ErrorActionPreference = 'Stop'
$t = Join-Path $env:TEMP ("aps_test_" + [guid]::NewGuid())
$d = Join-Path $t 'repo'; $remote = Join-Path $t 'remote.git'; $list = Join-Path $t 'list.txt'
New-Item -ItemType Directory $d | Out-Null
# Under EAP=Stop, PS 5.1 turns git stderr warnings (LF/CRLF) from 2>&1 into errors; every git call goes through here with Continue
function GitS { $ErrorActionPreference = 'Continue'; & git @args 2>&1 | Out-Null; if ($LASTEXITCODE) { throw "git $args" } }
function G { GitS -C $d @args }
# Scan with PowerShell-style arguments; returns @(exit code, stdout+stderr). $In goes to stdin (pre-push lines).
$equal = 0
# the py launcher stops working once USERPROFILE is faked (section 7): resolve the interpreter once, up front
$pyExe = if ($Python) { (& py -3 -I -c 'import sys; print(sys.executable)').Trim() }
function Scan-As([bool]$py, [string[]]$a, [string]$In) {
    $ErrorActionPreference = 'Continue'
    if ($py) {
        $map = @{ '-Path' = '--path='; '-List' = '--list='; '-Remote' = '--remote='; '-PrePush' = '--pre-push='; '-GitleaksTimeout' = '--gitleaks-timeout=' }
        $pa = @(); for ($i = 0; $i -lt $a.Count; $i++) { if ($a[$i] -eq '-Quick') { $pa += '--quick' } else { $pa += $map[$a[$i]] + $a[$i + 1]; $i++ } }
        $o = $In | & $pyExe -I (Join-Path (Split-Path $Script) 'push_scan.py') @pa 2>&1 | Out-String
    } else { $o = $In | & powershell -NoProfile -ExecutionPolicy Bypass -File $Script @a 2>&1 | Out-String }
    @($LASTEXITCODE, $o)
}
function Scan([string[]]$a, [string]$In = $null) {
    $r = Scan-As ([bool]$Python) $a $In
    if ($Python) {  # equivalence: same decision; on 0/1 the same report (exception texts of unreadable files may differ)
        $q = Scan-As $false $a $In
        $n = { param($x) ($x -replace '(unreadable (ZIP|PNG), not scanned) \(.*\)', '$1').Trim() }
        if ($r[0] -ne $q[0] -or ($r[0] -ne 2 -and (& $n $r[1]) -cne (& $n $q[1]))) { throw "python/powershell differ ($($a -join ' ')):`n--- py ($($r[0])):`n$($r[1])--- ps ($($q[0])):`n$($q[1])" }
        $script:equal++
    }
    $r
}
function Run([string]$l = $list, [string]$y = $d, [switch]$Quick, [string]$Remote) { Scan (@('-Path', $y, '-List', $l) + @(if ($Quick) { '-Quick' }) + @(if ($Remote) { '-Remote', $Remote })) }
function Put([string]$name, [string]$content) { [System.IO.File]::WriteAllText((Join-Path $d $name), $content) }

$word = 'zebra' + 'quill'
# gitleaks is optional: earlier cases run without it (deterministic); section 8 uses a fake one and, if installed, the real one
$realGitleaks = Get-Command gitleaks -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
$oldPath = $env:PATH
$env:PATH = ($env:PATH -split ';' | Where-Object { $_ -and -not (Test-Path -Path (Join-Path $_ 'gitleaks.*')) }) -join ';'
# Local name rules are read from env at run time: made-up values for the whole test (child processes inherit them)
$oldUser, $oldHost, $oldHome = $env:USERNAME, $env:COMPUTERNAME, $env:USERPROFILE
$env:USERNAME = 'usr' + 'fake7'; $env:COMPUTERNAME = 'HOST' + 'FAKE9'
Set-Content $list "# comment`n`n$word" -Encoding UTF8
G init -q -b main; G config user.name 'Test'; G config user.email ('1+test@users.' + 'noreply.github.com')
G config commit.gpgsign false

try {
    # 0) a blocklist.txt copied into this repo (root or subfolder) is kept out by .gitignore
    $repoRoot = Split-Path (Split-Path $Script)
    foreach ($b in 'blocklist.txt', 'src/blocklist.txt') { GitS -C $repoRoot check-ignore -q --no-index $b }

    # 1) missing blocklist: exit 2
    if ((Run (Join-Path $t 'none.txt'))[0] -ne 2) { throw 'missing blocklist did not exit 2' }

    # 2) clean: allowed email, placeholder path, short password sample -> CLEAN, exit 0
    Put 'clean.md' ("Path: C:\Users\<name>\Desktop`nAuthor: noreply" + '@anthropic.com' + "`nremote git" + '@github.com:x/y.git' + "`npassword = change-me")
    G add -A; G commit -q -m 'first'
    $r = Run; if ($r[0] -ne 0 -or $r[1] -notmatch 'CLEAN') { throw "clean repo: $($r[1])" }
    # same on a UTF-8 (65001) console, as on GitHub's Windows runner: the cat-file stdin must not start with a BOM
    $ie = [Console]::InputEncoding
    try { [Console]::InputEncoding = [System.Text.Encoding]::UTF8; $r = Run } finally { [Console]::InputEncoding = $ie }
    if ($r[0] -ne 0 -or $r[1] -notmatch 'CLEAN') { throw "clean repo, UTF-8 console: $($r[1])" }

    # 3) dirty tracked file: every pattern found, value masked, exit 1
    $dirty = [ordered]@{
        'email'            = 'jane.doe' + '@fake-corp.example.co'
        'user home path'   = 'C:' + '\Users\' + 'fakePerson\Desktop'
        'GitHub token'     = 'gh' + 'p_' + ('A1b2' * 9)
        'AWS key'          = 'AK' + 'IA' + 'FAKEKEY012345678'
        'sk- API key'      = 'sk' + '-' + ('x9' * 12)
        'blocklist line'   = "Hello $word"
        'user home path '  = 'C:' + '/Users/' + 'fakePerson/x'
        'user home path  ' = '"C:' + '\\Users\\' + 'fakePerson\\x"'
        'local user name'  = 'owner: ' + $env:USERNAME
        'machine name'     = 'host=' + $env:COMPUTERNAME.ToLower()
    }
    foreach ($k in $dirty.Keys) {
        Put 'dirty.txt' "title`n$($dirty[$k])"; G add -A
        $r = Run
        if ($r[0] -ne 1 -or $r[1] -notmatch [regex]::Escape("dirty.txt:2: $($k.Trim())")) { throw "$k not found: $($r[1])" }
        if ($r[1].Contains($dirty[$k].Substring(4))) { throw "$k not masked" }
        G rm -q -f dirty.txt
    }

    # 4) commit range: pushed message not scanned, unpushed message scanned
    G commit -q --allow-empty -m "old $word"
    GitS init -q --bare $remote; G remote add origin $remote; G push -q -u origin HEAD
    $r = Run; if ($r[0] -ne 0) { throw "pushed history was scanned: $($r[1])" }
    G commit -q --allow-empty -m "new $word"
    $r = Run; if ($r[0] -ne 1 -or $r[1] -notmatch '\(message\): blocklist') { throw "unpushed message not found: $($r[1])" }
    # 4b) -Quick: pushed dirty tracked file skipped; unpushed commit diff and other local branch scanned
    $r = Run -Quick; if ($r[0] -ne 1 -or $r[1] -notmatch '\(message\): blocklist') { throw "quick: unpushed message not found: $($r[1])" }
    G reset -q --hard HEAD~1
    Put 'tracked.txt' $word; G add -A; G commit -q -m 'tracked'; G push -q
    $r = Run -Quick; if ($r[0] -ne 0 -or $r[1] -notmatch 'CLEAN') { throw "quick: pushed file was scanned: $($r[1])" }
    if ((Run)[0] -ne 1) { throw 'full mode did not scan tracked file' }
    G checkout -q -b side; Put 'side.txt' ('home: C:' + '\Users\' + 'fakePerson'); G add -A; G commit -q -m 'side'; G checkout -q -
    $r = Run -Quick; if ($r[0] -ne 1 -or $r[1] -notmatch 'side\.txt:1: user home path') { throw "quick: other local branch not scanned: $($r[1])" }
    G branch -q -D side; G rm -q tracked.txt; G commit -q -m 'drop tracked'; G push -q
    # 4b2) -Quick excludes only the target remote: a commit already on another remote is still scanned
    $priv = Join-Path $t 'priv.git'; GitS init -q --bare $priv; G remote add priv $priv
    G commit -q --allow-empty -m "priv $word"; G push -q priv HEAD:main
    $nowhere = Join-Path $t 'nowhere.git'  # URL/path of no configured remote: no tracking refs, full history
    foreach ($x in '', 'origin', $nowhere) {
        $r = Run -Quick -Remote $x; if ($r[0] -ne 1 -or $r[1] -notmatch '\(message\): blocklist') { throw "quick target '$x': commit on another remote skipped: $($r[1])" }
    }
    # the remote's own URL/path counts as that remote: history already there is not scanned again
    foreach ($x in 'priv', $priv) {
        $r = Run -Quick -Remote $x; if ($r[0] -ne 0) { throw "quick target '$x': commit already there was scanned: $($r[1])" }
    }
    # -PrePush (git gives the URL as <remote> when the push target is not a remote name), new branch: same rule
    $sha = (& git -C $d rev-parse HEAD)
    foreach ($x in @(@('priv', 0), @($priv, 0), @('origin', 1), @($nowhere, 1))) {
        $rc, $o = Scan @('-Path', $d, '-List', $list, '-PrePush', $x[0]) "refs/heads/new $sha refs/heads/new $('0' * 40)"
        if ($rc -ne $x[1]) { throw "pre-push target '$($x[0])': expected $($x[1]), got $rc ($o)" }
    }
    # URL equal to a remote's pushurl only: its tracking refs come from another (private) url, so history is scanned
    $pub = Join-Path $t 'pub.git'; G config remote.priv.pushurl $pub
    $r = Run -Quick -Remote $pub; if ($r[0] -ne 1) { throw "quick pushurl target: private-only commit skipped: $($r[1])" }
    $rc, $o = Scan @('-Path', $d, '-List', $list, '-PrePush', $pub) "refs/heads/new $sha refs/heads/new $('0' * 40)"
    if ($rc -ne 1) { throw "pre-push pushurl target: private-only commit skipped: $o" }
    G reset -q --hard HEAD~1; G remote remove priv

    # 4c) a message line equal to the old fixed end marker must not hide the rest of the message
    G commit -q --allow-empty -m "subject`n`n@@@SON`n$word"
    $r = Run -Quick; if ($r[0] -ne 1 -or $r[1] -notmatch '\(message\): blocklist') { throw "marker in message hid content: $($r[1])" }
    G reset -q --hard HEAD~1
    # 4d) an added line starting with '++ ' is content, not a file header
    Put 'plus.txt' "a`n++ $word"; G add -A; G commit -q -m 'plus'
    $r = Run -Quick; if ($r[0] -ne 1 -or $r[1] -notmatch 'plus\.txt:2: blocklist') { throw "'++ ' line not scanned: $($r[1])" }
    G reset -q --hard HEAD~1
    # 4d2) text after a lone CR on an added line is still scanned (git output is split on LF only)
    Put 'cr.txt' ("a`nline1`r" + 'john.doe' + '@fake-corp.example.co' + "`n"); G add -A; G commit -q -m 'cr'
    $r = Run -Quick; if ($r[0] -ne 1 -or $r[1] -notmatch 'cr\.txt:2: email') { throw "text after CR not scanned: $($r[1])" }
    G reset -q --hard HEAD~1
    # 4d3) email rule stays linear on a 40K-character line (no '@' / many short domain labels), in .NET and Python
    $emailRe = [string](([IO.File]::ReadAllText((Join-Path (Split-Path $Script) 'patterns.json')) | ConvertFrom-Json).rules | Where-Object name -eq 'email').re
    foreach ($s in ('a' * 40000), ('a@' + ('b.' * 20000))) {
        $sw = [Diagnostics.Stopwatch]::StartNew(); [void][regex]::new($emailRe).Matches($s).Count
        if ($sw.Elapsed.TotalSeconds -gt 1) { throw "email regex slow in .NET: $($sw.Elapsed.TotalSeconds) s" }
    }
    if ($Python) {  # single quotes in the -c code: PS 5.1 drops double quotes from native arguments
        $o = & $pyExe -I -c 'import re, sys, time; r = re.compile(sys.argv[1]); t = time.time(); [r.findall(s) for s in (''a'' * 40000, ''a@'' + ''b.'' * 20000)]; print(round(time.time() - t, 2))' $emailRe
        if ($LASTEXITCODE -or [double]$o -gt 1) { throw "email regex slow in Python: $o s" }
    }
    # 4e) full mode: an upstream named like an option must not become a git log option (--output would swallow the log)
    $evil = '--output=pwn'
    G config "remote.$evil.url" $remote; G config "remote.$evil.fetch" "+refs/heads/*:refs/remotes/$evil/*"
    G update-ref "refs/remotes/$evil/main" HEAD
    G config branch.main.remote $evil; G config branch.main.merge refs/heads/main
    New-Item -ItemType Directory (Join-Path $d 'pwn') | Out-Null
    G commit -q --allow-empty -m "evil $word"
    $r = Run; $leak = Test-Path -LiteralPath (Join-Path $d 'pwn\main..HEAD')
    if ($leak -or $r[0] -ne 1 -or $r[1] -notmatch '\(message\): blocklist') { throw "option-like upstream (file written: $leak): $($r[1])" }
    G reset -q --hard HEAD~1; G config branch.main.remote origin; G update-ref -d "refs/remotes/$evil/main"
    Remove-Item -LiteralPath (Join-Path $d 'pwn') -Recurse -Force

    # 5) non-noreply author email found; commit diff reported with line number
    G config user.email ('test' + '@fake-corp.example.co')
    Put 'temp.txt' "a`n$word"; G add -A; G commit -q -m 'add'
    G rm -q temp.txt; G commit -q -m 'remove'
    $r = Run
    if ($r[0] -ne 1 -or $r[1] -notmatch '\(author\): email' -or $r[1] -notmatch 'temp\.txt:2: blocklist') { throw "author/diff not found: $($r[1])" }

    # 6) exception (!repo/path): blocklist matches muted in that file, token still found; same path in another repo is a finding
    $list2 = Join-Path $t 'list2.txt'; Set-Content $list2 "$word`n!repo/LICENSE`n!other-repo/LICENSE" -Encoding UTF8
    $ic = "$word`n" + 'gh' + 'p_' + ('C3d4' * 9)
    Put 'LICENSE' $ic; G add -A; G commit -q -m 'license'
    $r = Run $list2
    if ($r[1] -match 'LICENSE:\d+: blocklist' -or $r[1] -notmatch 'LICENSE:2: GitHub token') { throw "exception wrong: $($r[1])" }
    $d2 = Join-Path $t 'other'; New-Item -ItemType Directory $d2 | Out-Null
    GitS -C $d2 init -q; [System.IO.File]::WriteAllText((Join-Path $d2 'LICENSE'), $ic); GitS -C $d2 add -A
    $r = Run $list2 $d2
    if ($r[0] -ne 1 -or $r[1] -notmatch 'LICENSE:1: blocklist') { throw "exception applied in another repo: $($r[1])" }

    # 7) git-hooks/pre-push end to end: default blocklist under USERPROFILE, scan before the repo's own pre-push hook
    $env:USERPROFILE = Join-Path $t 'home'
    New-Item -ItemType Directory (Join-Path $env:USERPROFILE '.agent-push-sentry') | Out-Null
    Set-Content (Join-Path $env:USERPROFILE '.agent-push-sentry\blocklist.txt') $word -Encoding UTF8
    $hooks = (Resolve-Path (Join-Path (Split-Path $Script) 'git-hooks')).Path -replace '\\', '/'
    $d3 = Join-Path $t 'e2e'; $r3 = Join-Path $t 'e2e.git'; $mark = Join-Path $t 'local-hook-ran'
    GitS init -q --bare $r3; GitS init -q $d3; GitS -C $d3 config user.name 'Test'; GitS -C $d3 config user.email ('1+test@users.' + 'noreply.github.com')
    GitS -C $d3 config commit.gpgsign false; GitS -C $d3 remote add origin $r3
    [System.IO.File]::WriteAllText((Join-Path $d3 '.git\hooks\pre-push'), "#!/bin/sh`ntouch '$($mark -replace '\\', '/')'`n")
    function Push3 { $ErrorActionPreference = 'Continue'; & git -C $d3 -c "core.hooksPath=$hooks" push -q origin HEAD 2>&1 | Out-Null; $LASTEXITCODE }
    GitS -C $d3 commit -q --allow-empty -m "bad $word"
    if ((Push3) -eq 0 -or (Test-Path $mark)) { throw 'pre-push: dirty push not denied before the local hook' }
    GitS -C $d3 commit -q --amend --allow-empty -m 'good'
    if ((Push3) -ne 0 -or -not (Test-Path $mark)) { throw 'pre-push: clean push denied or local hook not chained' }

    # 8) optional gitleaks over the same range: missing -> NOTE + CLEAN; clean/leak/error/timeout via a fake gitleaks.cmd
    $d4 = Join-Path $t 'gl'; GitS init -q -b main $d4; GitS -C $d4 config user.name 'Test'; GitS -C $d4 config commit.gpgsign false
    GitS -C $d4 config user.email ('1+test@users.' + 'noreply.github.com'); GitS -C $d4 commit -q --allow-empty -m 'clean'
    [IO.File]::WriteAllText((Join-Path $d4 'note.txt'), "plain text`n"); GitS -C $d4 add -A; GitS -C $d4 commit -q -m 'note'
    $r = Run $list $d4 -Quick
    if ($r[0] -ne 0 -or $r[1] -notmatch 'NOTE: gitleaks not found' -or $r[1] -notmatch 'CLEAN') { throw "gitleaks missing: $($r[1])" }
    $fake = Join-Path $t 'fakebin'; New-Item -ItemType Directory $fake | Out-Null
    $env:FAKE_GL_LOG = Join-Path $t 'gl-args.txt'
    [IO.File]::WriteAllText((Join-Path $fake 'gitleaks.cmd'), "@echo off`r`necho %*>>`"%FAKE_GL_LOG%`"`r`necho INF %FAKE_GL_N% commits scanned. 1>&2`r`nif `"%FAKE_GL%`"==`"errline`" echo ERR [git] fatal: bad revision 1>&2`r`nif `"%FAKE_GL%`"==`"leak`" exit /b 3`r`nif `"%FAKE_GL%`"==`"error`" exit /b 7`r`nif `"%FAKE_GL%`"==`"hang`" ping -n 60 127.0.0.1 >nul`r`nexit /b 0`r`n")
    $env:PATH = "$fake;$env:PATH"; $env:FAKE_GL_N = '1'
    $env:FAKE_GL = 'ok'; $r = Run $list $d4 -Quick
    if ($r[0] -ne 0 -or $r[1] -match 'NOTE' -or $r[1] -notmatch 'CLEAN') { throw "gitleaks clean: $($r[1])" }
    # .git/.gitleaksignore could hide findings: the scan stops (exit 2) while it exists
    $ig = Join-Path $d4 '.git\.gitleaksignore'; [IO.File]::WriteAllText($ig, "x`n"); (Get-Item -LiteralPath $ig).Attributes = 'Hidden'
    $r = Run $list $d4 -Quick; if ($r[0] -ne 2 -or $r[1] -notmatch 'gitleaksignore can hide') { throw "gitleaksignore in .git accepted: $($r[1])" }
    Remove-Item -LiteralPath $ig -Force
    $a = Get-Content -Raw $env:FAKE_GL_LOG
    # no origin in this repo: nothing is excluded; fixed config / ignore path from the install folder / gitleaks:allow ignored
    if ($Python) {  # first line = push_scan.py (Windows quotes whole arguments), second = push_scan.ps1 (checked below)
        $pyArgs, $a = @(Get-Content $env:FAKE_GL_LOG)
        foreach ($x in '"--log-opts=--root --text --diff-merges=first-parent --no-ext-diff --no-textconv --no-show-signature HEAD --branches --tags" --config ', '\gitleaks-default.toml', ' --ignore-gitleaks-allow --redact ') { if (-not $pyArgs.Contains($x)) { throw "py gitleaks args ($x): $pyArgs" } }
    }
    if ($a -notmatch ([regex]::Escape('git --log-opts="--root --text --diff-merges=first-parent --no-ext-diff --no-textconv --no-show-signature HEAD --branches --tags" --config "') + '[^"]+\\gitleaks-default\.toml" --gitleaks-ignore-path "[^"]+" --ignore-gitleaks-allow --redact')) { throw "gitleaks args: $a" }
    if (-not (Test-Path -LiteralPath (Join-Path (Split-Path $Script) 'gitleaks-default.toml'))) { throw 'gitleaks-default.toml missing' }
    # exit 0 is not trusted alone: an ERR line or fewer scanned commits than the range has fail closed
    $env:FAKE_GL = 'errline'; $r = Run $list $d4 -Quick
    if ($r[0] -ne 2 -or $r[1] -notmatch 'gitleaks reported an error') { throw "gitleaks ERR line: $($r[1])" }
    $env:FAKE_GL = 'ok'; $env:FAKE_GL_N = '0'; $r = Run $list $d4 -Quick
    if ($r[0] -ne 2 -or $r[1] -notmatch 'fewer commits than expected \(1\)') { throw "gitleaks short count: $($r[1])" }
    $env:FAKE_GL_N = '1' 
    $env:FAKE_GL = 'leak'; $r = Run $list $d4 -Quick
    if ($r[0] -ne 1 -or $r[1] -notmatch 'gitleaks: leaks found') { throw "gitleaks leak: $($r[1])" }
    $env:FAKE_GL = 'error'; $r = Run $list $d4 -Quick
    if ($r[0] -ne 2 -or $r[1] -notmatch 'gitleaks failed \(code 7\)') { throw "gitleaks error: $($r[1])" }
    $env:FAKE_GL = 'hang'; $sw = [Diagnostics.Stopwatch]::StartNew()
    $rc, $o = Scan-As ([bool]$Python) @('-Path', $d4, '-List', $list, '-Quick', '-GitleaksTimeout', '1')
    if ($rc -ne 2 -or $o -notmatch 'gitleaks timed out' -or $sw.Elapsed.TotalSeconds -gt 30) { throw "gitleaks timeout ($([int]$sw.Elapsed.TotalSeconds) s): $o" }
    $env:PATH = $env:PATH.Substring($fake.Length + 1)
    if ($realGitleaks) {
        # real gitleaks: accepts the arguments (clean -> 0) and finds a secret the built-in rules do not know
        $env:PATH = "$(Split-Path $realGitleaks.Source);$env:PATH"
        $r = Run $list $d4 -Quick; if ($r[0] -ne 0 -or $r[1] -match 'NOTE') { throw "real gitleaks clean: $($r[1])" }
        [IO.File]::WriteAllText((Join-Path $d4 'age.txt'), 'AGE-SECRET-' + 'KEY-1' + ('QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L' * 2).Substring(0, 58) + "`n")
        GitS -C $d4 add -A; GitS -C $d4 commit -q -m 'age'
        $r = Run $list $d4 -Quick; if ($r[0] -ne 1 -or $r[1] -notmatch 'gitleaks: leaks found' -or $r[1] -match 'age\.txt') { throw "real gitleaks leak: $($r[1])" }
        # -PrePush: shas + --remotes=<remote> reach gitleaks too
        $sha = (git -C $d4 rev-parse HEAD).Trim()
        $rc, $o = Scan @('-Path', $d4, '-List', $list, '-PrePush', 'origin') "refs/heads/main $sha refs/heads/main $('0' * 40)"
        if ($rc -ne 1 -or $o -notmatch 'gitleaks: leaks found') { throw "real gitleaks pre-push: $o" }
        # push to a path ending in \ (git push C:\x\ main): must not break the --log-opts quoting and skip gitleaks
        $rc, $o = Scan @('-Path', $d4, '-List', $list, '-PrePush', 'C:\x\') "refs/heads/main $sha refs/heads/main $('0' * 40)"
        if ($rc -ne 1 -or $o -notmatch 'gitleaks: leaks found') { throw "real gitleaks, remote ending in backslash: $o" }
        # repo content cannot silence gitleaks: .gitleaks.toml allow-list, .gitleaksignore in the repo root (= cwd), gitleaks:allow comment
        GitS -C $d4 reset -q --hard HEAD~1
        [IO.File]::WriteAllText((Join-Path $d4 '.gitleaks.toml'), "[allowlist]`npaths = ['.*']`n")
        [IO.File]::WriteAllText((Join-Path $d4 'age.txt'), 'AGE-SECRET-' + 'KEY-1' + ('QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L' * 2).Substring(0, 58) + " # gitleaks" + ":allow`n")
        GitS -C $d4 add -A; GitS -C $d4 commit -q -m 'age allowed'
        $rep = Join-Path $t 'gl.json'
        $ErrorActionPreference = 'Continue'; & $realGitleaks.Source git --no-banner --config (Join-Path (Split-Path $Script) 'gitleaks-default.toml') --ignore-gitleaks-allow --log-opts=-1 --report-format json --report-path $rep $d4 2>&1 | Out-Null; $ErrorActionPreference = 'Stop'
        $fp = @(Get-Content -Raw $rep | ConvertFrom-Json)[0].Fingerprint; if (-not $fp) { throw 'no gitleaks fingerprint' }
        [IO.File]::WriteAllText((Join-Path $d4 '.gitleaksignore'), "$fp`n")
        Push-Location $d4; try { $r = Run $list $d4 -Quick } finally { Pop-Location }
        if ($r[0] -ne 1 -or $r[1] -notmatch 'gitleaks: leaks found') { throw "repo content silenced gitleaks: $($r[1])" }
    } else { Write-Output 'SKIP: real gitleaks not installed' }

    # 9) compressed binary blobs in pushed commits: docx (ZIP + XML) and PNG text chunks are read; broken/bomb files block the push
    Add-Type -AssemblyName System.IO.Compression
    $d5 = Join-Path $t 'bin'; GitS init -q -b main $d5; GitS -C $d5 config user.name 'Test'; GitS -C $d5 config commit.gpgsign false
    GitS -C $d5 config user.email ('1+test@users.' + 'noreply.github.com'); GitS -C $d5 commit -q --allow-empty -m 'init'
    function Zip([hashtable]$entries) {
        $ms = New-Object IO.MemoryStream; $za = New-Object IO.Compression.ZipArchive($ms, [IO.Compression.ZipArchiveMode]::Create, $true)
        foreach ($k in $entries.Keys) { $w = New-Object IO.BinaryWriter($za.CreateEntry($k).Open()); $v = $entries[$k]; if ($v -is [string]) { $v = [Text.Encoding]::UTF8.GetBytes($v) }; $w.Write([byte[]]$v); $w.Dispose() }
        $za.Dispose(); , $ms.ToArray()
    }
    function Docx([string]$body, [string]$creator = 'Test') {
        Zip @{ '[Content_Types].xml' = '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>'
            'word/document.xml' = "<?xml version=`"1.0`"?><w:document xmlns:w=`"http://schemas.openxmlformats.org/wordprocessingml/2006/main`"><w:body><w:p>$body</w:p></w:body></w:document>"
            'docProps/core.xml' = "<?xml version=`"1.0`"?><cp:coreProperties><dc:creator>$creator</dc:creator></cp:coreProperties>" }
    }
    function Chunk([string]$type, [byte[]]$data) { $l = [BitConverter]::GetBytes([int]$data.Length); [Array]::Reverse($l); , ($l + [Text.Encoding]::ASCII.GetBytes($type) + $data + [byte[]](0, 0, 0, 0)) }  # CRC is not checked
    function Zlib([byte[]]$x) { $ms = New-Object IO.MemoryStream; $z = New-Object IO.Compression.DeflateStream($ms, [IO.Compression.CompressionMode]::Compress); $z.Write($x, 0, $x.Length); $z.Dispose(); , ([byte[]](0x78, 0x9C) + $ms.ToArray()) }
    function Png([byte[][]]$chunks) { $o = [byte[]](0x89, 0x50, 0x4E, 0x47, 13, 10, 0x1A, 10) + (Chunk 'IHDR' (New-Object byte[] 13)); foreach ($c in $chunks) { $o += $c }; , ([byte[]]($o + (Chunk 'IEND' (New-Object byte[] 0)))) }
    $A = [Text.Encoding]::ASCII
    function Bin5([string]$name, [byte[]]$b) { [IO.File]::WriteAllBytes((Join-Path $d5 $name), $b); GitS -C $d5 add -A; GitS -C $d5 commit -q -m "add $name" }
    function Undo5 { GitS -C $d5 reset -q --hard HEAD~1 }
    # clean docx + PNG: no false positive from OOXML namespaces/URLs
    Bin5 'clean.docx' (Docx '<w:r><w:t>Hello world</w:t></w:r>'); Bin5 'clean.png' (Png @(, (Chunk 'tEXt' ($A.GetBytes("Software`0Paint")))))
    $r = Run $list $d5 -Quick; if ($r[0] -ne 0 -or $r[1] -notmatch 'CLEAN') { throw "clean docx/png: $($r[1])" }
    # fake AWS key split over two Word runs, blocklist word as the document author; .bin name: found by content, not extension
    Bin5 'report.bin' (Docx ('<w:r><w:t>AK' + 'IA</w:t></w:r><w:r><w:t>FAKEKEY012345678</w:t></w:r>') $word)
    $r = Run $list $d5 -Quick
    if ($r[0] -ne 1 -or $r[1] -notmatch 'report\.bin!word/document\.xml: AWS key' -or $r[1] -notmatch 'report\.bin!docProps/core\.xml: blocklist' -or $r[1].Contains('FAKEKEY')) { throw "docx: $($r[1])" }
    Undo5
    # PNG: token in tEXt, email in zTXt, home path in compressed iTXt (XMP)
    $png = Png @((Chunk 'tEXt' ($A.GetBytes("Comment`0") + $A.GetBytes('gh' + 'p_' + ('E5f6' * 9)))),
        (Chunk 'zTXt' ($A.GetBytes("Author`0") + [byte[]](0) + (Zlib ($A.GetBytes('jane.doe' + '@fake-corp.example.co'))))),
        (Chunk 'iTXt' ($A.GetBytes("XML:com.adobe.xmp`0") + [byte[]](1, 0, 0, 0) + (Zlib ([Text.Encoding]::UTF8.GetBytes('<x>C:' + '\Users\' + 'fakePerson\pic.png</x>'))))))
    Bin5 'shot.png' $png; $r = Run $list $d5 -Quick
    foreach ($e in 'shot\.png \(tEXt\): GitHub token', 'shot\.png \(zTXt\): email', 'shot\.png \(iTXt\): user home path') { if ($r[0] -ne 1 -or $r[1] -notmatch $e) { throw "png ($e): $($r[1])" } }
    Undo5
    # broken ZIP, truncated PNG, zip bomb (17 MB of zeros in one entry) -> unreadable finding; '!repo/path' accepts the broken one
    Bin5 'broken.docx' ([byte[]](0x50, 0x4B, 3, 4) + $A.GetBytes('not really a zip'))
    $r = Run $list $d5 -Quick; if ($r[0] -ne 1 -or $r[1] -notmatch 'broken\.docx: unreadable ZIP, not scanned') { throw "broken zip: $($r[1])" }
    $list3 = Join-Path $t 'list3.txt'; Set-Content $list3 "$word`n!bin/broken.docx" -Encoding UTF8
    $r = Run $list3 $d5 -Quick; if ($r[0] -ne 0) { throw "exempted broken zip: $($r[1])" }
    Undo5
    $p = Png @(, (Chunk 'tEXt' ($A.GetBytes("a`0b")))); Bin5 'cut.png' $p[0..30]
    $r = Run $list $d5 -Quick; if ($r[0] -ne 1 -or $r[1] -notmatch 'cut\.png: unreadable PNG') { throw "truncated png: $($r[1])" }
    Undo5
    Bin5 'bomb.xlsx' (Zip @{ 'xl/sharedStrings.xml' = (New-Object byte[] (17MB)) })
    $r = Run $list $d5 -Quick; if ($r[0] -ne 1 -or $r[1] -notmatch 'bomb\.xlsx: unreadable ZIP, not scanned \(size limit exceeded') { throw "zip bomb: $($r[1])" }
    Undo5
} finally { $env:PATH = $oldPath; $env:USERNAME, $env:COMPUTERNAME, $env:USERPROFILE = $oldUser, $oldHost, $oldHome; Remove-Item -LiteralPath $t -Recurse -Force -ErrorAction SilentlyContinue }
Write-Output $(if ($Python) { "OK: push_scan.py tests passed, $equal cases equal to push_scan.ps1" } else { 'OK: push_scan tests passed' })
