# push_scan.ps1 tests. Run: powershell -NoProfile -ExecutionPolicy Bypass -File tests\test_push_scan.ps1 [-Script <push_scan.ps1>]
# All values are made up and assembled from pieces (so this file does not flag itself when scanned).
param([string]$Script = (Join-Path $PSScriptRoot '..\src\push_scan.ps1'))
$ErrorActionPreference = 'Stop'
$t = Join-Path $env:TEMP ("aps_test_" + [guid]::NewGuid())
$d = Join-Path $t 'repo'; $remote = Join-Path $t 'remote.git'; $list = Join-Path $t 'list.txt'
New-Item -ItemType Directory $d | Out-Null
# Under EAP=Stop, PS 5.1 turns git stderr warnings (LF/CRLF) from 2>&1 into errors; every git call goes through here with Continue
function GitS { $ErrorActionPreference = 'Continue'; & git @args 2>&1 | Out-Null; if ($LASTEXITCODE) { throw "git $args" } }
function G { GitS -C $d @args }
function Run([string]$l = $list, [string]$y = $d, [switch]$Quick, [string]$Remote) { $ErrorActionPreference = 'Continue'; $o = & powershell -NoProfile -ExecutionPolicy Bypass -File $Script -Path $y -List $l @(if ($Quick) { "-Quick" }) @(if ($Remote) { '-Remote', $Remote }) 2>&1 | Out-String; @($LASTEXITCODE, $o) }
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
    foreach ($x in '', 'origin', $priv) {
        $r = Run -Quick -Remote $x; if ($r[0] -ne 1 -or $r[1] -notmatch '\(message\): blocklist') { throw "quick target '$x': commit on another remote skipped: $($r[1])" }
    }
    $r = Run -Quick -Remote priv; if ($r[0] -ne 0) { throw "quick target priv: commit already there was scanned: $($r[1])" }
    G reset -q --hard HEAD~1; G remote remove priv

    # 4c) a message line equal to the old fixed end marker must not hide the rest of the message
    G commit -q --allow-empty -m "subject`n`n@@@SON`n$word"
    $r = Run -Quick; if ($r[0] -ne 1 -or $r[1] -notmatch '\(message\): blocklist') { throw "marker in message hid content: $($r[1])" }
    G reset -q --hard HEAD~1
    # 4d) an added line starting with '++ ' is content, not a file header
    Put 'plus.txt' "a`n++ $word"; G add -A; G commit -q -m 'plus'
    $r = Run -Quick; if ($r[0] -ne 1 -or $r[1] -notmatch 'plus\.txt:2: blocklist') { throw "'++ ' line not scanned: $($r[1])" }
    G reset -q --hard HEAD~1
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
    $a = Get-Content -Raw $env:FAKE_GL_LOG
    # no origin in this repo: nothing is excluded; fixed config / ignore path from the install folder / gitleaks:allow ignored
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
    $ErrorActionPreference = 'Continue'; $o = & powershell -NoProfile -ExecutionPolicy Bypass -File $Script -Path $d4 -List $list -Quick -GitleaksTimeout 1 2>&1 | Out-String; $rc = $LASTEXITCODE; $ErrorActionPreference = 'Stop'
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
        $ErrorActionPreference = 'Continue'; $o = "refs/heads/main $sha refs/heads/main $('0' * 40)" | & powershell -NoProfile -ExecutionPolicy Bypass -File $Script -Path $d4 -List $list -PrePush origin 2>&1 | Out-String; $rc = $LASTEXITCODE; $ErrorActionPreference = 'Stop'
        if ($rc -ne 1 -or $o -notmatch 'gitleaks: leaks found') { throw "real gitleaks pre-push: $o" }
        # push to a path ending in \ (git push C:\x\ main): must not break the --log-opts quoting and skip gitleaks
        $ErrorActionPreference = 'Continue'; $o = "refs/heads/main $sha refs/heads/main $('0' * 40)" | & powershell -NoProfile -ExecutionPolicy Bypass -File $Script -Path $d4 -List $list -PrePush 'C:\x\' 2>&1 | Out-String; $rc = $LASTEXITCODE; $ErrorActionPreference = 'Stop'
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
} finally { $env:PATH = $oldPath; $env:USERNAME, $env:COMPUTERNAME, $env:USERPROFILE = $oldUser, $oldHost, $oldHome; Remove-Item -LiteralPath $t -Recurse -Force -ErrorAction SilentlyContinue }
Write-Output 'OK: push_scan tests passed'
