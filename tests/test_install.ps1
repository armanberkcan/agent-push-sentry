# install.ps1 / uninstall.ps1 tests in a throwaway profile: USERPROFILE, HOME and GIT_CONFIG_GLOBAL point into a temp folder,
# so the real Claude settings and global git config are never touched (checked by hash at the end).
# Run: powershell -NoProfile -ExecutionPolicy Bypass -File tests\test_install.ps1
$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path $PSScriptRoot -Parent
$realSettings = Join-Path $env:USERPROFILE '.claude\settings.json'
# no global config file (e.g. a CI runner): git exits 128 on stderr, which 'Stop' would turn into a failure; empty output is compared then
function RealGitCfg { $ErrorActionPreference = 'Continue'; & git config --global --list --show-origin 2>$null | Out-String }
$realGit = RealGitCfg
function Hash([string]$p) { if (Test-Path -LiteralPath $p) { (Get-FileHash -LiteralPath $p).Hash } else { 'none' } }
$realHash = Hash $realSettings
$t = Join-Path $env:TEMP ("aps_inst_" + [guid]::NewGuid())
$oldEnv = @{ USERPROFILE = $env:USERPROFILE; HOME = $env:HOME; GIT_CONFIG_GLOBAL = $env:GIT_CONFIG_GLOBAL; USERNAME = $env:USERNAME; COMPUTERNAME = $env:COMPUTERNAME; PATH = $env:PATH }
function Profile([string]$name) {
    $h = Join-Path $t $name; New-Item -ItemType Directory -Force (Join-Path $h '.claude') | Out-Null
    $env:USERPROFILE = $h; $env:HOME = $h; $env:GIT_CONFIG_GLOBAL = Join-Path $h '.gitconfig'
    [IO.File]::WriteAllText($env:GIT_CONFIG_GLOBAL, '')
    $h
}
# uninstall gets -TrashDir (the real Recycle Bin is never used), install gets -NoOpen
function Run([string]$script, [string[]]$more = @()) {
    $ErrorActionPreference = 'Continue'
    if ($script -eq 'uninstall.ps1') { $more += @('-TrashDir', (Join-Path $t 'trash')) } else { $more += '-NoOpen' }  # never open Notepad in tests
    $o = & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $repoRoot $script) @more 2>&1 | Out-String; @($LASTEXITCODE, $o)
}
function GitS { $ErrorActionPreference = 'Continue'; $o = & git @args 2>&1 | Out-String; if ($LASTEXITCODE) { throw "git $args : $o" }; $o }
function GitRc { $ErrorActionPreference = 'Continue'; & git @args 2>&1 | Out-Null; $LASTEXITCODE }
function Write-Sh([string]$p, [string]$body) { [IO.File]::WriteAllText($p, "#!/bin/sh`n$body`n") }
function Fwd([string]$p) { $p.Replace('\', '/') }
$env:USERNAME = 'usr' + 'fake7'; $env:COMPUTERNAME = 'HOST' + 'FAKE9'
# The py launcher fails (exit 109) when USERPROFILE is changed; a py.cmd shim drops '-3' and calls the real python.exe
$pyExe = (& py -3 -c 'import sys; print(sys.executable)').Trim()
$shim = Join-Path $t 'bin'; New-Item -ItemType Directory -Force $shim | Out-Null
[IO.File]::WriteAllText((Join-Path $shim 'py.cmd'), "@`"$pyExe`" %2 %3 %4 %5 %6 %7 %8 %9`r`n")
# gitleaks is optional and tested in test_push_scan.ps1; here it is left out so the result does not depend on it
$env:PATH = "$shim;" + (($env:PATH -split ';' | Where-Object { $_ -and -not (Test-Path -Path (Join-Path $_ 'gitleaks.*')) }) -join ';')

try {
    # --- A) existing global hooksPath + existing settings.json with other content ---
    $h = Profile 'a'
    if ($env:USERPROFILE -eq $oldEnv.USERPROFILE) { throw 'test profile not isolated' }
    $prevHooks = Join-Path $h 'prev-hooks'; New-Item -ItemType Directory $prevHooks | Out-Null
    $markPrev = Join-Path $t 'prev.mark'; $markLocal = Join-Path $t 'local.mark'
    Write-Sh (Join-Path $prevHooks 'pre-push') "cat > '$(Fwd $markPrev)'"
    Write-Sh (Join-Path $prevHooks 'commit-msg') 'exit 3'
    $prevRaw = Fwd $prevHooks
    GitS config --global core.hooksPath $prevRaw | Out-Null
    $settings = Join-Path $h '.claude\settings.json'
    $orig = "{`n  `"model`": `"x`",`n  `"note`": `"caf" + [char]0xE9 + "`",`n  `"hooks`": {`n    `"PreToolUse`": [`n      {`n        `"matcher`": `"Bash`",`n        `"hooks`": [`n          {`n            `"type`": `"command`",`n            `"command`": `"other`"`n          }`n        ]`n      }`n    ]`n  }`n}"
    [IO.File]::WriteAllText($settings, $orig)

    $r = Run 'install.ps1'; if ($r[0] -ne 0) { throw "install: $($r[1])" }
    $dest = Join-Path $h '.agent-push-sentry'
    if ((GitS config --global --get core.hooksPath).Trim() -ne (Fwd (Join-Path $dest 'git-hooks'))) { throw 'hooksPath not set' }
    $state = Get-Content -Raw (Join-Path $dest 'state.json') | ConvertFrom-Json
    if ($state.previousHooksPath -ne $prevRaw) { throw 'previous hooksPath not saved' }
    if ([IO.File]::ReadAllText((Join-Path $dest 'blocklist.txt')) -ne [IO.File]::ReadAllText((Join-Path $repoRoot 'blocklist.example.txt'))) { throw 'blocklist not copied from the template' }
    # Notepad is started by absolute path (a notepad.exe in the current folder/PATH must not run)
    if ([IO.File]::ReadAllText((Join-Path $repoRoot 'install.ps1')) -notmatch "Start-Process \(Join-Path \`$env:WINDIR 'System32\\notepad\.exe'\)") { throw 'Notepad not started by absolute path' }
    if ($r[1] -match 'Notepad' -or (Get-CimInstance Win32_Process -Filter "Name='notepad.exe'" | Where-Object { $_.CommandLine -like "*$t*" })) { throw 'Notepad opened despite -NoOpen' }
    $userList = "# mine`nmy-own-word`n"; [IO.File]::WriteAllText((Join-Path $dest 'blocklist.txt'), $userList)
    if (-not (Test-Path $state.settingsBackup) -or [IO.File]::ReadAllText($state.settingsBackup) -ne $orig) { throw 'settings backup missing' }
    $r = Run 'install.ps1'; if ($r[0] -ne 0) { throw "second install: $($r[1])" }
    if ([IO.File]::ReadAllText((Join-Path $dest 'blocklist.txt')) -ne $userList) { throw 'second install overwrote the user blocklist' }
    $json = Get-Content -Raw $settings
    if (([regex]::Matches($json, 'claude_hook\.py')).Count -ne 1) { throw 'hook entry count is not 1 after two installs' }
    if ($json -notmatch '"timeout": 60' -or $json -notmatch '"command": "other"') { throw 'settings content wrong' }
    $state2 = Get-Content -Raw (Join-Path $dest 'state.json') | ConvertFrom-Json
    if ($state2.previousHooksPath -ne $prevRaw) { throw 'second install overwrote previous hooksPath' }

    # chaining: a failing previous hook keeps its exit code
    $cm = Join-Path $t 'msg.txt'; [IO.File]::WriteAllText($cm, 'x')
    $ErrorActionPreference = 'Continue'; '' | & sh (Join-Path $dest 'git-hooks\commit-msg') (Fwd $cm); $rc = $LASTEXITCODE; $ErrorActionPreference = 'Stop'
    if ($rc -ne 3) { throw "failing previous hook exit code not kept: $rc" }

    # end to end push: scan, then previous global hook, then repo hook (same stdin)
    $d = Join-Path $t 'repo'; $remote = Join-Path $t 'remote.git'
    GitS init -q -b main $d | Out-Null; GitS init -q --bare $remote | Out-Null
    GitS -C $d config user.name 'Test' | Out-Null; GitS -C $d config user.email ('1+test@users.' + 'noreply.github.com') | Out-Null
    GitS -C $d config commit.gpgsign false | Out-Null; GitS -C $d remote add origin $remote | Out-Null
    Write-Sh (Join-Path $d '.git\hooks\pre-push') "cat > '$(Fwd $markLocal)'"
    Remove-Item (Join-Path $prevHooks 'commit-msg')
    [IO.File]::WriteAllText((Join-Path $d 'a.txt'), "owner: $env:USERNAME`n")
    GitS -C $d add -A | Out-Null; GitS -C $d commit -q -m dirty | Out-Null
    if ((GitRc -C $d push -q origin HEAD) -eq 0) { throw 'push with personal data was not denied' }
    if ((Test-Path $markPrev) -or (Test-Path $markLocal)) { throw 'hooks ran before the scan denied the push' }
    GitS -C $d reset -q --hard HEAD~0 | Out-Null
    [IO.File]::WriteAllText((Join-Path $d 'a.txt'), "clean`n"); GitS -C $d add -A | Out-Null; GitS -C $d commit -q --amend -m clean | Out-Null
    if ((GitRc -C $d push -q origin HEAD) -ne 0) { throw 'clean push denied' }
    $sha = (GitS -C $d rev-parse HEAD).Trim()
    foreach ($m in $markPrev, $markLocal) { if (-not (Test-Path $m) -or (Get-Content -Raw $m) -notmatch $sha) { throw "chained hook did not get stdin: $m" } }

    # Claude hook blocks --no-verify push of a personal data commit
    [IO.File]::WriteAllText((Join-Path $d 'b.txt'), "owner: $env:USERNAME`n"); GitS -C $d add -A | Out-Null; GitS -C $d commit -q -m dirty2 | Out-Null
    $in = @{ tool_name = 'Bash'; tool_input = @{ command = 'git push --no-verify' }; cwd = $d } | ConvertTo-Json -Compress
    $ErrorActionPreference = 'Continue'; $in | & py -3 -I (Join-Path $dest 'claude_hook.py') 2>&1 | Out-Null; $rc = $LASTEXITCODE; $ErrorActionPreference = 'Stop'
    if ($rc -ne 2) { throw "Claude hook did not deny --no-verify push: $rc" }

    $r = Run 'uninstall.ps1'; if ($r[0] -ne 0) { throw "uninstall: $($r[1])" }
    if ([IO.File]::ReadAllText((Join-Path $dest 'blocklist.txt')) -ne $userList) { throw 'uninstall changed the user blocklist' }
    if (-not (Test-Path (Join-Path $t 'trash\claude_hook.py.*')) -or (Test-Path (Join-Path $t 'trash\blocklist.txt*'))) { throw 'files not moved to the test trash folder (or blocklist moved)' }
    if ((GitS config --global --get core.hooksPath).Trim() -ne $prevRaw) { throw 'hooksPath not restored' }
    if ([IO.File]::ReadAllText($settings) -ne $orig) { throw 'settings.json not byte-identical after uninstall' }
    if (@(Get-ChildItem $dest -Force).Name -join ',' -ne 'blocklist.txt') { throw 'uninstall left files or deleted blocklist' }

    # --- B) clean profile: no hooksPath, no settings.json -> install/uninstall leaves both absent ---
    $h = Profile 'b'
    $r = Run 'install.ps1'; if ($r[0] -ne 0) { throw "clean install: $($r[1])" }
    if (-not (Test-Path (Join-Path $h '.claude\settings.json'))) { throw 'settings.json not created' }
    $r = Run 'uninstall.ps1'; if ($r[0] -ne 0) { throw "clean uninstall: $($r[1])" }
    if ((GitRc config --global --get core.hooksPath) -ne 1) { throw 'hooksPath not unset' }
    if (Test-Path (Join-Path $h '.claude\settings.json')) { throw 'settings.json not removed' }
    if (-not (Test-Path (Join-Path $h '.agent-push-sentry\blocklist.txt'))) { throw 'blocklist removed on clean uninstall' }

    # --- C) broken settings.json: exit 2, nothing changed ---
    $h = Profile 'c'
    $bad = '{ "hooks": '; [IO.File]::WriteAllText((Join-Path $h '.claude\settings.json'), $bad)
    $r = Run 'install.ps1'; if ($r[0] -ne 2) { throw "broken JSON did not exit 2: $($r[1])" }
    if ([IO.File]::ReadAllText((Join-Path $h '.claude\settings.json')) -ne $bad -or (Test-Path (Join-Path $h '.agent-push-sentry')) -or (GitRc config --global --get core.hooksPath) -ne 1) { throw 'broken JSON: something changed' }

    # --- D) missing prerequisite (git not on PATH): exit 1, nothing changed ---
    $h = Profile 'd'
    $pyDir = $shim
    $gitConfig = $env:GIT_CONFIG_GLOBAL
    $env:PATH = "$env:SystemRoot\System32;$env:SystemRoot\System32\WindowsPowerShell\v1.0;$pyDir"
    $r = Run 'install.ps1'
    $env:PATH = "$shim;$($oldEnv.PATH)"
    if ($r[0] -ne 1 -or $r[1] -notmatch 'Git for Windows is required') { throw "missing git not reported: $($r[1])" }
    if ((Test-Path (Join-Path $h '.agent-push-sentry')) -or (Test-Path (Join-Path $h '.claude\settings.json')) -or [IO.File]::ReadAllText($gitConfig) -ne '') { throw 'missing git: something changed' }

    # --- E) other prerequisites: too old PowerShell, too old Python -> exit 1, nothing changed ---
    $h = Profile 'e'
    $r = Run 'install.ps1' @('-MinPowerShell', '99.0')
    if ($r[0] -ne 1 -or $r[1] -notmatch 'PowerShell 99\.0 or newer is required') { throw "old PowerShell not reported: $($r[1])" }
    $old = Join-Path $t 'oldpy'; New-Item -ItemType Directory -Force $old | Out-Null
    [IO.File]::WriteAllText((Join-Path $old 'py.cmd'), "@exit /b 1`r`n")  # stands in for a py whose Python is older than 3.9
    $env:PATH = "$old;$env:PATH"; $r = Run 'install.ps1'; $env:PATH = $env:PATH.Substring($old.Length + 1)
    if ($r[0] -ne 1 -or $r[1] -notmatch 'Python 3\.9 or newer is required') { throw "old Python not reported: $($r[1])" }
    if ((Test-Path (Join-Path $h '.agent-push-sentry')) -or (Test-Path (Join-Path $h '.claude\settings.json')) -or [IO.File]::ReadAllText($env:GIT_CONFIG_GLOBAL) -ne '') { throw 'old prerequisite: something changed' }

    # --- F) failure after settings.json was changed (state.json is made a folder right after 'add'): settings.json as before ---
    $fp = Join-Path $t 'failpy'; New-Item -ItemType Directory -Force $fp | Out-Null
    [IO.File]::WriteAllText((Join-Path $fp 'py.cmd'), "@`"$pyExe`" %2 %3 %4 %5 %6 %7 %8 %9`r`n@set rc=%errorlevel%`r`n@if `"%~4`"==`"add`" mkdir `"%USERPROFILE%\.agent-push-sentry\state.json`"`r`n@exit /b %rc%`r`n")
    foreach ($f in 'f1', 'f2') {
        $h = Profile $f; $sj = Join-Path $h '.claude\settings.json'
        if ($f -eq 'f1') { [IO.File]::WriteAllText($sj, "{`n  `"model`": `"x`"`n}`n") }
        $env:PATH = "$fp;$env:PATH"; $r = Run 'install.ps1'; $env:PATH = $env:PATH.Substring($fp.Length + 1)
        if ($r[0] -ne 1 -or $r[1] -notmatch 'rolled back') { throw "${f}: failed install not reported: $($r[1])" }
        if ($f -eq 'f1') { if ([IO.File]::ReadAllText($sj) -ne "{`n  `"model`": `"x`"`n}`n") { throw "${f}: settings.json not restored" } }
        elseif (Test-Path $sj) { throw "${f}: settings.json created by the failed run not removed" }
        if ((Test-Path (Join-Path $h '.agent-push-sentry')) -or (GitRc config --global --get core.hooksPath) -ne 1) { throw "${f}: folder or hooksPath left" }
    }
} finally {
    foreach ($k in $oldEnv.Keys) { Set-Item "env:$k" $oldEnv[$k] }
    if ($null -eq $oldEnv.GIT_CONFIG_GLOBAL) { Remove-Item env:GIT_CONFIG_GLOBAL -ErrorAction SilentlyContinue }
    if ($null -eq $oldEnv.HOME) { Remove-Item env:HOME -ErrorAction SilentlyContinue }
    Remove-Item -Recurse -Force $t -ErrorAction SilentlyContinue
}
if ((Hash $realSettings) -ne $realHash) { throw 'REAL settings.json changed' }
if ((RealGitCfg) -ne $realGit) { throw 'REAL global git config changed' }
Write-Output 'OK: install tests passed'
