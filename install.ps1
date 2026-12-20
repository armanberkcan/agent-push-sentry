# Installs agent-push-sentry for the current user. Run: powershell -NoProfile -ExecutionPolicy Bypass -File install.ps1
# 1) copies src\ to %USERPROFILE%\.agent-push-sentry (blocklist.txt is created from the template once, never overwritten,
#    and opened in Notepad at the end; -NoOpen skips that)
# 2) points the global core.hooksPath at its git-hooks; the previous value is saved in state.json and chained (_chain.sh)
# 3) registers the Claude Code PreToolUse hook in %USERPROFILE%\.claude\settings.json (timestamped backup first, never twice)
# -MinPowerShell: minimum PowerShell version (default 5.1; the tests raise it to exercise the version check).
# Exit: 0 installed, 1 prerequisite missing / install failed (rolled back), 2 settings.json is not valid JSON (nothing changed).
param([version]$MinPowerShell = '5.1', [switch]$NoOpen)
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
$src = Join-Path $PSScriptRoot 'src'
$dest = Join-Path $env:USERPROFILE '.agent-push-sentry'
$settings = Join-Path $env:USERPROFILE '.claude\settings.json'
$statePath = Join-Path $dest 'state.json'
$hooksDir = (Join-Path $dest 'git-hooks').Replace('\', '/')
function Fail([string]$m, [int]$code = 1) { [Console]::Error.WriteLine("ERROR: $m"); exit $code }
# PS 5.1 turns native stderr into terminating errors under EAP=Stop; native calls run with Continue and check the exit code
function Py { $ErrorActionPreference = 'Continue'; & $py.Source -3 -I @args }
function GitCfg { $ErrorActionPreference = 'Continue'; $o = & git config --global @args 2>$null; @($LASTEXITCODE, $o) }

# --- prerequisites: checked before anything is changed ---
if ($PSVersionTable.PSVersion -lt $MinPowerShell) { Fail "Windows PowerShell $MinPowerShell or newer is required (found $($PSVersionTable.PSVersion))." }
if (-not (Test-Path -LiteralPath 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe')) { Fail 'Windows PowerShell (powershell.exe) was not found.' }
if (-not (Get-Command git -ErrorAction SilentlyContinue)) { Fail 'Git for Windows is required: https://git-scm.com/download/win' }
$py = Get-Command py -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $py) { Fail 'Python 3.9+ with the py launcher is required: https://www.python.org/downloads/windows/' }
Py -c 'import sys; sys.exit(sys.version_info < (3, 9))' 2>$null
if ($LASTEXITCODE -ne 0) { Fail 'Python 3.9 or newer is required (py -3).' }
$helper = Join-Path $src 'claude_settings.py'
Py $helper check $settings | Out-Null
if ($LASTEXITCODE -ne 0) { Fail "fix $settings first; nothing was changed." 2 }

# --- install ---
$state = if (Test-Path -LiteralPath $statePath) { Get-Content -Raw -LiteralPath $statePath | ConvertFrom-Json } else { $null }
$cur = GitCfg --get core.hooksPath
$curPath = (GitCfg --type=path --get core.hooksPath)[1]
$ourHooks = $curPath -and ($curPath.Replace('\', '/').TrimEnd('/') -ieq $hooksDir)
$newDest = -not (Test-Path -LiteralPath $dest)
$r = $null
try {
    New-Item -ItemType Directory -Force $dest | Out-Null
    Get-ChildItem -LiteralPath $src -Exclude '__pycache__' | Copy-Item -Destination $dest -Recurse -Force
    $list = Join-Path $dest 'blocklist.txt'
    if (-not (Test-Path -LiteralPath $list)) { Copy-Item (Join-Path $PSScriptRoot 'blocklist.example.txt') $list }
    if (-not $state -or -not $ourHooks) {
        # first install, or core.hooksPath was changed since: remember the current value
        $state = [pscustomobject]@{
            previousHooksPath = $(if ($cur[0] -eq 0) { [string]$cur[1] } else { $null })
            settingsExisted   = $(if ($state) { $state.settingsExisted } else { Test-Path -LiteralPath $settings })
            settingsBackup    = $(if ($state) { $state.settingsBackup } else { $null })
        }
    }
    # _chain.sh reads the previous hooks folder from this one-line file (sh cannot parse JSON)
    $prev = if ($state.previousHooksPath -and -not $ourHooks) { $curPath.Replace('\', '/') } else { '' }
    $prevFile = Join-Path $dest 'previous_hooks_path'
    if ($prev) { [IO.File]::WriteAllText($prevFile, "$prev`n") } elseif (-not $ourHooks) { Remove-Item -LiteralPath $prevFile -ErrorAction SilentlyContinue }
    if ($prev -and [IO.Path]::IsPathRooted($prev) -and (Test-Path -LiteralPath $prev)) {
        $missing = Get-ChildItem -LiteralPath $prev -File | Where-Object { -not (Test-Path -LiteralPath (Join-Path $hooksDir $_.Name)) -and $_.Extension -ne '.sample' }
        if ($missing) { Write-Warning "not chained (no wrapper for this hook name): $($missing.Name -join ', ')" }
    }
    if (-not $ourHooks) { $null = GitCfg core.hooksPath $hooksDir; if ($LASTEXITCODE) { throw 'git config failed' } }

    $backup = "$settings.agent-push-sentry-$(Get-Date -Format yyyyMMdd-HHmmss).bak"
    $command = '"{0}" -3 -I "{1}"' -f $py.Source.Replace('\', '/'), (Join-Path $dest 'claude_hook.py').Replace('\', '/')
    $r = Py (Join-Path $dest 'claude_settings.py') add $settings $command $backup
    if ($LASTEXITCODE -ne 0) { throw "settings.json update failed" }
    if ($r -eq 'added' -and (Test-Path -LiteralPath $backup)) { $state.settingsBackup = $backup }
    [IO.File]::WriteAllText($statePath, ($state | ConvertTo-Json))
} catch {
    # roll back what this run changed
    if (-not $ourHooks) {
        if ($cur[0] -eq 0) { $null = GitCfg core.hooksPath ([string]$cur[1]) } else { $null = GitCfg --unset core.hooksPath }
    }
    # settings.json back as it was (before the folder goes: the helper lives there; an entry left pointing at a removed script blocks every call)
    if ($r -in 'added', 'updated') {
        if (Test-Path -LiteralPath $backup) { Copy-Item -LiteralPath $backup $settings -Force -ErrorAction SilentlyContinue } else { $null = Py (Join-Path $dest 'claude_settings.py') remove $settings '-' }
    }
    if ($newDest) { Remove-Item -LiteralPath $dest -Recurse -Force -ErrorAction SilentlyContinue }
    Fail "install failed and was rolled back: $($_.Exception.Message)"
}
Write-Output "agent-push-sentry installed in $dest"
Write-Output "Claude Code hook: $r. Global core.hooksPath: $hooksDir$(if ($prev) { " (previous hooks chained: $prev)" })"
Write-Output "Next: put your own words (real name, company, private paths) in $list"
if (-not $NoOpen) { Write-Output 'Opening it in Notepad...'; Start-Process (Join-Path $env:WINDIR 'System32\notepad.exe') -ArgumentList "`"$list`"" }  # no wait; absolute path: no current-folder/PATH lookup
