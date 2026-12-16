# Removes agent-push-sentry for the current user. Run: powershell -NoProfile -ExecutionPolicy Bypass -File uninstall.ps1
# 1) global core.hooksPath goes back to the value saved at install (unset if there was none), only if it still points at us
# 2) only our entry is removed from %USERPROFILE%\.claude\settings.json (other content kept)
# 3) installed files go to the Recycle Bin; your blocklist.txt is kept (delete it yourself if you want)
# -TrashDir <folder>: move the files there instead of the Recycle Bin (used by the tests so the real Recycle Bin stays untouched).
# Exit: 0 removed, 1 not installed / failed, 2 settings.json is not valid JSON (nothing changed).
param([string]$TrashDir)
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
$dest = Join-Path $env:USERPROFILE '.agent-push-sentry'
$settings = Join-Path $env:USERPROFILE '.claude\settings.json'
$statePath = Join-Path $dest 'state.json'
$hooksDir = (Join-Path $dest 'git-hooks').Replace('\', '/')
function Fail([string]$m, [int]$code = 1) { [Console]::Error.WriteLine("ERROR: $m"); exit $code }
function GitCfg { $ErrorActionPreference = 'Continue'; $o = & git config --global @args 2>$null; @($LASTEXITCODE, $o) }

if (-not (Test-Path -LiteralPath $statePath)) { Fail "not installed ($statePath not found)." }
$state = Get-Content -Raw -LiteralPath $statePath | ConvertFrom-Json
$py = Get-Command py -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $py) { Fail 'the py launcher is required to edit settings.json.' }
function Py { $ErrorActionPreference = 'Continue'; & $py.Source -3 -I @args }
$helper = Join-Path $dest 'claude_settings.py'
Py $helper check $settings | Out-Null
if ($LASTEXITCODE -ne 0) { Fail "fix $settings first; nothing was changed." 2 }

# 1) settings.json
$backup = if ($state.settingsExisted) { if ($state.settingsBackup) { [string]$state.settingsBackup } else { '' } } else { '-' }
$r = Py $helper remove $settings $(if ($backup) { $backup } else { 'none' })
if ($LASTEXITCODE -ne 0) { Fail 'settings.json update failed.' }
Write-Output "Claude Code hook: $r"

# 2) core.hooksPath
$curPath = (GitCfg --type=path --get core.hooksPath)[1]
if ($curPath -and $curPath.Replace('\', '/').TrimEnd('/') -ieq $hooksDir) {
    if ($state.previousHooksPath) { $null = GitCfg core.hooksPath ([string]$state.previousHooksPath) } else { $null = GitCfg --unset core.hooksPath }
    if ($LASTEXITCODE) { Fail 'git config failed.' }
    Write-Output "Global core.hooksPath restored: $(if ($state.previousHooksPath) { $state.previousHooksPath } else { '(unset)' })"
} else {
    Write-Warning "global core.hooksPath no longer points at agent-push-sentry ($curPath); left as is."
}

# 3) files -> Recycle Bin (or -TrashDir), except blocklist.txt
Add-Type -AssemblyName Microsoft.VisualBasic
function Remove-ToTrash($item) {
    if ($TrashDir) { New-Item -ItemType Directory -Force $TrashDir | Out-Null; Move-Item -LiteralPath $item.FullName -Destination (Join-Path $TrashDir "$($item.Name).$([guid]::NewGuid().ToString('N'))"); return }
    if ($item.PSIsContainer) { [Microsoft.VisualBasic.FileIO.FileSystem]::DeleteDirectory($item.FullName, 'OnlyErrorDialogs', 'SendToRecycleBin') }
    else { [Microsoft.VisualBasic.FileIO.FileSystem]::DeleteFile($item.FullName, 'OnlyErrorDialogs', 'SendToRecycleBin') }
}
$list = Join-Path $dest 'blocklist.txt'
# compared by name: USERPROFILE may be a short (8.3) path, so FullName comparison is unreliable
foreach ($item in Get-ChildItem -LiteralPath $dest -Force | Where-Object { $_.Name -ne 'blocklist.txt' }) { Remove-ToTrash $item }
if (Test-Path -LiteralPath $list) { Write-Output "Kept your blocklist: $list (delete it yourself if you no longer need it)" }
else { Remove-ToTrash (Get-Item -LiteralPath $dest) }
Write-Output 'agent-push-sentry removed.'
