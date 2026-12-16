# Pre-push scan for personal data and secrets: tracked files + unpushed commits (diff, message, author/committer).
# Usage: powershell -NoProfile -ExecutionPolicy Bypass -File push_scan.ps1 [-Path <repo>] [-List <blocklist.txt>] [-Quick [-Remote <target>]] [-PrePush <remote>]
# -Quick (Claude Code PreToolUse hook): tracked files are skipped; branch/tag/HEAD commits not yet on the target remote are scanned.
#   Target: -Remote (the push command's remote), else git's default push remote. Not a configured remote (URL/path) -> nothing excluded.
# -PrePush <remote> (git pre-push hook): range comes from the '<local ref> <local sha> <remote ref> <remote sha>' lines on stdin:
#   pushed shas, minus the remote shas and everything already on <remote> (one git log); annotated tag messages are scanned too.
# Blocklist (one word/regex per line, # comment) lives outside the repo; template: blocklist.example.txt
# Exception line: !<repo-folder-name>/<path relative to repo> -> ONLY blocklist matches are muted in that file (emails/paths/tokens still found).
# gitleaks (optional, not bundled): if it is on PATH the same commit range is scanned with it too; leaks -> finding,
#   error/timeout (-GitleaksTimeout seconds), an ERR line or fewer scanned commits than expected -> exit 2 (fail-closed).
#   The scanned repo cannot silence it: fixed config (gitleaks-default.toml), .gitleaksignore only from the install folder, gitleaks:allow ignored. Not on PATH -> one NOTE line, built-in rules only.
# Exit: 0 CLEAN, 1 findings, 2 usage/environment error. Found values are masked (first 3 characters), never printed in full.
param([string]$Path = (Get-Location).Path, [string]$List = (Join-Path $env:USERPROFILE '.agent-push-sentry\blocklist.txt'), [switch]$Quick, [string]$Remote, [string]$PrePush, [int]$GitleaksTimeout = 30)
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
function Stop-Scan([string]$m) { [Console]::Error.WriteLine("ERROR: $m"); exit 2 }

if (-not (Test-Path -LiteralPath $List -PathType Leaf)) { Stop-Scan "blocklist not found: $List (copy blocklist.example.txt there and fill it in)" }
# The path may come from repo content: settings in .git/config that run code are disabled (fsmonitor, hooks, textconv/ext-diff below)
# --no-replace-objects: replace refs must not hide real content; log.showSignature: gpg.program must not run
$gs = @('--no-replace-objects', '-c', 'core.fsmonitor=false', '-c', 'core.hooksPath=NUL', '-c', 'core.quotepath=off', '-c', 'log.showSignature=false')
$root = & git @gs -C $Path rev-parse --show-toplevel 2>$null
if ($LASTEXITCODE -ne 0 -or -not $root) { Stop-Scan "not a git repository: $Path" }
function G { & git @gs -C $root @args }

$patterns = [ordered]@{
    'email'               = '[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}'
    # real name after Users/home; placeholders (<name>, %USERNAME%, Public...) excluded
    'user home path'      = '(\b[A-Za-z]:[\\/]{1,2}|(?<![\w.:/~-])/([a-z]/)?)(Users|home)[\\/]{1,2}(?![<%$\{*.]|(Public|Default|username|USERNAME|user|you|name|me)([\\/\s"''`]|$))[^\\/\s"''<>:*?|`]+'
    'GitHub token'        = '\b(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})'
    'sk- API key'         = '\bsk-(proj-|ant-)?[A-Za-z0-9_-]{20,}'
    'Stripe key'          = '\b[rs]k_(live|test)_[A-Za-z0-9]{16,}'
    'Slack token'         = '\bxox[abposr]-[A-Za-z0-9-]{10,}'
    'AWS key'             = '\b(AKIA|ASIA)[0-9A-Z]{16}\b'
    'Google API key'      = '\bAIza[0-9A-Za-z_-]{35}'
    'GitLab/npm/HF token' = '\b(glpat-[A-Za-z0-9_-]{20,}|npm_[A-Za-z0-9]{36}|hf_[A-Za-z0-9]{30,})'
    'private key'         = '-----BEGIN [A-Z ]*PRIVATE KEY-----'
    'password in URL'     = '\b[a-z][a-z0-9+.-]*://[^\s:/@]+:[^\s/@]+@'
    # shortcut: long hex/base64 is caught only when assigned to a key-like name (so lockfile hashes are not false positives); a bare secret can slip through
    'key assignment'      = '(?i)\b(api[_-]?key|secret|token|passw(or)?d)["'']?\s*[:=]\s*["'']?[A-Za-z0-9+/_.=-]{20,}'
}
$allowedEmail = '(?i)noreply|^git@|@(\d+x\.|example\.(com|org|net)$|.*\.(png|jpe?g|gif|svg|webp)$)'

$rules = foreach ($k in $patterns.Keys) { [pscustomobject]@{ Name = $k; Re = [regex]::new($patterns[$k]); Listed = $false } }
# Local user/machine name is read at run time and never written to a file; names shorter than 3 characters cause false positives
foreach ($v in @(@('local user name', $env:USERNAME), @('machine name', $env:COMPUTERNAME))) {
    if ($v[1] -and $v[1].Length -ge 3) { $rules += [pscustomobject]@{ Name = $v[0]; Re = [regex]::new('(?<![A-Za-z0-9])' + [regex]::Escape($v[1]) + '(?![A-Za-z0-9])', 'IgnoreCase'); Listed = $false } }
}
$repoName = Split-Path $root -Leaf
$exempt = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
$n = 0
foreach ($s in (Get-Content -LiteralPath $List -Encoding UTF8)) {
    $n++; $s = $s.Trim()
    if (-not $s -or $s.StartsWith('#')) { continue }
    if ($s.StartsWith('!')) { $y = $s.Substring(1) -replace '\\', '/'; if ($y.StartsWith("$repoName/", 'OrdinalIgnoreCase')) { [void]$exempt.Add($y.Substring($repoName.Length + 1)) }; continue }
    try { $re = [regex]::new($s, 'IgnoreCase, CultureInvariant') } catch { Stop-Scan "blocklist line $n is not a valid regex" }
    $rules += [pscustomobject]@{ Name = "blocklist line $n"; Re = $re; Listed = $true }
}

$findings = New-Object System.Collections.Generic.List[string]
function Scan([string]$where, [string]$text, $ruleSet = $rules, [string]$file = '') {
    foreach ($k in $ruleSet) {
        if ($k.Listed -and $file -and $exempt.Contains($file)) { continue }
        foreach ($m in $k.Re.Matches($text)) {
            if ($k.Name -eq 'email' -and $m.Value -match $allowedEmail) { continue }
            $findings.Add(('{0}: {1} ({2}***)' -f $where, $k.Name, $m.Value.Substring(0, [Math]::Min(3, $m.Value.Length))))
            break
        }
    }
}

# 1) Tracked files (working tree content; binary files skipped). Skipped in -Quick / -PrePush.
foreach ($d in $(if ($Quick -or $PSBoundParameters.ContainsKey('PrePush')) { @() } else { (G ls-files -z) -join '' -split "`0" | Where-Object { $_ } })) {
    Scan "$d (file name)" $d
    $full = Join-Path $root $d
    if (-not (Test-Path -LiteralPath $full -PathType Leaf)) { continue }
    $b = [System.IO.File]::ReadAllBytes($full)
    if ([Array]::IndexOf($b, [byte]0, 0, [Math]::Min($b.Length, 8000)) -ge 0) { continue }
    $text = [System.Text.Encoding]::UTF8.GetString($b)
    $hit = @($rules | Where-Object { $_.Re.IsMatch($text) })  # whole file first: no line loop for clean files
    if (-not $hit) { continue }
    $lines = $text -split "\r?\n"
    for ($i = 0; $i -lt $lines.Length; $i++) { Scan "${d}:$($i + 1)" $lines[$i] $hit $d }
}

# 2) Unpushed commits: -PrePush uses the refs git gives; otherwise @{u}..HEAD if an upstream exists, else HEAD --not --remotes
$range = @()
if ($PSBoundParameters.ContainsKey('PrePush')) {
    if (-not $PrePush -or $PrePush.StartsWith('-')) { Stop-Scan "invalid remote name" }  # must not reach git log as an option
    $plus = @(); $minus = @()
    foreach ($s in ([Console]::In.ReadToEnd() -split "\r?\n")) {
        if (-not $s.Trim()) { continue }
        $p = $s -split ' '
        if ($p.Count -ne 4 -or $p[1] -notmatch '^[0-9a-f]{40,64}$' -or $p[3] -notmatch '^[0-9a-f]{40,64}$') { Stop-Scan "could not parse pre-push input" }
        if ($p[1] -match '^0+$') { continue }  # ref deletion: no commits are sent
        $plus += $p[1]
        if ($p[3] -notmatch '^0+$') { G cat-file -e "$($p[3])^{commit}" 2>$null; if ($LASTEXITCODE -eq 0) { $minus += "^$($p[3])" } }
        if ((G cat-file -t $p[1]) -eq 'tag') { Scan "tag $($p[0])" ((G cat-file tag $p[1]) -join "`n") }  # tagger + message
    }
    # new branch/tag: every commit not on <remote>; after --not a ^ flips back, so the minus list comes first
    if ($plus) { $range = @($plus + $minus + @('--not', "--remotes=$PrePush")) }
} else {
  & git @gs -C $root rev-parse --verify -q HEAD 2>$null | Out-Null
  if ($LASTEXITCODE -eq 0) {
    $up = & git @gs -C $root rev-parse --abbrev-ref --symbolic-full-name '@{u}' 2>$null
    # -Quick: branches + tags + HEAD not on the TARGET remote (covers git push <other-branch>/--tags); commits on another remote are scanned too
    if ($Quick) {
        $t = $Remote
        if (-not $PSBoundParameters.ContainsKey('Remote')) {  # git's default push remote
            $b = G symbolic-ref --short -q HEAD 2>$null
            $t = @("branch.$b.pushRemote", 'remote.pushDefault', "branch.$b.remote") | ForEach-Object { G config --get $_ 2>$null } | Select-Object -First 1
            if (-not $t) { $t = 'origin' }
        }
        # only a configured remote without glob characters is excluded; anything else excludes nothing (scans more)
        $notTarget = if ($t -and $t -notmatch '[*?\[\\]' -and (G config --get "remote.$t.url" 2>$null)) { @('--not', "--remotes=$t") } else { @() }
    }
    # upstream name comes from .git/config: --end-of-options keeps a name like '--output=x' from becoming a git log option
    $range = @(if ($Quick) { @('HEAD', '--branches', '--tags') + $notTarget } elseif ($LASTEXITCODE -eq 0 -and $up) { @('--end-of-options', "$up..HEAD") } else { @('HEAD', '--not', '--remotes') })  # @(): a single element must not be splatted into characters
  }
}
if ($range) {
    # random marker per run: a commit message line cannot fake the end of the message block
    $mk = '@@' + [guid]::NewGuid().ToString('N')
    $h = ''; $mode = ''; $file = ''; $no = 0
    $added = New-Object 'System.Collections.Generic.HashSet[string]'  # commits with added lines: gitleaks must scan at least these
    # --text: -diff/binary files as text; --root: root commit; first-parent: merge resolution (evil merge) too
    foreach ($s in (G log -p --text --root --diff-merges=first-parent --no-color --no-ext-diff --no-textconv --format="$mk C %h%n$mk A %an <%ae> / %cn <%ce>%n%B$mk E" @range)) {
        if ($s.StartsWith("$mk C ")) { $h = $s.Substring($mk.Length + 3); $mode = 'message'; continue }
        if ($s.StartsWith("$mk A ")) { Scan "commit $h (author)" $s.Substring($mk.Length + 3); continue }
        if ($mode -eq 'message') { if ($s -eq "$mk E") { $mode = 'header' } else { Scan "commit $h (message)" $s }; continue }
        if ($s.StartsWith('diff --git ')) { $mode = 'header'; Scan "commit $h (file name)" $s.Substring(11); continue }  # empty/renamed files have no +++, the header is always there
        if ($mode -eq 'header') {
            if ($s.StartsWith('+++ ')) { $file = $s.Substring(4).TrimEnd("`t") -replace '^b/', '' }  # git appends a tab to names with spaces
            elseif ($s -match '^@@ -\d+(,\d+)? \+(\d+)') { $no = [int]$Matches[2]; $mode = 'hunk' }
            continue
        }
        # hunk: '+++ x' here is an added line '++ x', not a file header
        if ($s -match '^@@ -\d+(,\d+)? \+(\d+)') { $no = [int]$Matches[2]; continue }
        if ($s.StartsWith('+')) { [void]$added.Add($h); Scan "commit ${h}:${file}:$no" $s.Substring(1) $rules $file; $no++ }
        elseif ($s.StartsWith(' ')) { $no++ }
    }
    if ($LASTEXITCODE -ne 0) { Stop-Scan "git log failed (code $LASTEXITCODE); scan incomplete" }  # must not end as a silent CLEAN
}

# 3) Optional gitleaks over the same range. The Claude hook's own 50 s budget kills this whole script, so the total stays under it.
if ($range) {
    $gl = Get-Command gitleaks -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $gl) { Write-Output 'NOTE: gitleaks not found on PATH; only built-in rules were used (recommended: winget install --id Gitleaks.Gitleaks -e)' }
    else {
        # gitleaks splits --log-opts on spaces and the whole line is one quoted string: only plain revisions pass, anything else fails closed
        $glRange = foreach ($a in $range) {
            if ($a -eq '--end-of-options') { continue }
            # pushing to a URL/path (spaces, C:\x\): it matches no remote-tracking ref anyway; a trailing \ would break the quoting
            if ($a -match '^--remotes=.*[\s"\\]') { continue }
            if ($a -match '[\s"\\]|^-(?!-(not|branches|tags|remotes(=\S+)?)$)') { Stop-Scan 'unexpected revision argument for gitleaks; scan incomplete' }
            $a
        }
        # source = the .git folder: gitleaks also reads <source>/.gitleaksignore, which must not come from the work tree
        $gitDir = G rev-parse --absolute-git-dir
        if ($LASTEXITCODE -ne 0 -or -not $gitDir) { Stop-Scan 'git dir not found; scan incomplete' }
        $si = New-Object System.Diagnostics.ProcessStartInfo $gl.Source
        $si.UseShellExecute = $false
        $si.RedirectStandardError = $true; $si.RedirectStandardOutput = $true
        $si.EnvironmentVariables['GIT_NO_REPLACE_OBJECTS'] = '1'
        # repo config must not run code here either: no textconv / external diff / signature program; first-parent: same diffs as section 2
        # repo content must not silence it: fixed config, ignore file from the install folder, gitleaks:allow comments ignored
        $si.Arguments = 'git --log-opts="--root --text --diff-merges=first-parent --no-ext-diff --no-textconv --no-show-signature {0}" --config "{3}" --gitleaks-ignore-path "{4}" --ignore-gitleaks-allow --redact --no-banner --no-color --log-level info --exit-code 3 --timeout {1} "{2}"' -f ($glRange -join ' '), $GitleaksTimeout, $gitDir, (Join-Path $PSScriptRoot 'gitleaks-default.toml'), $PSScriptRoot
        $p = [System.Diagnostics.Process]::Start($si)
        $eo = $p.StandardError.ReadToEndAsync(); $so = $p.StandardOutput.ReadToEndAsync()  # async: a full pipe must not hang it
        if (-not $p.WaitForExit(($GitleaksTimeout + 5) * 1000)) { & taskkill.exe /T /F /PID $p.Id 2>&1 | Out-Null; Stop-Scan 'gitleaks timed out; scan incomplete' }
        $log = $eo.Result + "`n" + $so.Result
        # gitleaks exits 0 with 'no leaks found' even when its git log failed: its own ERR lines and commit count are checked too
        $err = [regex]::Match($log, '(?m)^.*\b(ERR|FTL)\b.*$')
        if ($err.Success) { Stop-Scan "gitleaks reported an error; scan incomplete: $($err.Value.Substring(0, [Math]::Min(300, $err.Value.Length)))" }
        $cm = [regex]::Match($log, '(\d+) commits scanned')
        if (-not $cm.Success -or [int]$cm.Groups[1].Value -lt $added.Count) { Stop-Scan "gitleaks scanned fewer commits than expected ($($added.Count)); scan incomplete" }
        if ($p.ExitCode -eq 3) { $findings.Add('gitleaks: leaks found in the pushed commits (details: gitleaks git -v)') }
        elseif ($p.ExitCode -ne 0) { Stop-Scan "gitleaks failed (code $($p.ExitCode)); scan incomplete" }
    }
}

if ($findings.Count) { $findings; Write-Output "FINDINGS: $($findings.Count) (do not push; fix it or clean the history)"; exit 1 }
Write-Output 'CLEAN'
exit 0
