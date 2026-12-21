# Pre-push scan for personal data and secrets: tracked files + unpushed commits (diff, message, author/committer).
# Usage: powershell -NoProfile -ExecutionPolicy Bypass -File push_scan.ps1 [-Path <repo>] [-List <blocklist.txt>] [-Quick [-Remote <target>]] [-PrePush <remote>]
# -Quick (Claude Code PreToolUse hook): tracked files are skipped; branch/tag/HEAD commits not yet on the target remote are scanned.
#   Target: -Remote (the push command's remote), else git's default push remote. A URL/path equal to a configured remote's url (not pushurl) counts as that remote; any other URL/path -> nothing excluded.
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
# Output lines split on LF only (like push_scan.py): PowerShell's own reading also splits on a lone CR, and the text after it
# would lose its '+' prefix and go unscanned. Exit code in $gitCode. Absolute git path: no lookup in the current (repo) folder.
function G-Lines {
    $si = New-Object System.Diagnostics.ProcessStartInfo (Get-Command git -CommandType Application | Select-Object -First 1).Source
    # Windows command-line quoting (CommandLineToArgvW rules)
    $si.Arguments = (@($gs + @('-C', $root) + $args) | ForEach-Object { if ($_ -and $_ -notmatch '[\s"]') { $_ } else { '"' + ($_ -replace '(\\*)"', '$1$1\"' -replace '(\\+)$', '$1$1') + '"' } }) -join ' '
    $si.UseShellExecute = $false; $si.RedirectStandardOutput = $true; $si.StandardOutputEncoding = New-Object System.Text.UTF8Encoding $false
    $p = [System.Diagnostics.Process]::Start($si); $o = $p.StandardOutput.ReadToEnd(); $p.WaitForExit(); $script:gitCode = $p.ExitCode
    $o = $o -replace '\r?\n\z', ''
    if ($o) { $o -split '\r?\n' }
}

# Built-in rules live in patterns.json, shared with push_scan.py (Linux/macOS) so the two scanners cannot drift apart
try {
    $cfg = [System.IO.File]::ReadAllText((Join-Path $PSScriptRoot 'patterns.json'), [System.Text.Encoding]::UTF8) | ConvertFrom-Json
    $patterns = [ordered]@{}; foreach ($r in $cfg.rules) { $patterns[[string]$r.name] = [string]$r.re }
    $allowedEmail = [string]$cfg.allowedEmail
    if (-not $patterns.Count -or -not $allowedEmail) { throw 'empty' }
    $rules = foreach ($k in $patterns.Keys) { [pscustomobject]@{ Name = $k; Re = [regex]::new($patterns[$k]); Listed = $false } }
    [void][regex]::new($allowedEmail)
} catch { Stop-Scan "patterns.json missing or broken next to the scanner; reinstall" }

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

# 2b) Blobs added by the pushed commits that git log shows only as compressed bytes: their text is extracted and scanned here.
#   ZIP (docx/xlsx/pptx/odt/zip...; found by content, not by extension): entry names + text entries, XML also with tags removed
#   (Word splits one word over several tags). PNG: tEXt/zTXt/iTXt/eXIf chunks (author, XMP, paths).
#   A broken, encrypted or oversized ZIP/PNG is a finding, not a silent pass: the push is blocked and the file is named.
#   '!<repo>/<path>' in the blocklist accepts that file (its blocklist matches are muted too; secret rules still run).
# shortcut: nested archives, JPEG/PDF and OLE files (.doc, password-protected Office) are not read; add a reader here if they matter.
$MaxBlob = 50MB; $MaxEntry = 16MB; $MaxTotal = 64MB; $MaxEntries = 10000  # zip bomb limits: decompressed bytes are counted, headers are not trusted
Add-Type -AssemblyName System.IO.Compression
function Read-Exact($s, [long]$n) {
    $b = New-Object byte[] $n; $o = 0
    while ($o -lt $n) { $r = $s.Read($b, $o, $n - $o); if ($r -le 0) { Stop-Scan 'git cat-file ended early; scan incomplete' }; $o += $r }
    , $b
}
function Read-Capped($s, [long]$cap) {
    $ms = New-Object System.IO.MemoryStream; $buf = New-Object byte[] 65536
    while (($r = $s.Read($buf, 0, $buf.Length)) -gt 0) { if ($ms.Length + $r -gt $cap) { throw 'size limit exceeded (possible zip bomb)' }; $ms.Write($buf, 0, $r) }
    , $ms.ToArray()
}
function Inflate([byte[]]$d, [int]$at, [long]$cap) {  # zlib stream at $at: 2-byte header, then deflate
    if ($at + 2 -gt $d.Length) { throw 'bad compressed PNG text' }
    $z = New-Object System.IO.Compression.DeflateStream((New-Object System.IO.MemoryStream($d, ($at + 2), ($d.Length - $at - 2))), ([System.IO.Compression.CompressionMode]::Decompress))
    try { , (Read-Capped $z $cap) } finally { $z.Dispose() }
}
function Scan-Extracted([string]$where, [string]$t, [string]$file) {
    if ($t -match '^\s*<') { $t += "`n" + [System.Net.WebUtility]::HtmlDecode(($t -replace '<[^>]*>', '')) }
    Scan $where $t $rules $file
}
function Read-Zip([byte[]]$b, [string]$where, [string]$file) {
    $za = New-Object System.IO.Compression.ZipArchive((New-Object System.IO.MemoryStream(, $b)), ([System.IO.Compression.ZipArchiveMode]::Read))
    try {
        if ($za.Entries.Count -gt $MaxEntries) { throw "more than $MaxEntries entries" }
        $left = $MaxTotal
        foreach ($e in $za.Entries) {
            Scan "$where!$($e.FullName) (entry name)" $e.FullName $rules $file
            if ($e.FullName.EndsWith('/')) { continue }
            $s = $e.Open(); try { $x = Read-Capped $s ([Math]::Min($MaxEntry, $left)) } finally { $s.Dispose() }
            $left -= $x.Length
            $t = (New-Object System.IO.StreamReader((New-Object System.IO.MemoryStream(, $x)), [System.Text.Encoding]::UTF8, $true)).ReadToEnd()
            if (-not $t.Contains([char]0)) { Scan-Extracted "$where!$($e.FullName)" $t $file }  # NUL: binary entry (image...)
        }
    } finally { $za.Dispose() }
}
function Read-Png([byte[]]$b, [string]$where, [string]$file) {
    $latin = [System.Text.Encoding]::GetEncoding(28591); $i = 8; $left = $MaxTotal
    while ($true) {
        if ($i + 12 -gt $b.Length) { throw 'truncated PNG (no IEND)' }
        $len = ([long]$b[$i] -shl 24) -bor ([long]$b[$i + 1] -shl 16) -bor ([long]$b[$i + 2] -shl 8) -bor [long]$b[$i + 3]
        $type = [System.Text.Encoding]::ASCII.GetString($b, $i + 4, 4); $p = $i + 8
        if ($p + $len + 4 -gt $b.Length) { throw "truncated PNG chunk $type" }
        if ($type -eq 'IEND') { return }
        if ($type -in 'tEXt', 'zTXt', 'iTXt', 'eXIf') {
            $d = New-Object byte[] $len; [Array]::Copy($b, $p, $d, 0, $len)
            $k = [Array]::IndexOf($d, [byte]0)
            $head = $d.Length; $body = ''
            if ($type -eq 'zTXt') {
                if ($k -lt 0) { throw 'bad zTXt chunk' }
                $head = $k; $x = Inflate $d ($k + 2) $left; $left -= $x.Length; $body = $latin.GetString($x)
            } elseif ($type -eq 'iTXt') {
                if ($k -lt 0 -or $k + 3 -gt $d.Length) { throw 'bad iTXt chunk' }
                $l = [Array]::IndexOf($d, [byte]0, $k + 3); $tk = if ($l -ge 0) { [Array]::IndexOf($d, [byte]0, $l + 1) } else { -1 }
                if ($tk -lt 0) { throw 'bad iTXt chunk' }
                $head = $tk + 1
                if ($d[$k + 1] -eq 1) { $x = Inflate $d $head $left; $left -= $x.Length } else { $x = New-Object byte[] ($d.Length - $head); [Array]::Copy($d, $head, $x, 0, $x.Length) }
                $body = [System.Text.Encoding]::UTF8.GetString($x)
            }
            # keyword/language (+ whole tEXt/eXIf data) as Latin-1 with NULs as spaces, then the decoded text
            Scan-Extracted "$where ($type)" (($latin.GetString($d, 0, $head) -replace "`0", ' ') + "`n" + $body) $file
        }
        $i = $p + $len + 4
    }
}
function Scan-Blobs($list) {
    $ErrorActionPreference = 'Stop'  # a .NET error inside a reader must reach the catch below, never be skipped
    # absolute git path: a bare 'git' in ProcessStartInfo would also be looked up in the current (repo) folder
    $si = New-Object System.Diagnostics.ProcessStartInfo (Get-Command git -CommandType Application | Select-Object -First 1).Source
    $si.Arguments = ($gs -join ' ') + " -C `"$root`" cat-file --batch"
    $si.UseShellExecute = $false; $si.RedirectStandardInput = $true; $si.RedirectStandardOutput = $true
    # .NET Framework builds the stdin writer from Console.InputEncoding with AutoFlush on: on a UTF-8 (65001) console it sends a BOM
    # before the first sha and git answers "missing". Same code page without BOM, restored after the start.
    $ie = [Console]::InputEncoding
    if ($ie.CodePage -eq 65001 -and $ie.GetPreamble().Length) { [Console]::InputEncoding = New-Object System.Text.UTF8Encoding $false }
    try { $p = [System.Diagnostics.Process]::Start($si) } finally { if ([Console]::InputEncoding -ne $ie) { [Console]::InputEncoding = $ie } }
    $out = $p.StandardOutput.BaseStream
    try {
        foreach ($x in $list) {
            $h, $file, $sha = $x
            $p.StandardInput.Write("$sha`n"); $p.StandardInput.Flush()  # one object at a time: cat-file flushes after each
            $hdr = New-Object System.Collections.Generic.List[byte]
            while (($c = $out.ReadByte()) -ne 10) { if ($c -lt 0) { Stop-Scan 'git cat-file ended early; scan incomplete' }; $hdr.Add($c) }
            $f = [System.Text.Encoding]::ASCII.GetString($hdr.ToArray()) -split ' '
            if ($f.Count -ne 3 -or $f[1] -ne 'blob') { Stop-Scan "could not read blob $sha; scan incomplete" }
            $size = [long]$f[2]
            $b = Read-Exact $out ([Math]::Min($size, $(if ($size -gt $MaxBlob) { 8 } else { $size })))
            for ($rest = $size - $b.Length; $rest -gt 0; $rest -= $n) { $n = (Read-Exact $out ([Math]::Min($rest, 1MB))).Length }
            [void](Read-Exact $out 1)  # LF after the content
            $kind = if ($b.Length -ge 4 -and $b[0] -eq 0x50 -and $b[1] -eq 0x4B -and $b[2] -eq 3 -and $b[3] -eq 4) { 'ZIP' } elseif ($b.Length -ge 8 -and [BitConverter]::ToUInt64($b, 0) -eq 0x0A1A0A0D474E5089) { 'PNG' }
            if (-not $kind) { continue }
            $where = "commit ${h}:$file"
            try {
                if ($size -gt $MaxBlob) { throw "larger than $($MaxBlob / 1MB) MB" }
                if ($kind -eq 'ZIP') { Read-Zip $b $where $file } else { Read-Png $b $where $file }
            } catch {
                if (-not $exempt.Contains($file)) { $findings.Add("${where}: unreadable $kind, not scanned ($($_.Exception.Message -replace '\s+', ' '))") }
            }
        }
    } finally { $p.StandardInput.Close(); if (-not $p.WaitForExit(5000)) { $p.Kill() } }
}

# Push target given as a URL/path that is exactly a configured remote's url -> that remote's name: its tracking refs came
# from the same place. Not pushurl: tracking refs are fetched from url, which may be another (private) repo. Anything else stays as given (matches no tracking ref, so nothing is excluded = full history).
# shortcut: exact string match only (no insteadOf rewrite, no trailing .git or / normalising); add it if such pushes get denied.
function Remote-Name([string]$t) {
    if (-not $t -or (G config --get "remote.$t.url" 2>$null)) { return $t }
    foreach ($l in @(G config --get-regexp '^remote\..+\.url$' 2>$null)) {
        $k, $v = $l -split ' ', 2  # key has no space, the value may
        if ($v -ceq $t -and $k -match '^remote\.([^*?\[\\]+)\.url$') { return $Matches[1] }
    }
    $t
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
    if ($plus) { $range = @($plus + $minus + @('--not', "--remotes=$(Remote-Name $PrePush)")) }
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
        $t = Remote-Name $t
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
    $blobs = New-Object System.Collections.Generic.List[object]; $seen = New-Object 'System.Collections.Generic.HashSet[string]'  # new blobs for section 2b
    # --text: -diff/binary files as text; --root: root commit; first-parent: merge resolution (evil merge) too; --raw: blob ids
    foreach ($s in (G-Lines log -p --raw --no-abbrev --text --root --diff-merges=first-parent --no-color --no-ext-diff --no-textconv --format="$mk C %h%n$mk A %an <%ae> / %cn <%ce>%n%B$mk E" @range)) {
        if ($s.StartsWith("$mk C ")) { $h = $s.Substring($mk.Length + 3, 12); $mode = 'message'; continue }  # --no-abbrev (full blob ids) also lengthens %h
        if ($s.StartsWith("$mk A ")) { Scan "commit $h (author)" $s.Substring($mk.Length + 3); continue }
        if ($mode -eq 'message') { if ($s -eq "$mk E") { $mode = 'header' } else { Scan "commit $h (message)" $s }; continue }
        if ($s.StartsWith('diff --git ')) { $mode = 'header'; Scan "commit $h (file name)" $s.Substring(11); continue }  # empty/renamed files have no +++, the header is always there
        if ($mode -eq 'header') {
            if ($s -match '^:\d{6} (\d{6}) \S+ ([0-9a-f]{40,64}) \S+\t(?:.*\t)?(.*)$') {  # raw line; rename/copy: last path is the new one
                if ($Matches[1] -ne '000000' -and $Matches[1] -ne '160000' -and $seen.Add($Matches[2])) { $blobs.Add(@($h, $Matches[3], $Matches[2])) }
            }
            elseif ($s.StartsWith('+++ ')) { $file = $s.Substring(4).TrimEnd("`t") -replace '^b/', '' }  # git appends a tab to names with spaces
            elseif ($s -match '^@@ -\d+(,\d+)? \+(\d+)') { $no = [int]$Matches[2]; $mode = 'hunk' }
            continue
        }
        # hunk: '+++ x' here is an added line '++ x', not a file header
        if ($s -match '^@@ -\d+(,\d+)? \+(\d+)') { $no = [int]$Matches[2]; continue }
        if ($s.StartsWith('+')) { [void]$added.Add($h); Scan "commit ${h}:${file}:$no" $s.Substring(1) $rules $file; $no++ }
        elseif ($s.StartsWith(' ')) { $no++ }
    }
    if ($gitCode -ne 0) { Stop-Scan "git log failed (code $gitCode); scan incomplete" }  # must not end as a silent CLEAN
    if ($blobs.Count) { Scan-Blobs $blobs }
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
        # -Force: a hidden file counts too. gitleaks has no switch to skip this file, so its presence stops the scan
        if (Get-ChildItem -LiteralPath $gitDir -Force -Filter '.gitleaksignore') { Stop-Scan ".gitleaksignore can hide gitleaks findings; move its lines to the install folder's .gitleaksignore and remove it from $gitDir" }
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
