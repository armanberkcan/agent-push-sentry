# Runs every test. Run: powershell -NoProfile -ExecutionPolicy Bypass -File tests\run_tests.ps1
& powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'test_push_scan.ps1')
if ($LASTEXITCODE -ne 0) { Write-Output 'FAIL: test_push_scan.ps1'; exit 1 }
& powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'test_push_scan.ps1') -Python  # push_scan.py == push_scan.ps1
if ($LASTEXITCODE -ne 0) { Write-Output 'FAIL: test_push_scan.ps1 -Python'; exit 1 }
& py -3 -I (Join-Path $PSScriptRoot 'test_hook.py')
if ($LASTEXITCODE -ne 0) { Write-Output 'FAIL: test_hook.py'; exit 1 }
& powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'test_install.ps1')
if ($LASTEXITCODE -ne 0) { Write-Output 'FAIL: test_install.ps1'; exit 1 }
& sh (Join-Path $PSScriptRoot 'test_install.sh').Replace('\', '/')  # install.sh/uninstall.sh (fakes uname=Linux on Windows)
if ($LASTEXITCODE -ne 0) { Write-Output 'FAIL: test_install.sh'; exit 1 }
Write-Output 'OK: all tests passed'
