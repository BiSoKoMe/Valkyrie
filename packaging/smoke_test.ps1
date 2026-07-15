<#
.SYNOPSIS
  Smoke-test the frozen executables in dist/Valkyrie before packaging.

  Proves each of the four exes launches on a clean Windows Python-free path and
  responds correctly, catching PyInstaller hidden-import / missing-DLL problems
  before we spend time building the installer.
#>
[CmdletBinding()]
param(
  [string]$DistDir = "dist/Valkyrie"
)
$ErrorActionPreference = "Stop"

function Assert($cond, $msg) {
  if (-not $cond) { Write-Error "SMOKE FAIL: $msg"; exit 1 }
  Write-Host "  [OK] $msg"
}

$cli     = Join-Path $DistDir "ValkyrieCLI.exe"
$svc     = Join-Path $DistDir "ValkyrieService.exe"
$ui      = Join-Path $DistDir "Valkyrie.exe"
$updater = Join-Path $DistDir "ValkyrieUpdater.exe"

Write-Host "== presence =="
Assert (Test-Path $cli)     "ValkyrieCLI.exe present"
Assert (Test-Path $svc)     "ValkyrieService.exe present"
Assert (Test-Path $ui)      "Valkyrie.exe present"
Assert (Test-Path $updater) "ValkyrieUpdater.exe present"

Write-Host "== CLI runs without Python =="
$ver = & $cli version 2>&1
Assert ($LASTEXITCODE -eq 0) "CLI 'version' exit 0"
Assert ($ver -match "Valkyrie") "CLI 'version' prints product name"

# doctor returns the number of failed checks; just prove it executes.
& $cli doctor | Out-Null
Assert ($LASTEXITCODE -ge 0) "CLI 'doctor' executes"

$scan = & $cli scan doubleclick.net --json 2>&1
Assert ($LASTEXITCODE -eq 2) "CLI 'scan' blocks a known tracker (exit 2)"

Write-Host "== updater runs =="
& $updater --check | Out-Null
Assert ($LASTEXITCODE -eq 11) "Updater '--check' reports no channel configured (exit 11)"

Write-Host "== service exe responds to unknown-arg without crashing =="
& $svc bogus 2>&1 | Out-Null
Assert ($LASTEXITCODE -eq 2) "Service exe rejects unknown arg cleanly (exit 2)"

Write-Host "== UI can actually start its native window =="
# Prove the frozen build can create a window: the SPA is bundled AND pywebview +
# its bundled-Chromium (Qt WebEngine) backend import. Run it through the *console* CLI (Valkyrie
# is windowed — no stdout/exit code), which shares the same frozen runtime, so
# the diagnosis is visible and the exit code reliable.
$uicheck = & $cli ui-selfcheck 2>&1
Write-Host ($uicheck -join "`n")
Assert ($LASTEXITCODE -eq 0) "UI self-check passes (native window can start)"

Write-Host "Smoke test passed."
exit 0
