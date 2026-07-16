<#
.SYNOPSIS
  Run the Valkyrie desktop app straight from source — the fastest loop.

.DESCRIPTION
  Renders the real desktop window (Qt WebEngine) with the real SPA, reading
  valkyrie\web\app\* off disk. No PyInstaller freeze, no installer, no reinstall.
  Edit the UI (app.js / app.css / index.html) or Python, close the window, re-run.

  Live data + START/STOP need the ValkyrieShield service installed (build the
  installer once with .\build.ps1). Without it the window still renders fully so
  you can iterate on layout, styling and flows — it just shows "not protected".

  First time only: run .\build.ps1 -FreezeOnly once to install dependencies, or
  run:  .venv\Scripts\python -m pip install -e ".[ui,win]"
#>
[CmdletBinding()]
param([switch]$Intro)
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

$vpy = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"
if (-not (Test-Path $vpy)) {
  Write-Error "No .venv yet. Run .\build.ps1 -FreezeOnly once first (installs dependencies)."
  exit 1
}

$argv = @("-m", "valkyrie.apps.ui")
if ($Intro) { $argv += "--intro" }   # force the first-launch cinematic to preview it

Write-Host "Launching desktop app from source (close the window to stop)..." -ForegroundColor Cyan
& $vpy @argv
