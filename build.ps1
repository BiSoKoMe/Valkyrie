<#
.SYNOPSIS
  Build Valkyrie locally on your own Windows PC — no GitHub, no waiting, no
  re-downloading a 224 MB artifact.

.DESCRIPTION
  One command turns the source in this folder into a working build. Three speeds:

    .\build.ps1                 # full build  -> dist\ValkyrieSetup.exe (installer)
    .\build.ps1 -FreezeOnly     # app only    -> dist\Valkyrie\Valkyrie.exe (no installer)
    .\build.ps1 -FreezeOnly -Run  # build the app AND launch it immediately

  Handy flags:
    -SkipDeps     skip the pip install step (fast; use after the first build)
    -Run          after building, launch dist\Valkyrie\Valkyrie.exe to test now

  TESTING WITHOUT REINSTALLING
  You do NOT have to run the installer every time. After -FreezeOnly, just run
  dist\Valkyrie\Valkyrie.exe directly — it's the real packaged app. Only build the
  full ValkyrieSetup.exe when you want to test the actual install experience.

.NOTES
  First run installs the Python toolchain into .venv (a few minutes, one time).
  Requires: Python 3.11 (https://python.org). Inno Setup is auto-installed via
  winget if you build the full installer and it's missing.
#>
[CmdletBinding()]
param(
  [switch]$FreezeOnly,
  [switch]$SkipDeps,
  [switch]$Run
)
$ErrorActionPreference = "Stop"
$repo = $PSScriptRoot
Set-Location $repo

function Say($m) { Write-Host "`n== $m ==" -ForegroundColor Cyan }

# --- 1. Python + venv -------------------------------------------------------
Say "Python & virtual environment"
$py = $null
foreach ($cand in @("py -3.11", "py -3", "python")) {
  $exe, $exeArgs = $cand.Split(" ", 2)
  if (Get-Command $exe -ErrorAction SilentlyContinue) { $py = $cand; break }
}
if (-not $py) { Write-Error "Python not found. Install Python 3.11 from https://python.org and re-run."; exit 1 }

$venv = Join-Path $repo ".venv"
if (-not (Test-Path (Join-Path $venv "Scripts\python.exe"))) {
  Write-Host "creating .venv ..."
  iex "$py -m venv `"$venv`""
}
$vpy = Join-Path $venv "Scripts\python.exe"
Write-Host "using $vpy"

# --- 2. Dependencies --------------------------------------------------------
if (-not $SkipDeps) {
  Say "Dependencies (one-time; a few minutes the first run)"
  & $vpy -m pip install --upgrade pip
  & $vpy -m pip install -e ".[service,ui,win,package,dev]"
} else {
  Say "Skipping dependency install (-SkipDeps)"
}

# --- 3. Build environment check --------------------------------------------
Say "Build environment check"
& $vpy packaging/build.py --check

# --- 4. Assets (icon + version resource) -----------------------------------
Say "Generating build assets"
& $vpy packaging/assets/make_assets.py

# --- 5. Freeze the four executables (PyInstaller) ---------------------------
Say "Freezing executables (PyInstaller) — this is the slow step"
& $vpy packaging/build.py --freeze
if ($LASTEXITCODE -ne 0) { Write-Error "freeze failed"; exit 1 }

$appExe = Join-Path $repo "dist\Valkyrie\Valkyrie.exe"
Write-Host "`nApp built: $appExe" -ForegroundColor Green

# --- 6. Installer (optional) ------------------------------------------------
if (-not $FreezeOnly) {
  Say "Locating Inno Setup (ISCC)"
  $iscc = (Get-Command iscc -ErrorAction SilentlyContinue).Source
  if (-not $iscc) {
    foreach ($p in @(
      "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
      "${env:ProgramFiles}\Inno Setup 6\ISCC.exe")) {
      if (Test-Path $p) { $iscc = $p; break }
    }
  }
  if (-not $iscc) {
    Write-Host "Inno Setup not found — installing via winget ..."
    winget install --id JRSoftware.InnoSetup -e --accept-source-agreements --accept-package-agreements
    foreach ($p in @(
      "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
      "${env:ProgramFiles}\Inno Setup 6\ISCC.exe")) {
      if (Test-Path $p) { $iscc = $p; break }
    }
  }
  if (-not $iscc) {
    Write-Error "Inno Setup 6 is required for the installer. Install it from https://jrsoftware.org/isdl.php then re-run, or use -FreezeOnly."
    exit 1
  }
  # Make iscc discoverable to packaging/build.py (which uses shutil.which).
  $env:Path = (Split-Path $iscc) + ";" + $env:Path

  Say "Building installer (ValkyrieSetup.exe)"
  & $vpy packaging/build.py --installer
  if ($LASTEXITCODE -ne 0) { Write-Error "installer build failed"; exit 1 }

  $setup = Join-Path $repo "dist\ValkyrieSetup.exe"
  if (Test-Path $setup) {
    Write-Host "`nInstaller built: $setup" -ForegroundColor Green
  } else {
    $found = Get-ChildItem -Recurse -Filter ValkyrieSetup.exe -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($found) { Write-Host "`nInstaller built: $($found.FullName)" -ForegroundColor Green }
    else { Write-Error "ValkyrieSetup.exe not produced"; exit 1 }
  }
}

# --- 7. Optional: launch the app now ---------------------------------------
if ($Run) {
  Say "Launching the app"
  if (Test-Path $appExe) { Start-Process $appExe }
  else { Write-Warning "app exe not found at $appExe" }
}

Write-Host "`nDone." -ForegroundColor Green
