<#
    Valkyrie — one-command Windows installer build.

    Produces  dist\ValkyrieSetup.exe  from a clean checkout. The resulting
    installer needs NO Python on the end user's machine.

    Usage (from the repo root, on Windows):
        .\build_installer.ps1
        .\build_installer.ps1 -SkipDeps           # deps already installed
        .\build_installer.ps1 -SignCmd "signtool sign /a /fd sha256 /tr http://ts /td sha256"

    Requires on the BUILD machine only: Python 3.10+ and Inno Setup 6 (iscc.exe).
#>
[CmdletBinding()]
param(
    [string]$Python  = "python",
    [string]$SignCmd = "",     # optional: command used to Authenticode-sign each artifact
    [switch]$SkipDeps
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Definition
Set-Location $Root
Write-Host "== Valkyrie installer build ==" -ForegroundColor Cyan

function Sign([string]$path) {
    if ($SignCmd -ne "") {
        Write-Host "Signing $path" -ForegroundColor Yellow
        & cmd /c "$SignCmd `"$path`""
        if ($LASTEXITCODE -ne 0) { throw "Signing failed for $path" }
    }
}

# 1. Build dependencies (into the active interpreter / venv).
if (-not $SkipDeps) {
    & $Python -m pip install --upgrade pip
    & $Python -m pip install -r requirements_modular.txt
    & $Python -m pip install pyinstaller pywin32 websockets
    & $Python -m pip install cryptography anthropic   # optional extras (bundled if present)
}

# 2. Clean previous outputs.
Remove-Item -Recurse -Force build, dist -ErrorAction SilentlyContinue

# 3. PyInstaller -> dist\Valkyrie\ (Valkyrie.exe + ValkyrieService.exe + _internal)
& $Python -m PyInstaller --clean --noconfirm packaging\valkyrie_app.spec
foreach ($exe in @("Valkyrie.exe", "ValkyrieService.exe")) {
    if (-not (Test-Path "dist\Valkyrie\$exe")) { throw "PyInstaller did not produce dist\Valkyrie\$exe" }
    Sign "dist\Valkyrie\$exe"
}

# 4. Locate the Inno Setup compiler.
$iscc = (Get-Command iscc.exe -ErrorAction SilentlyContinue).Source
if (-not $iscc) {
    foreach ($p in @("${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
                     "${env:ProgramFiles}\Inno Setup 6\ISCC.exe")) {
        if (Test-Path $p) { $iscc = $p; break }
    }
}
if (-not $iscc) { throw "Inno Setup 6 (iscc.exe) not found. Install it:  choco install innosetup -y" }

# 5. Compile the installer -> dist\ValkyrieSetup.exe
& $iscc "installer\valkyrie.iss"
if (-not (Test-Path "dist\ValkyrieSetup.exe")) { throw "Inno Setup did not produce dist\ValkyrieSetup.exe" }
Sign "dist\ValkyrieSetup.exe"

Write-Host "`n== Build complete ==" -ForegroundColor Green
Write-Host "  Installer : dist\ValkyrieSetup.exe"
Write-Host "  App bundle: dist\Valkyrie\"
