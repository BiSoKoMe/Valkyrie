<#
.SYNOPSIS
  Validate ValkyrieSetup.exe on a real Windows machine: clean install, service
  registration + recovery + auto-start, filesystem layout, Installed-Apps entry,
  Start-menu entry, the four executables running Python-free, upgrade/reinstall,
  and clean uninstall.

.NOTES
  Must run elevated (it installs a service and writes to Program Files). GitHub's
  windows-latest runner is elevated. Sets VALKYRIE_SAFE_MODE=1 machine-wide so the
  auto-started service does NOT reconfigure the runner's DNS/firewall.

  Reboot survival is proven structurally (service START_TYPE = AUTO_START, below)
  rather than by an in-job reboot, which CI cannot do mid-run. Cross-version
  rollback logic is covered by tests/deploy/test_updater_app.py; here we validate
  reinstall/upgrade over an existing install.
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory=$true)][string]$SetupExe,
  [string]$ReportDir = "packaging/reports"
)
$ErrorActionPreference = "Stop"
$service = "ValkyrieShield"
$installDir = "C:\Program Files\Valkyrie"
$programData = "C:\ProgramData\Valkyrie"
$fails = 0
$results = @()

function Check($name, $cond, [switch]$Soft) {
  $ok = [bool]$cond
  $status = if ($ok) { "PASS" } elseif ($Soft) { "WARN" } else { "FAIL" }
  if (-not $ok -and -not $Soft) { $script:fails++ }
  $script:results += [pscustomobject]@{ check = $name; status = $status }
  Write-Host ("  [{0}] {1}" -f $status, $name)
}

New-Item -ItemType Directory -Force -Path $ReportDir | Out-Null

Write-Host "== pre: safe mode (no host network changes during validation) =="
[System.Environment]::SetEnvironmentVariable("VALKYRIE_SAFE_MODE", "1", "Machine")

Write-Host "== 1. clean install (silent) =="
$log = Join-Path $ReportDir "install.log"
$p = Start-Process -FilePath $SetupExe -ArgumentList @(
  "/VERYSILENT","/SUPPRESSMSGBOXES","/NORESTART","/LOG=$log") -Wait -PassThru
Check "installer exit code 0" ($p.ExitCode -eq 0)

Write-Host "== 2. filesystem layout (code in Program Files) =="
foreach ($exe in @("ValkyrieService.exe","Valkyrie.exe","ValkyrieCLI.exe","ValkyrieUpdater.exe")) {
  Check "installed: $exe" (Test-Path (Join-Path $installDir $exe))
}
Check "shared runtime (_internal) present" (Test-Path (Join-Path $installDir "_internal"))

Write-Host "== 3. mutable data in ProgramData (not Program Files) =="
foreach ($d in @("Logs","Quarantine","config","ThreatIntel","cache")) {
  Check "ProgramData\Valkyrie\$d exists" (Test-Path (Join-Path $programData $d))
}

Write-Host "== 4. service registration =="
$q = (& sc.exe query $service) 2>&1 | Out-String
Check "service '$service' registered" ($LASTEXITCODE -eq 0)
$qc = (& sc.exe qc $service) 2>&1 | Out-String
Check "service START_TYPE = AUTO_START (survives reboot)" ($qc -match "AUTO_START")
Check "service binPath -> ValkyrieService.exe" ($qc -match "ValkyrieService.exe")

Write-Host "== 5. service recovery (auto-restart after crash) =="
$qf = (& sc.exe qfailure $service) 2>&1 | Out-String
Check "recovery actions configured (RESTART)" ($qf -match "RESTART")

Write-Host "== 6. Installed Apps (uninstall registry entry) =="
$uninstallFound = $false
foreach ($root in @(
  "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
  "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall")) {
  if (Test-Path $root) {
    Get-ChildItem $root | ForEach-Object {
      $dn = (Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue).DisplayName
      if ($dn -match "Valkyrie") { $script:uninstallFound = $true }
    }
  }
}
Check "Installed Apps entry present" $uninstallFound

Write-Host "== 7. Start menu shortcut =="
$sm = Join-Path $env:ProgramData "Microsoft\Windows\Start Menu\Programs\Valkyrie"
Check "Start-menu group present" (Test-Path $sm)

Write-Host "== 8. executables run (Python-free) =="
& (Join-Path $installDir "ValkyrieCLI.exe") version | Out-Null
Check "ValkyrieCLI version exit 0" ($LASTEXITCODE -eq 0)
& (Join-Path $installDir "ValkyrieCLI.exe") diagnostics --json | Out-Null
Check "ValkyrieCLI diagnostics runs" ($LASTEXITCODE -eq 0)
& (Join-Path $installDir "ValkyrieUpdater.exe") --check | Out-Null
Check "ValkyrieUpdater --check runs (exit 11)" ($LASTEXITCODE -eq 11)

Write-Host "== 9. service start + engine health (safe mode) =="
& sc.exe start $service | Out-Null
$running = $false
for ($i=0; $i -lt 30; $i++) {
  Start-Sleep -Seconds 1
  if (((& sc.exe query $service) | Out-String) -match "RUNNING") { $running = $true; break }
}
Check "service reached RUNNING" $running -Soft

# RUNNING alone does NOT prove the engine started: the service reports RUNNING to
# the SCM the instant it hands off to the engine thread. Poll the loopback control
# API, which only answers once run_engine() has actually brought the engine up.
# This is the gate that catches a dead/zombie service — e.g. the engine failing to
# import in the frozen build (valkyrie.__main__ ImportError). Safe mode disables
# DNS/firewall/unbound but the web/control API still binds, so this is portable.
$apiOk = $false
for ($i=0; $i -lt 25; $i++) {
  try {
    $r = Invoke-WebRequest -UseBasicParsing -Uri "http://127.0.0.1:8090/api/stats" -TimeoutSec 3
    if ($r.StatusCode -eq 200) { $apiOk = $true; break }
  } catch { }
  Start-Sleep -Seconds 1
}
Check "engine control API answered (engine really started, not a dead service)" $apiOk
if (-not $apiOk) {
  Write-Host "  --- valkyrie-events.log (tail) — why the engine did not come up ---"
  $elog = Join-Path $programData "Logs\valkyrie-events.log"
  if (Test-Path $elog) { Get-Content $elog -Tail 40 | ForEach-Object { Write-Host "    $_" } }
  else { Write-Host "    (no event log at $elog)" }
}
if ($running) {
  & (Join-Path $installDir "ValkyrieCLI.exe") status | Out-Null
  Check "CLI status against live service" ($LASTEXITCODE -eq 0 -or $LASTEXITCODE -eq 3) -Soft
  & sc.exe stop $service | Out-Null
}

Write-Host "== 10. upgrade / reinstall over existing install =="
$p2 = Start-Process -FilePath $SetupExe -ArgumentList @(
  "/VERYSILENT","/SUPPRESSMSGBOXES","/NORESTART") -Wait -PassThru
Check "reinstall/upgrade exit 0" ($p2.ExitCode -eq 0)
Check "service still registered after upgrade" ((((& sc.exe query $service) 2>&1 | Out-String)) -match "SERVICE_NAME|STATE")

Write-Host "== 11. clean uninstall =="
$unins = Get-ChildItem $installDir -Filter "unins*.exe" -ErrorAction SilentlyContinue | Select-Object -First 1
Check "uninstaller present" ($null -ne $unins)
if ($unins) {
  $pu = Start-Process -FilePath $unins.FullName -ArgumentList @(
    "/VERYSILENT","/SUPPRESSMSGBOXES","/NORESTART") -Wait -PassThru
  Check "uninstaller exit 0" ($pu.ExitCode -eq 0)
  Start-Sleep -Seconds 3
}
$stillThere = ((& sc.exe query $service) 2>&1 | Out-String)
Check "service removed after uninstall" ($stillThere -match "1060|does not exist")
Check "Program Files\Valkyrie removed" (-not (Test-Path (Join-Path $installDir "ValkyrieService.exe")))
Check "ProgramData preserved (user data policy)" (Test-Path $programData) -Soft

# report
$report = Join-Path $ReportDir "validation.json"
$results | ConvertTo-Json | Set-Content -Path $report -Encoding UTF8
Write-Host ""
Write-Host ("Validation complete: {0} hard failure(s). Report: {1}" -f $fails, $report)
[System.Environment]::SetEnvironmentVariable("VALKYRIE_SAFE_MODE", $null, "Machine")
if ($fails -gt 0) { exit 1 } else { exit 0 }
