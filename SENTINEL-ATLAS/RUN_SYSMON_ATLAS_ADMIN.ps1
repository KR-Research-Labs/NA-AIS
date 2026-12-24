param(
    [int]$Repeats = 3,
    [string]$Seed = '202612241340',
    [switch]$UninstallSysmonAfter
)

$ErrorActionPreference = 'Stop'

# Verify Administrator elevation
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    throw "Bitte dieses Skript in einer als Administrator gestarteten PowerShell (pwsh) ausfuehren."
}

$sysmonExe = 'H:\AI_Secure\Sysmon\sysmon64.exe'
$sysmonCfg = 'H:\AI_Secure\SENTINEL-ATLAS\config\sysmon_atlas_config.xml'
$aExe      = 'H:\AI_Secure\SENTINEL-ATLAS\build\Release\atlas_controller.exe'
$sExe      = 'H:\AI_Secure\TATARUS-AEGIS-Sentinel\build\Release\sentinel_service.exe'
$tExe      = 'H:\AI_Secure\SENTINEL-ATLAS\build\Release\atlas_target.exe'
$outDir    = 'H:\AI_Secure\SENTINEL-ATLAS\results'
$rtDir     = 'H:\AI_Secure\SENTINEL-ATLAS\runtime\sentinel_admin_v150'

if (-not (Test-Path $sysmonExe)) { throw "Sysmon nicht gefunden: $sysmonExe" }
if (-not (Test-Path $sysmonCfg)) { throw "Sysmon-Config nicht gefunden: $sysmonCfg" }

# 1. Install or update Sysmon with minimal ATLAS-scoped config
$svc = Get-Service -Name 'Sysmon64' -ErrorAction SilentlyContinue
if (-not $svc) {
    Write-Host "[1/4] Installiere Sysmon64 mit ATLAS-Konfiguration..."
    & $sysmonExe -accepteula -i $sysmonCfg
    if ($LASTEXITCODE -ne 0) { throw "Sysmon64 Installation fehlgeschlagen (exit=$LASTEXITCODE)" }
} else {
    Write-Host "[1/4] Sysmon64 bereits installiert - aktualisiere Konfiguration..."
    & $sysmonExe -c $sysmonCfg
    if ($svc.Status -ne 'Running') { Start-Service -Name 'Sysmon64' }
}

# Clear previous Sysmon Operational events for clean run baseline
wevtutil cl 'Microsoft-Windows-Sysmon/Operational' | Out-Null

# 2. Start Sentinel 1.3.2 elevated (ETW ACTIVE!)
if (Test-Path $rtDir) { Remove-Item -Recurse -Force $rtDir }
New-Item -ItemType Directory -Force -Path $rtDir | Out-Null
$liveJson = Join-Path $rtDir 'live_state.json'

Write-Host "[2/4] Starte Sentinel 1.3.2 (erhoeht, ETW aktiv, Observe-Modus)..."
$sProc = Start-Process -FilePath $sExe `
    -ArgumentList @('--mode','Observe','--interval-ms','150','--runtime-dir',$rtDir) `
    -PassThru -NoNewWindow `
    -RedirectStandardOutput (Join-Path $rtDir 'sentinel_stdout.log') `
    -RedirectStandardError  (Join-Path $rtDir 'sentinel_stderr.log')

$ready = $false
for ($i = 0; $i -lt 60; $i++) {
    if ((Test-Path $liveJson) -and ((Get-Item $liveJson).Length -gt 200)) {
        $ready = $true
        break
    }
    Start-Sleep -Milliseconds 250
}
if (-not $ready) {
    Stop-Process -Id $sProc.Id -Force -ErrorAction SilentlyContinue
    throw "Sentinel live_state.json nicht bereit nach 15s"
}

# 3. Run SENTINEL-ATLAS v1.5.0 with Sysmon correlation + Ubuntu cross-OS + repeats
Write-Host "[3/4] Starte SENTINEL-ATLAS v1.5.0 (Repeats=$Repeats, Seed=$Seed)..."
& $aExe --sentinel-live $liveJson --sentinel-exe $sExe --target-exe $tExe --out-dir $outDir --seed $Seed --repeats $Repeats
$atlasExit = $LASTEXITCODE

# 4. Stop Sentinel cleanly & archive stdout
Set-Content -Path (Join-Path $rtDir 'stop.flag') -Value 'stop' -NoNewline
if (-not $sProc.WaitForExit(10000)) {
    Stop-Process -Id $sProc.Id -Force -ErrorAction SilentlyContinue
}
Write-Host "[4/4] Sentinel beendet (code=$($sProc.ExitCode)), ATLAS exit=$atlasExit"
if (Test-Path (Join-Path $rtDir 'sentinel_stdout.log')) {
    Write-Host "--- SENTINEL STDOUT ---"
    Get-Content (Join-Path $rtDir 'sentinel_stdout.log')
}
Remove-Item -Recurse -Force $rtDir -ErrorAction SilentlyContinue

if ($UninstallSysmonAfter) {
    Write-Host "[CLEANUP] Deinstalliere Sysmon64..."
    & $sysmonExe -u force
}

exit $atlasExit
