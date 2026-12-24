param(
    [ValidateSet('Observe', 'Protect')]
    [string]$Mode = 'Observe',
    [switch]$InstallSysmon
)

$ErrorActionPreference = 'Stop'
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    throw "Bitte in einer als Administrator gestarteten PowerShell (pwsh) ausfuehren."
}

$msiPath   = 'H:\AI_Secure\TATARUS-AEGIS-Sentinel\release\TATARUS-AEGIS-Sentinel-1.6.0-x64.msi'
$sysmonExe = 'H:\AI_Secure\Sysmon\sysmon64.exe'
$sysmonCfg = 'H:\AI_Secure\TATARUS-AEGIS-Sentinel\installer\sysmon_sentinel_config.xml'
$dataDir   = 'C:\ProgramData\TATARUS AEGIS Sentinel'
$logPath   = 'H:\AI_Secure\TATARUS-AEGIS-Sentinel\release\msi_install.log'

if (-not (Test-Path $msiPath)) { throw "MSI nicht gefunden: $msiPath" }

if ($InstallSysmon -and (Test-Path $sysmonExe)) {
    $svc = Get-Service -Name 'Sysmon64' -ErrorAction SilentlyContinue
    if (-not $svc) {
        Write-Host "[1/3] Installiere Sysmon64 mit Produktions-Konfiguration..."
        & $sysmonExe -accepteula -i $sysmonCfg
    } else {
        Write-Host "[1/3] Aktualisiere bestehendes Sysmon64..."
        & $sysmonExe -c $sysmonCfg
    }
}

Write-Host "[2/3] Installiere TATARUS AEGIS Sentinel 1.6.0 MSI (Mode=$Mode)..."
$proc = Start-Process msiexec.exe -ArgumentList @('/i', "`"$msiPath`"", "SENTINEL_MODE=$Mode", '/qn', '/L*v', "`"$logPath`"") -Wait -PassThru
if ($proc.ExitCode -ne 0) {
    throw "MSI-Installation fehlgeschlagen (exit=$($proc.ExitCode)). Siehe $logPath"
}

Write-Host "[3/3] Setze restriktive ACL auf $dataDir (sprachunabhaengige SIDs: SYSTEM & Administratoren schreibbar)..."
icacls $dataDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null

$s = Get-Service -Name 'TatarusAegisSentinel' -ErrorAction SilentlyContinue
Write-Host "[OK] Installation abgeschlossen! Dienststatus: $($s.Name) = $($s.Status) ($($s.StartType))"
