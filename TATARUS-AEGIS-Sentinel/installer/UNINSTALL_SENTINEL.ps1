param(
    [switch]$PurgeData
)

$ErrorActionPreference = 'Stop'
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    throw "Bitte in einer als Administrator gestarteten PowerShell ausfuehren."
}

$logPath = 'H:\AI_Secure\TATARUS-AEGIS-Sentinel\release\msi_uninstall.log'

# Dynamically resolve installed NA-AIS ProductCode from registry (version-agnostic).
$entry = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue |
         Where-Object { $_.DisplayName -match '^NA-AIS' } |
         Select-Object -First 1

if ($entry -and $entry.PSChildName -match '^\{[0-9A-Fa-f-]+\}$') {
    Write-Host "[1/2] Deinstalliere $($entry.DisplayName) ($($entry.DisplayVersion)) [$($entry.PSChildName)]..."
    $proc = Start-Process msiexec.exe -ArgumentList @('/x', $entry.PSChildName, '/qn', '/L*v', "`"$logPath`"") -Wait -PassThru
    Write-Host "msiexec exit=$($proc.ExitCode)"
} else {
    Write-Host "[1/2] Keine installierte NA-AIS MSI in der Registry gefunden."
}

Write-Host "[2/2] Entferne eventuelle temporaere TAS130_*-Firewall-Regeln..."
$rules = netsh advfirewall firewall show rule name=all | Select-String -Pattern 'TAS130_[A-Za-z0-9_]+'
foreach ($line in $rules) {
    if ($line.Line -match 'TAS130_[A-Za-z0-9_]+') {
        netsh advfirewall firewall delete rule name="$($matches[0])" | Out-Null
    }
}

if ($PurgeData) {
    Write-Warning "Loesche unwiderruflich C:\ProgramData\NA-AIS..."
    Remove-Item -Recurse -Force 'C:\ProgramData\NA-AIS' -ErrorAction SilentlyContinue
    Write-Host "[OK] Laufzeitdaten unter C:\ProgramData\NA-AIS entfernt."
} else {
    Write-Host "[OK] Forensische Beweismittel unter C:\ProgramData\NA-AIS bleiben erhalten."
}
