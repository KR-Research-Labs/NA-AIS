param(
    [switch]$PurgeData
)

$ErrorActionPreference = 'Stop'
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    throw "Bitte in einer als Administrator gestarteten PowerShell ausfuehren."
}

$msiPath = 'H:\AI_Secure\TATARUS-AEGIS-Sentinel\release\NA-AIS-1.6.1-x64.msi'
$logPath = 'H:\AI_Secure\TATARUS-AEGIS-Sentinel\release\msi_uninstall.log'

Write-Host "[1/2] Deinstalliere NA-AIS 1.6.1..."
$proc = Start-Process msiexec.exe -ArgumentList @('/x', "`"$msiPath`"", '/qn', '/L*v', "`"$logPath`"") -Wait -PassThru
Write-Host "msiexec exit=$($proc.ExitCode)"

Write-Host "[2/2] Entferne eventuelle temporaere TAS130_*-Firewall-Regeln..."
$rules = netsh advfirewall firewall show rule name=all | Select-String -Pattern 'TAS130_[A-Za-z0-9_]+'
foreach ($line in $rules) {
    if ($line.Line -match 'TAS130_[A-Za-z0-9_]+') {
        netsh advfirewall firewall delete rule name="$($matches[0])" | Out-Null
    }
}

if ($PurgeData) {
    Remove-Item -Recurse -Force 'C:\ProgramData\NA-AIS' -ErrorAction SilentlyContinue
    Write-Host "[OK] Laufzeitdaten unter C:\ProgramData\NA-AIS entfernt."
} else {
    Write-Host "[OK] Forensische Beweismittel unter C:\ProgramData\NA-AIS bleiben erhalten."
}
