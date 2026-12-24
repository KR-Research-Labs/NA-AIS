$ErrorActionPreference = 'Continue'
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    throw "Bitte in einer als Administrator gestarteten PowerShell (pwsh) ausfuehren."
}

foreach ($name in @('AIShieldMiniFilter', 'AIShieldWfp', 'AIShieldProcessGuard')) {
    Write-Host "[STOP & DELETE] $name"
    sc.exe stop $name | Out-Null
    Start-Sleep -Milliseconds 300
    sc.exe delete $name | Out-Null
}
Write-Host "[OK] Kernel-Lab-Treiber entfernt."
