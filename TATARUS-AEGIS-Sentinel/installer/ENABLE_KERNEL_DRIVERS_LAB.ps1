param(
    [switch]$ConfirmTestSigningEnvironment
)

$ErrorActionPreference = 'Stop'
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    throw "Bitte in einer als Administrator gestarteten PowerShell (pwsh) ausfuehren."
}
if (-not $ConfirmTestSigningEnvironment) {
    Write-Host "SICHERHEITSHINWEIS: Diese 3 WDK-Kerneltreiber sind nicht WHQL-signiert."
    Write-Host "Sie duerfen nur auf einem System mit aktiviertem Test-Signing (bzw. in einer Test-VM) geladen werden."
    Write-Host "Aufruf mit ausdruecklicher Bestaetigung: .\ENABLE_KERNEL_DRIVERS_LAB.ps1 -ConfirmTestSigningEnvironment"
    exit 2
}

$kDir = [System.IO.Path]::GetFullPath($PSScriptRoot)
$drivers = @(
    @{ Name = 'AIShieldProcessGuard'; File = 'AIShieldProcessGuard.sys'; Type = 'kernel' },
    @{ Name = 'AIShieldWfp';          File = 'AIShieldWfp.sys';          Type = 'kernel' },
    @{ Name = 'AIShieldMiniFilter';   File = 'AIShieldMiniFilter.sys';   Type = 'filesys' }
)

foreach ($d in $drivers) {
    $sysPath = [System.IO.Path]::GetFullPath((Join-Path $kDir $d.File))
    if (-not (Test-Path $sysPath)) { throw "Treiberdatei fehlt: $sysPath" }
    $existing = Get-Service -Name $d.Name -ErrorAction SilentlyContinue
    if ($existing) {
        sc.exe stop $d.Name | Out-Null
        sc.exe delete $d.Name | Out-Null
        Start-Sleep -Milliseconds 200
    }
    Write-Host "[CREATE] $($d.Name) -> $sysPath"
    sc.exe create $d.Name type= $($d.Type) start= demand binPath= $sysPath | Out-Null
    Write-Host "[START]  $($d.Name)"
    sc.exe start $d.Name
}
