$ErrorActionPreference = 'Stop'
$wixExe = (Get-Command wix -ErrorAction SilentlyContinue).Source
if (-not $wixExe -and (Test-Path 'C:\Users\ralfk\.dotnet\tools\wix.exe')) {
    $wixExe = 'C:\Users\ralfk\.dotnet\tools\wix.exe'
}
if (-not $wixExe) { throw "WiX Toolset CLI (wix.exe) nicht gefunden." }
$wxsPath = Join-Path $PSScriptRoot 'Product.wxs'
$outDir  = Join-Path (Split-Path $PSScriptRoot -Parent) 'release'
$msiPath = Join-Path $outDir 'TATARUS-AEGIS-Sentinel-1.4.0-x64.msi'
New-Item -ItemType Directory -Force -Path $outDir | Out-Null
if (Test-Path $msiPath) { Remove-Item -Force $msiPath }
& $wixExe build $wxsPath -arch x64 -ext WixToolset.UI.wixext -o $msiPath
if ($LASTEXITCODE -ne 0) { throw "WiX MSI build failed (exit=$LASTEXITCODE)" }
Write-Host "[OK] MSI created: $msiPath"