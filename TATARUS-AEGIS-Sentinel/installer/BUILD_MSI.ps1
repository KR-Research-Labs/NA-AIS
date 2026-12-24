$ErrorActionPreference = 'Stop'

# Prefer WiX 7.0.0 matching WixToolset.UI.wixext 7.0.0
$wixExe = 'C:\Users\ralfk\.dotnet\tools\wix.exe'
if (-not (Test-Path $wixExe)) {
    $wixExe = (Get-Command wix -ErrorAction Stop).Source
}

$wxsPath = 'H:\AI_Secure\TATARUS-AEGIS-Sentinel\installer\Product.wxs'
$outDir  = 'H:\AI_Secure\TATARUS-AEGIS-Sentinel\release'
$msiPath = Join-Path $outDir 'TATARUS-AEGIS-Sentinel-1.6.0-x64.msi'

New-Item -ItemType Directory -Force -Path $outDir | Out-Null
if (Test-Path $msiPath) { Remove-Item -Force $msiPath }

Write-Host "[1/2] Compiling MSI with WiX ($wixExe)..."
& $wixExe build $wxsPath -arch x64 -ext WixToolset.UI.wixext -o $msiPath
if ($LASTEXITCODE -ne 0) {
    throw "WiX MSI build failed (exit=$LASTEXITCODE)"
}

$sizeMb = [Math]::Round((Get-Item $msiPath).Length / 1MB, 2)
$sha256 = (Get-FileHash $msiPath -Algorithm SHA256).Hash.ToLower()
Write-Host "[2/2] [OK] MSI created: $msiPath"
Write-Host "[OK] Size: $sizeMb MB | SHA-256: $sha256"
