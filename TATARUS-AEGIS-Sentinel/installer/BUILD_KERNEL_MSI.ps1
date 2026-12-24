$ErrorActionPreference = 'Stop'
$wixExe = 'C:\Users\ralfk\.dotnet\tools\wix.exe'
if (-not (Test-Path $wixExe)) { $wixExe = (Get-Command wix -ErrorAction Stop).Source }
$wxsPath = 'H:\AI_Secure\TATARUS-AEGIS-Sentinel\installer\Product_KernelLab.wxs'
$outDir  = 'H:\AI_Secure\TATARUS-AEGIS-Sentinel\release'
$msiPath = Join-Path $outDir 'TATARUS-AEGIS-Sentinel-1.6.0-KernelLab-x64.msi'
if (Test-Path $msiPath) { Remove-Item -Force $msiPath }
& $wixExe build $wxsPath -arch x64 -ext WixToolset.UI.wixext -o $msiPath
if ($LASTEXITCODE -ne 0) { throw "WiX KernelLab MSI build failed (exit=$LASTEXITCODE)" }
Write-Host "[OK] KernelLab MSI created: $msiPath"
Write-Host "[OK] Size: $([Math]::Round((Get-Item $msiPath).Length / 1MB, 2)) MB | SHA-256: $((Get-FileHash $msiPath -Algorithm SHA256).Hash.ToLower())"
