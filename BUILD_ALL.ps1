$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$sDir = Join-Path $root 'TATARUS-AEGIS-Sentinel'
$aDir = Join-Path $root 'SENTINEL-ATLAS'
$bDir = Join-Path $sDir 'build'

$cmake = (Get-ChildItem -Path 'C:\Program Files\Microsoft Visual Studio\2022' -Filter cmake.exe -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1).FullName
if (-not $cmake) { $cmake = (Get-Command cmake -ErrorAction Stop).Source }

Write-Host "[1/3] Configuring & building TATARUS-AEGIS-Sentinel 1.4.0..."
& $cmake -S $sDir -B $bDir -A x64
if ($LASTEXITCODE -ne 0) { throw "CMake configure failed" }
& $cmake --build $bDir --config Release
if ($LASTEXITCODE -ne 0) { throw "Sentinel build failed" }

Write-Host "[2/3] Running automated test suites..."
& (Join-Path $bDir 'Release\sentinel_tests.exe')
& (Join-Path $bDir 'Release\sentinel_vi_suite.exe')
& (Join-Path $bDir 'Release\sentinel_real_e2e.exe')
& (Join-Path $bDir 'Release\sentinel_collector.exe') --self-test

Write-Host "[3/3] Building SENTINEL-ATLAS..."
pwsh -NoProfile -ExecutionPolicy Bypass -File (Join-Path $aDir 'BUILD.ps1')
Write-Host "[OK] Complete developer build finished!"