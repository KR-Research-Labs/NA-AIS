$ErrorActionPreference = "Stop"
$Root = "H:\AI_Secure\SENTINEL-ATLAS"
$BuildDir = "$Root\build"
$TempDir = "$Root\runtime\tmp"
New-Item -ItemType Directory -Force -Path $BuildDir, $TempDir | Out-Null
$env:TEMP = $TempDir
$env:TMP = $TempDir

$vsCmake = "C:\Program Files\Microsoft Visual Studio\2022\Community\Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe"
if (-not (Test-Path $vsCmake)) { $vsCmake = "cmake" }

& $vsCmake -S $Root -B $BuildDir -G "Visual Studio 17 2022" -A x64
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
& $vsCmake --build $BuildDir --config Release --parallel 8
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
Write-Host "SENTINEL-ATLAS built cleanly: $BuildDir\Release"
