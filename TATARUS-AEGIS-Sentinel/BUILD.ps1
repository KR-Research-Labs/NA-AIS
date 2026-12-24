param(
    [ValidateSet("Release","Debug")]
    [string]$Config = "Release"
)
$ErrorActionPreference = "Stop"
$Root = "H:\AI_Secure\TATARUS-AEGIS-Sentinel"
$BuildDir = "$Root\build"
$TempDir = "$Root\runtime\tmp"
New-Item -ItemType Directory -Force -Path $BuildDir, $TempDir | Out-Null

# Keep temporary compiler artifacts on H:
$env:TEMP = $TempDir
$env:TMP = $TempDir

# Locate MSVC via vswhere
$cmake = Get-Command cmake -ErrorAction SilentlyContinue
if (-not $cmake) { throw "CMake not found in PATH" }

# Prefer VS 2022 Community or BuildTools
$vsCmake = "C:\Program Files\Microsoft Visual Studio\2022\Community\Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe"
if (-not (Test-Path $vsCmake)) {
    $vsCmake = "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe"
}
if (-not (Test-Path $vsCmake)) {
    $vsCmake = $cmake.Source
}

Write-Host "Using CMake: $vsCmake"
& $vsCmake -S $Root -B $BuildDir -G "Visual Studio 17 2022" -A x64
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

& $vsCmake --build $BuildDir --config $Config --parallel 8
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "Build succeeded: $BuildDir\$Config"
