<#
.SYNOPSIS
  Signs TATARUS AEGIS Sentinel Release binaries (and optional MSI) with Authenticode.
  Supports either a real PFX certificate (-PfxPath) or a local self-signed dev cert (-CreateDevCert).
  Never stores private keys inside the repository.
#>
param(
    [string]$BinDir = "H:\AI_Secure\TATARUS-AEGIS-Sentinel\build\Release",
    [string]$MsiPath = "H:\AI_Secure\TATARUS-AEGIS-Sentinel\release\TATARUS-AEGIS-Sentinel-1.6.0-x64.msi",
    [string]$PfxPath = "",
    [securestring]$PfxPassword,
    [switch]$CreateDevCert,
    [string]$TimestampUrl = "http://timestamp.digicert.com"
)

$ErrorActionPreference = 'Stop'

$signtool = Get-ChildItem "C:\Program Files (x86)\Windows Kits\10\bin\*\x64\signtool.exe" -ErrorAction SilentlyContinue |
            Sort-Object FullName -Descending | Select-Object -First 1 -ExpandProperty FullName
if (-not $signtool) { throw "signtool.exe not found (Windows 10/11 SDK required)." }

$thumb = ""
if ($CreateDevCert) {
    $cert = New-SelfSignedCertificate -Type CodeSigningCert `
        -Subject "CN=KR Research Labs (Local Dev Code Signing)" `
        -CertStoreLocation "Cert:\CurrentUser\My" `
        -NotAfter (Get-Date).AddYears(2)
    $thumb = $cert.Thumbprint
    Write-Host "[CERT] Created local dev cert Thumbprint=$thumb (not committed to git)."
}

$targets = @(
    "sentinel_service.exe",
    "sentinel_gui.exe",
    "sentinel_collector.exe",
    "sentinel_verify.exe",
    "sentinel_tests.exe",
    "sentinel_vi_suite.exe",
    "sentinel_real_e2e.exe",
    "sentinel_benchmark.exe",
    "sentinel_testlab.exe"
) | ForEach-Object { Join-Path $BinDir $_ } | Where-Object { Test-Path $_ }

if (Test-Path $MsiPath) { $targets += $MsiPath }

foreach ($t in $targets) {
    if ($PfxPath) {
        $pwdPlain = [Runtime.InteropServices.Marshal]::PtrToStringAuto(
            [Runtime.InteropServices.Marshal]::SecureStringToBSTR($PfxPassword))
        & $signtool sign /f $PfxPath /p $pwdPlain /fd SHA256 /tr $TimestampUrl /td SHA256 $t
    } elseif ($thumb) {
        & $signtool sign /sha1 $thumb /fd SHA256 $t
    } else {
        throw "Specify either -PfxPath <path> or -CreateDevCert."
    }
    if ($LASTEXITCODE -ne 0) { throw "signtool failed on $t (exit=$LASTEXITCODE)" }
    Write-Host "[SIGNED] $t"
}
