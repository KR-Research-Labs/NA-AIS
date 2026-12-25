<#
.SYNOPSIS
  Signs NA-AIS Release binaries and MSI installer with Authenticode (SHA-256).
  Supports either a real PFX certificate (-PfxPath) or a local self-signed cert (-CreateDevCert).
  Never stores private keys inside the repository.
#>
param(
    [string]$BinDir = "H:\AI_Secure\TATARUS-AEGIS-Sentinel\build\Release",
    [string]$MsiPath = "H:\AI_Secure\TATARUS-AEGIS-Sentinel\release\NA-AIS-1.8.0-x64.msi",
    [string]$PfxPath = "",
    [securestring]$PfxPassword,
    [switch]$CreateDevCert,
    [string]$CertThumbprint = "",
    [string]$Subject = "CN=Ralf Krümmel, O=KR Research Labs, C=DE",
    [string]$TimestampUrl = "http://timestamp.digicert.com",
    [switch]$SkipMsi
)

$ErrorActionPreference = 'Stop'

$signtool = Get-ChildItem "C:\Program Files (x86)\Windows Kits\10\bin\*\x64\signtool.exe" -ErrorAction SilentlyContinue |
            Sort-Object FullName -Descending | Select-Object -First 1 -ExpandProperty FullName
if (-not $signtool) { throw "signtool.exe not found (Windows 10/11 SDK required)." }

$thumb = $CertThumbprint
if ($CreateDevCert -and -not $thumb) {
    $cert = New-SelfSignedCertificate -Type CodeSigningCert `
        -Subject $Subject `
        -CertStoreLocation "Cert:\CurrentUser\My" `
        -KeyAlgorithm RSA -KeyLength 3072 -HashAlgorithm SHA256 `
        -NotAfter (Get-Date).AddYears(5)
    $thumb = $cert.Thumbprint
    $pubDir = "C:\Users\ralfk\.na_ais"
    New-Item -ItemType Directory -Path $pubDir -Force | Out-Null
    $cerOut = Join-Path $pubDir "NA-AIS_KR_Research_Labs_CodeSigning.cer"
    Export-Certificate -Cert $cert -FilePath $cerOut -Force | Out-Null
    Write-Host "[CERT] Created local self-signed code-signing cert"
    Write-Host "       Subject    : $($cert.Subject)"
    Write-Host "       Thumbprint : $thumb"
    Write-Host "       Public CER : $cerOut (private key stays strictly in CurrentUser\My)"
}

$targets = @(
    "na_ais_service.exe",
    "na_ais_gui.exe",
    "na_ais_collector.exe",
    "na_ais_verify.exe",
    "na_ais_watchdog.exe",
    "na_ais_tests.exe",
    "na_ais_vi_suite.exe",
    "na_ais_real_e2e.exe",
    "na_ais_benchmark.exe",
    "na_ais_testlab.exe"
) | ForEach-Object { Join-Path $BinDir $_ } | Where-Object { Test-Path $_ }

if (-not $SkipMsi -and $MsiPath -and (Test-Path $MsiPath)) {
    $targets += $MsiPath
}

foreach ($t in $targets) {
    if ($PfxPath) {
        $pwdPlain = [Runtime.InteropServices.Marshal]::PtrToStringAuto(
            [Runtime.InteropServices.Marshal]::SecureStringToBSTR($PfxPassword))
        & $signtool sign /f $PfxPath /p $pwdPlain /fd SHA256 /tr $TimestampUrl /td SHA256 /d "NA-AIS - KR Research Labs" $t
    } elseif ($thumb) {
        # Try with RFC3161 timestamp first; fall back to untimestamped if offline.
        & $signtool sign /sha1 $thumb /fd SHA256 /tr $TimestampUrl /td SHA256 /d "NA-AIS - KR Research Labs" $t
        if ($LASTEXITCODE -ne 0) {
            Write-Warning "Timestamp server unreachable for $t; signing without timestamp..."
            & $signtool sign /sha1 $thumb /fd SHA256 /d "NA-AIS - KR Research Labs" $t
        }
    } else {
        throw "Specify -PfxPath <path>, -CertThumbprint <thumb>, or -CreateDevCert."
    }
    if ($LASTEXITCODE -ne 0) { throw "signtool failed on $t (exit=$LASTEXITCODE)" }
    Write-Host "[SIGNED] $t"
}
