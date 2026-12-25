param(
    [string]$CampaignDir = "H:\AI_Secure\TATARUS-AEGIS-Sentinel\VALIDATION\CAMPAIGN_1_0",
    [string]$OutZip = "H:\AI_Secure\TATARUS-AEGIS-Sentinel\release\NA-AIS-1.7.1-Zenodo-Dataset.zip"
)

$ErrorActionPreference = "Stop"
$stamp = Get-Date -Format "yyyyMMdd_HHmmss"
$stage = Join-Path ([System.IO.Path]::GetTempPath()) "na_ais_zenodo_$stamp"
New-Item -ItemType Directory -Path $stage -Force | Out-Null

try {
    # Copy protocol, scripts, metadata, and ONLY sanitized non-secret outputs
    Copy-Item -Path (Join-Path $CampaignDir "CAMPAIGN_PROTOCOL.md") -Destination $stage -Force
    Copy-Item -Path (Join-Path $CampaignDir "RUN_CAMPAIGN_METRICS.ps1") -Destination $stage -Force
    Copy-Item -Path (Join-Path $CampaignDir "RUN_NEURAL_ABLATION.ps1") -Destination $stage -Force
    Copy-Item -Path (Join-Path $CampaignDir "zenodo\.zenodo.json") -Destination $stage -Force
    Copy-Item -Path (Join-Path $CampaignDir "zenodo\CITATION.cff") -Destination $stage -Force

    $resDir = Join-Path $CampaignDir "results"
    if (Test-Path $resDir) {
        $dstRes = Join-Path $stage "results"
        Copy-Item -Path $resDir -Destination $dstRes -Recurse -Force
        # Strictly strip any secret/private runtime artifacts if ever placed there
        Get-ChildItem -Path $dstRes -Recurse -File | Where-Object {
            $_.Extension -in @('.key', '.dpapi', '.wal', '.pfx', '.pem')
        } | Remove-Item -Force
    }

    # Generate SHA-256 manifest for reproducible verification
    $manifest = Join-Path $stage "SHA256SUMS.txt"
    Get-ChildItem -Path $stage -Recurse -File | Where-Object { $_.Name -ne "SHA256SUMS.txt" } | Sort-Object FullName | ForEach-Object {
        $rel = $_.FullName.Substring($stage.Length + 1).Replace('\', '/')
        $hash = (Get-FileHash -Algorithm SHA256 -Path $_.FullName).Hash.ToLower()
        "$hash  $rel"
    } | Set-Content -Path $manifest -Encoding ASCII

    $outParent = Split-Path $OutZip -Parent
    if (-not (Test-Path $outParent)) { New-Item -ItemType Directory -Path $outParent -Force | Out-Null }
    if (Test-Path $OutZip) { Remove-Item -Force $OutZip }
    Compress-Archive -Path (Join-Path $stage "*") -DestinationPath $OutZip -CompressionLevel Optimal
    $zipHash = (Get-FileHash -Algorithm SHA256 -Path $OutZip).Hash.ToLower()
    $zipMb = [Math]::Round((Get-Item $OutZip).Length / 1MB, 3)
    Write-Host "[OK] Zenodo dataset bundle created: $OutZip ($zipMb MB)"
    Write-Host "[OK] SHA-256: $zipHash"
} finally {
    Remove-Item -Path $stage -Recurse -Force -ErrorAction SilentlyContinue
}
