param(
    [string]$SoakJsonl = "",
    [string]$OutputDir = "H:\AI_Secure\TATARUS-AEGIS-Sentinel\VALIDATION\CAMPAIGN_1_0\results"
)

$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null

$stamp = Get-Date -Format "yyyyMMdd_HHmmss"
$outJson = Join-Path $OutputDir "campaign_metrics_$stamp.json"
$outMd = Join-Path $OutputDir "CAMPAIGN_REPORT_$stamp.md"

$os = Get-CimInstance Win32_OperatingSystem
$metrics = [ordered]@{
    campaign = "NA-AIS Validation Campaign 1.0"
    version = "1.6.0"
    generated_at = (Get-Date).ToString("o")
    os_caption = $os.Caption
    os_build = $os.BuildNumber
    soak_status = "NOT_RUN"
    soak_samples = 0
    soak_hours = 0.0
    ram_start_kb = $null
    ram_end_kb = $null
    ram_min_kb = $null
    ram_max_kb = $null
    ram_delta_kb = $null
    ram_slope_kb_per_h = $null
    sysmon_max_dropped = $null
    fusion_max_dropped = $null
    vault_max_write_errors = $null
    checkpoint_max_errors = $null
    state_counts = @{}
}

if (-not [string]::IsNullOrWhiteSpace($SoakJsonl) -and (Test-Path $SoakJsonl)) {
    $rows = Get-Content $SoakJsonl | ForEach-Object { $_ | ConvertFrom-Json }
    $valid = $rows | Where-Object { $null -ne $_.working_set_kb }
    if ($valid.Count -gt 0) {
        $f = $valid | Select-Object -First 1
        $l = $valid | Select-Object -Last 1
        $hours = [Math]::Round($l.elapsed_s / 3600.0, 4)
        $delta = $l.working_set_kb - $f.working_set_kb
        $metrics.soak_status = if ($hours -ge 168.0) { "FULL_168H_COMPLETED" } else { "PARTIAL_RUN" }
        $metrics.soak_samples = $rows.Count
        $metrics.soak_hours = $hours
        $metrics.ram_start_kb = $f.working_set_kb
        $metrics.ram_end_kb = $l.working_set_kb
        $metrics.ram_min_kb = ($valid | Measure-Object working_set_kb -Minimum).Minimum
        $metrics.ram_max_kb = ($valid | Measure-Object working_set_kb -Maximum).Maximum
        $metrics.ram_delta_kb = $delta
        $metrics.ram_slope_kb_per_h = if ($hours -gt 0.01) { [Math]::Round($delta / $hours, 2) } else { 0.0 }
        $metrics.sysmon_max_dropped = ($rows | Measure-Object sysmon_dropped -Maximum).Maximum
        $metrics.fusion_max_dropped = ($rows | Measure-Object fusion_dropped -Maximum).Maximum
        $metrics.vault_max_write_errors = ($rows | Measure-Object vault_write_errors -Maximum).Maximum
        $metrics.checkpoint_max_errors = ($rows | Measure-Object checkpoint_errors -Maximum).Maximum
        $sc = @{}
        $rows | Group-Object immune_state | ForEach-Object { $sc[$_.Name] = $_.Count }
        $metrics.state_counts = $sc
    }
}

$metrics | ConvertTo-Json -Depth 4 | Set-Content -Path $outJson -Encoding UTF8

$md = @"
# NA-AIS Validation Campaign 1.0 — Metrics Report

- **Generated:** ``$($metrics.generated_at)``
- **OS:** ``$($metrics.os_caption)`` (Build ``$($metrics.os_build)``)
- **Soak Status:** ``$($metrics.soak_status)`` (``$($metrics.soak_hours) h``, ``$($metrics.soak_samples)`` samples)
- **RAM (KB):** Start ``$($metrics.ram_start_kb)`` | End ``$($metrics.ram_end_kb)`` | Min ``$($metrics.ram_min_kb)`` | Max ``$($metrics.ram_max_kb)`` | Delta ``$($metrics.ram_delta_kb)`` | Slope ``$($metrics.ram_slope_kb_per_h) KB/h``
- **Max Drops:** Sysmon ``$($metrics.sysmon_max_dropped)`` | Fusion ``$($metrics.fusion_max_dropped)``
- **Max Errors:** Vault ``$($metrics.vault_max_write_errors)`` | Checkpoint ``$($metrics.checkpoint_max_errors)``
- **JSON Output:** ``$(Split-Path $outJson -Leaf)``
"@

Set-Content -Path $outMd -Value $md -Encoding UTF8
Write-Host "[OK] Wrote $outJson"
Write-Host "[OK] Wrote $outMd"
