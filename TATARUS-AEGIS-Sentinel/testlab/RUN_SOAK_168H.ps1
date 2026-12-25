param(
    [double]$Hours = 168,
    [int]$DurationSeconds = 0,
    [int]$IntervalSeconds = 60,
    [string]$RuntimeDir = "C:\ProgramData\TATARUS AEGIS Sentinel\runtime",
    [string]$OutputDir = "H:\AI_Secure\TATARUS-AEGIS-Sentinel\VALIDATION\soak_runs"
)

$ErrorActionPreference = "Stop"

$targetSec = if ($DurationSeconds -gt 0) { $DurationSeconds } else { [int]([Math]::Round($Hours * 3600)) }
$isFull168 = ($DurationSeconds -eq 0 -and $Hours -ge 168)
$stamp = Get-Date -Format "yyyyMMdd_HHmmss"
$runDir = Join-Path $OutputDir "soak_$stamp"
New-Item -ItemType Directory -Path $runDir -Force | Out-Null

$jsonlPath = Join-Path $runDir "soak_metrics.jsonl"
$summaryPath = Join-Path $runDir "SOAK_SUMMARY.md"
$liveStatePath = Join-Path $RuntimeDir "live_state.json"

Write-Host "[SOAK] Output: $runDir | Target=${targetSec}s | Interval=${IntervalSeconds}s | Full168=$isFull168"

$startTime = Get-Date
$deadline = $startTime.AddSeconds($targetSec)
$samples = @()

while ($true) {
    $now = Get-Date
    $svc = Get-Service -Name TatarusAegisSentinel -ErrorAction SilentlyContinue
    $sample = [ordered]@{
        ts = $now.ToString("o")
        elapsed_s = [Math]::Round(($now - $startTime).TotalSeconds, 1)
        service_status = if ($svc) { $svc.Status.ToString() } else { "NOT_FOUND" }
        tick = $null
        mode = $null
        immune_state = $null
        working_set_kb = $null
        sysmon_dropped = $null
        fusion_dropped = $null
        vault_records = $null
        vault_write_errors = $null
        checkpoint_errors = $null
        integrity_status = $null
    }

    if (Test-Path $liveStatePath) {
        try {
            $j = Get-Content $liveStatePath -Raw | ConvertFrom-Json
            $sample.tick = $j.tick
            $sample.mode = $j.mode
            $sample.immune_state = $j.immune_state
            $sample.working_set_kb = $j.working_set_kb
            $sample.sysmon_dropped = $j.sysmon_sensor.dropped
            $sample.fusion_dropped = $j.sensor_fusion.fusion_dropped
            $sample.vault_records = $j.evidence_vault.records
            $sample.vault_write_errors = $j.evidence_vault.write_errors
            $sample.checkpoint_errors = $j.evidence_vault.checkpoint_errors
            $sample.integrity_status = $j.evidence_vault.integrity_status
        } catch {
            $sample.integrity_status = "READ_ERROR"
        }
    }

    ($sample | ConvertTo-Json -Compress) | Add-Content -Path $jsonlPath -Encoding UTF8
    $samples += [pscustomobject]$sample

    if ($now -ge $deadline) { break }
    $remaining = [int][Math]::Ceiling(($deadline - $now).TotalSeconds)
    $sleepSec = [Math]::Min($IntervalSeconds, [Math]::Max(1, $remaining))
    Start-Sleep -Seconds $sleepSec
}

$first = $samples | Where-Object { $null -ne $_.working_set_kb } | Select-Object -First 1
$last = $samples | Where-Object { $null -ne $_.working_set_kb } | Select-Object -Last 1
$maxRamKb = ($samples | Where-Object { $null -ne $_.working_set_kb } | Measure-Object -Property working_set_kb -Maximum).Maximum
$minRamKb = ($samples | Where-Object { $null -ne $_.working_set_kb } | Measure-Object -Property working_set_kb -Minimum).Minimum
$maxSysDrop = ($samples | Where-Object { $null -ne $_.sysmon_dropped } | Measure-Object -Property sysmon_dropped -Maximum).Maximum
$maxFusDrop = ($samples | Where-Object { $null -ne $_.fusion_dropped } | Measure-Object -Property fusion_dropped -Maximum).Maximum
$maxWErr = ($samples | Where-Object { $null -ne $_.vault_write_errors } | Measure-Object -Property vault_write_errors -Maximum).Maximum
$maxCpErr = ($samples | Where-Object { $null -ne $_.checkpoint_errors } | Measure-Object -Property checkpoint_errors -Maximum).Maximum
$ramDeltaKb = if ($first -and $last) { $last.working_set_kb - $first.working_set_kb } else { 0 }
$elapsedTotal = if ($last) { $last.elapsed_s } else { 0 }
$label = if ($isFull168) { "FULL_168H_COMPLETED" } else { "SHORT_BASELINE_ONLY (168h NOT_RUN)" }

$md = @"
# TATARUS AEGIS Sentinel Soak-Test Report

- **Status:** ``$label``
- **Start:** ``$($startTime.ToString('o'))``
- **Dauer:** ``${elapsedTotal}s`` (``$([Math]::Round($elapsedTotal / 3600, 3)) h``)
- **Samples:** ``$($samples.Count)``
- **Service Status (Ende):** ``$($last.service_status)``
- **Mode / Immune State:** ``$($last.mode)`` / ``$($last.immune_state)``
- **RAM Min / Max / Delta:** ``$minRamKb KB`` / ``$maxRamKb KB`` / ``$ramDeltaKb KB``
- **Ticks:** ``$($first.tick)`` -> ``$($last.tick)``
- **Vault Records:** ``$($first.vault_records)`` -> ``$($last.vault_records)``
- **Max Drops (Sysmon / Fusion):** ``$maxSysDrop`` / ``$maxFusDrop``
- **Max Errors (Vault / Checkpoint):** ``$maxWErr`` / ``$maxCpErr``
- **Rohdaten:** ``soak_metrics.jsonl``
"@

Set-Content -Path $summaryPath -Value $md -Encoding UTF8
Write-Host "[SOAK] Summary written to $summaryPath"
Write-Host $md
