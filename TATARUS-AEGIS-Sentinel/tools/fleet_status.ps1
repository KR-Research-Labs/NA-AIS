<#
.SYNOPSIS
  Aggregates live_state.json telemetry from one or more NA-AIS endpoints with freshness checking.
.EXAMPLE
  powershell.exe -File tools\fleet_status.ps1 -StatePaths "C:\ProgramData\NA-AIS\runtime\live_state.json" -StaleSeconds 60
#>
param(
    [string[]]$StatePaths = @("C:\ProgramData\NA-AIS\runtime\live_state.json"),
    [int]$StaleSeconds = 60
)

$now = Get-Date
$rows = foreach ($p in $StatePaths) {
    if (-not (Test-Path $p)) {
        [PSCustomObject]@{ Source = $p; Status = "OFFLINE"; AgeSec = -1; Version = "-"; Mode = "-"; Policy = "-"; Collector = "-"; Vault = "-"; RAM_MiB = 0; Sensors = "-" }
        continue
    }
    try {
        $fi = Get-Item $p
        $age = [Math]::Round(($now - $fi.LastWriteTime).TotalSeconds, 1)
        $status = if ($age -lt -5) { "FUTURE_CLOCK_SKEW" } elseif ($age -le $StaleSeconds) { "ONLINE" } else { "STALE_OFFLINE" }
        $j = Get-Content $p -Raw | ConvertFrom-Json
        [PSCustomObject]@{
            Source     = $p
            Status     = $status
            AuthStatus = "UNAUTHENTICATED_LOCAL_JSON"
            AgeSec     = $age
            Version    = $j.version
            Mode       = $j.mode
            Policy     = $j.policy_status
            Collector  = $j.collector_online
            Vault      = "$($j.evidence_vault.records) ($($j.evidence_vault.integrity_status))"
            RAM_MiB    = [Math]::Round($j.working_set_kb / 1024, 2)
            Sensors    = "$($j.sensor_health_summary.active) ok / $($j.sensor_health_summary.degraded) deg"
        }
    } catch {
        [PSCustomObject]@{ Source = $p; Status = "PARSE_ERROR"; AgeSec = -1; Version = "-"; Mode = "-"; Policy = "-"; Collector = "-"; Vault = $_.Exception.Message; RAM_MiB = 0; Sensors = "-" }
    }
}

$rows | Format-Table -AutoSize
