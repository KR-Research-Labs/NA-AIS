<#
.SYNOPSIS
  Aggregates live_state.json telemetry from one or more NA-AIS endpoints (Fleet Overview).
.EXAMPLE
  powershell.exe -File tools\fleet_status.ps1 -StatePaths "C:\ProgramData\NA-AIS\runtime\live_state.json","\\PC2\NA-AIS$\live_state.json"
#>
param(
    [string[]]$StatePaths = @("C:\ProgramData\NA-AIS\runtime\live_state.json")
)

$rows = foreach ($p in $StatePaths) {
    if (-not (Test-Path $p)) {
        [PSCustomObject]@{
            Source    = $p
            Status    = "OFFLINE"
            Version   = "-"
            Mode      = "-"
            Policy    = "-"
            Collector = "-"
            Vault     = "-"
            Allowlist = 0
            RAM_MiB   = 0
            Sensors   = "-"
        }
        continue
    }
    try {
        $j = Get-Content $p -Raw | ConvertFrom-Json
        [PSCustomObject]@{
            Source    = $p
            Status    = "ONLINE"
            Version   = $j.version
            Mode      = $j.mode
            Policy    = $j.policy_status
            Collector = $j.collector_online
            Vault     = "$($j.evidence_vault.records) ($($j.evidence_vault.integrity_status))"
            Allowlist = ($j.allowlist | Measure-Object).Count
            RAM_MiB   = [Math]::Round($j.working_set_kb / 1024, 2)
            Sensors   = "$($j.sensor_health_summary.active) ok / $($j.sensor_health_summary.degraded) deg"
        }
    } catch {
        [PSCustomObject]@{
            Source    = $p
            Status    = "PARSE_ERROR"
            Version   = "-"
            Mode      = "-"
            Policy    = "-"
            Collector = "-"
            Vault     = $_.Exception.Message
            Allowlist = 0
            RAM_MiB   = 0
            Sensors   = "-"
        }
    }
}

$rows | Format-Table -AutoSize
