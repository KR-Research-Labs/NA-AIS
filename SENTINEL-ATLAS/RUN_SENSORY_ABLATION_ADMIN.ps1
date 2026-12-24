param(
    [int]$Repeats = 1,
    [string]$Seed = '202612241340'
)

$ErrorActionPreference = 'Stop'
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    throw "Bitte in einer als Administrator gestarteten PowerShell (pwsh) ausfuehren."
}

$svc = Get-Service -Name 'Sysmon64' -ErrorAction SilentlyContinue
if (-not $svc -or $svc.Status -ne 'Running') {
    throw "Sysmon64 laeuft nicht. Bitte zuerst RUN_SYSMON_ATLAS_ADMIN.ps1 ausfuehren oder Sysmon64 starten."
}

$sExe   = 'H:\AI_Secure\TATARUS-AEGIS-Sentinel\build\Release\sentinel_service.exe'
$aExe   = 'H:\AI_Secure\SENTINEL-ATLAS\build\Release\atlas_controller.exe'
$tExe   = 'H:\AI_Secure\SENTINEL-ATLAS\build\Release\atlas_target.exe'
$outDir = 'H:\AI_Secure\SENTINEL-ATLAS\results'

$groups = @(
    @{ Name = 'A_PollingOnly';    Args = @('--no-etw', '--no-sysmon') },
    @{ Name = 'B_PollingAndETW';  Args = @('--no-sysmon') },
    @{ Name = 'C_PollingSysmon';  Args = @('--no-etw') },
    @{ Name = 'D_FullFusion';     Args = @() }
)

$summary = @()

foreach ($g in $groups) {
    Write-Host ""
    Write-Host "=============================================================="
    Write-Host "  ABLATION GROUP: $($g.Name) | Seed=$Seed | Repeats=$Repeats"
    Write-Host "=============================================================="

    $rtDir = "H:\AI_Secure\SENTINEL-ATLAS\runtime\ablation_$($g.Name)"
    if (Test-Path $rtDir) { Remove-Item -Recurse -Force $rtDir }
    New-Item -ItemType Directory -Force -Path $rtDir | Out-Null
    $liveJson = Join-Path $rtDir 'live_state.json'

    $sArgs = @('--mode','Observe','--interval-ms','150','--runtime-dir',$rtDir) + $g.Args
    $sProc = Start-Process -FilePath $sExe -ArgumentList $sArgs -PassThru -NoNewWindow `
        -RedirectStandardOutput (Join-Path $rtDir 'sentinel_stdout.log') `
        -RedirectStandardError  (Join-Path $rtDir 'sentinel_stderr.log')

    $ready = $false
    for ($i = 0; $i -lt 60; $i++) {
        if ((Test-Path $liveJson) -and ((Get-Item $liveJson).Length -gt 200)) {
            $ready = $true
            break
        }
        Start-Sleep -Milliseconds 250
    }
    if (-not $ready) {
        Stop-Process -Id $sProc.Id -Force -ErrorAction SilentlyContinue
        throw "Sentinel not ready for group $($g.Name)"
    }

    & $aExe --sentinel-live $liveJson --sentinel-exe $sExe --target-exe $tExe --out-dir $outDir --seed $Seed --repeats $Repeats
    $atlasExit = $LASTEXITCODE

    Set-Content -Path (Join-Path $rtDir 'stop.flag') -Value 'stop' -NoNewline
    if (-not $sProc.WaitForExit(10000)) {
        Stop-Process -Id $sProc.Id -Force -ErrorAction SilentlyContinue
    }

    $stdoutLines = if (Test-Path (Join-Path $rtDir 'sentinel_stdout.log')) { Get-Content (Join-Path $rtDir 'sentinel_stdout.log') } else { @() }
    $lastSnap = if (Test-Path $liveJson) { Get-Content $liveJson -Raw | ConvertFrom-Json } else { $null }
    $ramKb = if ($lastSnap) { $lastSnap.working_set_kb } else { 0 }
    $sysEv = if ($lastSnap -and $lastSnap.sysmon_sensor) { $lastSnap.sysmon_sensor.events } else { 0 }
    $etwEv = if ($lastSnap -and $lastSnap.etw_sensor) { $lastSnap.etw_sensor.events } else { 0 }
    $busDel = if ($lastSnap -and $lastSnap.event_bus) { $lastSnap.event_bus.delivered } else { 0 }

    $summary += [PSCustomObject]@{
        Group          = $g.Name
        AtlasExit      = $atlasExit
        SentinelExit   = $sProc.ExitCode
        RAM_KB         = $ramKb
        ETW_Events     = $etwEv
        Sysmon_Events  = $sysEv
        Bus_Delivered  = $busDel
        Vault_Line     = ($stdoutLines | Select-Object -Last 1)
    }

    Write-Host "--- $($g.Name) STDOUT ---"
    $stdoutLines | ForEach-Object { Write-Host $_ }
    Remove-Item -Recurse -Force $rtDir -ErrorAction SilentlyContinue
}

$sumPath = Join-Path $outDir 'sensory_ablation_summary.json'
$summary | ConvertTo-Json -Depth 4 | Set-Content -Path $sumPath -Encoding UTF8
Write-Host ""
Write-Host "=== 4-GROUP SENSORY ABLATION COMPLETE ==="
$summary | Format-Table Group, SentinelExit, RAM_KB, ETW_Events, Sysmon_Events, Bus_Delivered -AutoSize
Write-Host "Summary saved: $sumPath"
