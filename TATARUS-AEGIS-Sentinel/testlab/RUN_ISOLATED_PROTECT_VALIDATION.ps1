param(
    [string]$BinDir = "H:\AI_Secure\TATARUS-AEGIS-Sentinel\build\Release",
    [string]$OutputDir = "H:\AI_Secure\TATARUS-AEGIS-Sentinel\VALIDATION\isolated_protect"
)

$ErrorActionPreference = "Stop"

$svcExe = Join-Path $BinDir "sentinel_service.exe"
$wdExe = Join-Path $BinDir "sentinel_watchdog.exe"
$e2eExe = Join-Path $BinDir "sentinel_real_e2e.exe"
$stamp = Get-Date -Format "yyyyMMdd_HHmmss"
$workDir = Join-Path ([System.IO.Path]::GetTempPath()) "tatarus_isolated_protect_$stamp"
$cfgDir = Join-Path $workDir "config"
$rtDir = Join-Path $workDir "runtime"
New-Item -ItemType Directory -Path $cfgDir -Force | Out-Null
New-Item -ItemType Directory -Path $rtDir -Force | Out-Null
New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null

$polPath = Join-Path $cfgDir "network_policy.json"
@'
{
  "schema_version": "1.6.0",
  "blocked_ports": [4444],
  "blocked_ips": []
}
'@ | Set-Content -Path $polPath -Encoding UTF8

$results = [ordered]@{
    timestamp = (Get-Date).ToString("o")
    bin_dir = $BinDir
    fail_closed_unsigned = $false
    signed_policy_protect = $false
    real_e2e_passed = $false
    watchdog_recovery_passed = $false
}

try {
    # 1. Fail-closed unsigned policy test in Protect mode (must downgrade to Observe!)
    Write-Host "[1/4] Testing fail-closed unsigned policy in Protect mode..."
    $out1 = & $svcExe --mode Protect --ticks 1 --interval-ms 100 --no-etw --no-sysmon --runtime-dir $rtDir --net-policy $polPath 2>&1 | Out-String
    $live1 = Get-Content (Join-Path $rtDir "live_state.json") -Raw | ConvertFrom-Json
    if ($out1 -match "Fail-closed" -and $live1.mode -eq "Observe" -and $live1.policy_status -match "^FAIL_CLOSED_OBSERVE:") {
        $results.fail_closed_unsigned = $true
        Write-Host "  PASS: Unsigned Protect downgraded to Observe ($($live1.policy_status))"
    } else {
        Write-Host "  FAIL: Unexpected state mode=$($live1.mode) policy_status=$($live1.policy_status)"
    }

    # 2. Sign policy with service KeyManager and confirm Protect stays active
    Write-Host "[2/4] Signing isolated policy and verifying Protect mode stays active..."
    $signOut = & $svcExe --sign-policy $polPath --runtime-dir $rtDir 2>&1 | Out-String
    $out2 = & $svcExe --mode Protect --ticks 1 --interval-ms 100 --no-etw --no-sysmon --runtime-dir $rtDir --net-policy $polPath 2>&1 | Out-String
    $live2 = Get-Content (Join-Path $rtDir "live_state.json") -Raw | ConvertFrom-Json
    if ($live2.mode -eq "Protect" -and $live2.policy_status -eq "VALID_AUTHENTICATED") {
        $results.signed_policy_protect = $true
        Write-Host "  PASS: Signed Protect active (policy_status=$($live2.policy_status))"
    } else {
        Write-Host "  FAIL: mode=$($live2.mode) policy_status=$($live2.policy_status)"
    }

    # 3. Isolated real_world_e2e test
    Write-Host "[3/4] Running sentinel_real_e2e.exe..."
    $e2eOut = & $e2eExe 2>&1 | Out-String
    if ($LASTEXITCODE -eq 0) {
        $results.real_e2e_passed = $true
        Write-Host "  PASS: sentinel_real_e2e.exe exit=0"
    } else {
        Write-Host "  FAIL: sentinel_real_e2e.exe exit=$LASTEXITCODE"
    }

    # 4. Out-of-process watchdog self-check with missing heartbeat + synthetic ledger entry
    Write-Host "[4/4] Verifying sentinel_watchdog.exe --once on synthetic disposable process..."
    $child = Start-Process -FilePath "cmd.exe" -ArgumentList "/c ping -n 20 127.0.0.1 >nul" -PassThru -WindowStyle Hidden
    try {
        $ctFt = $child.StartTime.ToFileTimeUtc()
        $qDir = Join-Path $rtDir "quarantine"
        New-Item -ItemType Directory -Path $qDir -Force | Out-Null
        $ledger = Join-Path $qDir "suspended_ledger.tsv"
        Remove-Item (Join-Path $rtDir "service_heartbeat.txt") -Force -ErrorAction SilentlyContinue
        "$($child.Id)`t$ctFt`t$([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds())" | Set-Content -Path $ledger -Encoding ASCII
        $wdOut = & $wdExe --runtime-dir $rtDir --once --stale-ms 100 2>&1 | Out-String
        $logPath = Join-Path $rtDir "watchdog_recovery.log"
        if ($LASTEXITCODE -eq 0 -and (Test-Path $logPath) -and ((Get-Content $logPath -Raw) -match "RESUMED pid=$($child.Id)")) {
            $results.watchdog_recovery_passed = $true
            Write-Host "  PASS: Watchdog recovered disposable child PID=$($child.Id)"
        } else {
            Write-Host "  FAIL: Watchdog output: $wdOut"
        }
    } finally {
        if ($child -and -not $child.HasExited) {
            Stop-Process -Id $child.Id -Force -ErrorAction SilentlyContinue
        }
    }

    $reportPath = Join-Path $OutputDir "isolated_protect_validation_$stamp.json"
    $results | ConvertTo-Json -Depth 4 | Set-Content -Path $reportPath -Encoding UTF8
    Write-Host "[REPORT] $reportPath"
    $allOk = $results.fail_closed_unsigned -and $results.signed_policy_protect -and $results.real_e2e_passed -and $results.watchdog_recovery_passed
    if (-not $allOk) { exit 1 }
    exit 0
} finally {
    Remove-Item -Path $workDir -Recurse -Force -ErrorAction SilentlyContinue
}
