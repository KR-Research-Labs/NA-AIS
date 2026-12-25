param(
    [string]$BinDir = "H:\AI_Secure\TATARUS-AEGIS-Sentinel\build\Release",
    [string]$OutputRoot = "H:\AI_Secure\TATARUS-AEGIS-Sentinel\VALIDATION\CAMPAIGN_1_0\results"
)

$ErrorActionPreference = "Stop"
$stamp = Get-Date -Format "yyyyMMdd_HHmmss"
$outDir = Join-Path $OutputRoot "ablation_$stamp"
New-Item -ItemType Directory -Path $outDir -Force | Out-Null

$runs = @(
    @{ Name = "na_ais_tests";             Exe = "na_ais_tests.exe";             Args = @() },
    @{ Name = "na_ais_watchdog_crash";    Exe = "na_ais_watchdog_crash_test.exe"; Args = @() },
    @{ Name = "na_ais_collector_selftest"; Exe = "na_ais_collector.exe";        Args = @("--self-test") },
    @{ Name = "tatarus_sdk_integration";  Exe = "tatarus_sdk_integration_test.exe"; Args = @() },
    @{ Name = "roh_causal_ablation";      Exe = "roh_causal_ablation.exe";      Args = @() },
    @{ Name = "na_ais_benchmark";         Exe = "na_ais_benchmark.exe";         Args = @() }
)

$summary = @()
foreach ($r in $runs) {
    $exePath = Join-Path $BinDir $r.Exe
    $logPath = Join-Path $outDir ($r.Name + ".log")
    if (-not (Test-Path $exePath)) {
        Write-Host "[SKIP] $($r.Name): binary not found ($exePath)"
        $summary += [pscustomobject]@{ Name = $r.Name; Status = "MISSING_BINARY"; ExitCode = -1 }
        continue
    }
    Write-Host "[RUN] $($r.Name)..."
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $out = & $exePath @($r.Args) 2>&1 | Out-String
    $ec = $LASTEXITCODE
    $sw.Stop()
    Set-Content -Path $logPath -Value $out -Encoding UTF8
    $status = if ($ec -eq 0) { "PASS" } else { "FAIL" }
    Write-Host "  [$status] exit=$ec elapsed_ms=$($sw.ElapsedMilliseconds)"
    $summary += [pscustomobject]@{
        Name = $r.Name
        Status = $status
        ExitCode = $ec
        ElapsedMs = $sw.ElapsedMilliseconds
        Log = ($r.Name + ".log")
    }
}

$summaryPath = Join-Path $outDir "ablation_summary.json"
$summary | ConvertTo-Json -Depth 3 | Set-Content -Path $summaryPath -Encoding UTF8
Write-Host "[OK] Campaign ablation results saved to: $outDir"
