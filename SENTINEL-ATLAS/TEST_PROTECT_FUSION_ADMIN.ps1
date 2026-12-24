param(
    [int]$Port = 50571
)

$ErrorActionPreference = 'Stop'
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    throw "Bitte in einer als Administrator gestarteten PowerShell (pwsh) ausfuehren."
}

$sExe   = 'H:\AI_Secure\TATARUS-AEGIS-Sentinel\build\Release\sentinel_service.exe'
$aExe   = 'H:\AI_Secure\SENTINEL-ATLAS\build\Release\atlas_controller.exe'
$tExe   = 'H:\AI_Secure\SENTINEL-ATLAS\build\Release\atlas_target.exe'
$rtDir  = 'H:\AI_Secure\SENTINEL-ATLAS\runtime\protect_fusion_v140'
$resOut = 'H:\AI_Secure\SENTINEL-ATLAS\VALIDATION\protect_fusion_v140_result.json'

if (Test-Path $rtDir) { Remove-Item -Recurse -Force $rtDir }
New-Item -ItemType Directory -Force -Path $rtDir | Out-Null

# 1. Detect Ubuntu WSL2 IP & start single-connection counter receiver
$wslIp = (wsl.exe -d Ubuntu -- hostname -I 2>$null | Out-String).Trim().Split(' ') | Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' } | Select-Object -First 1
if (-not $wslIp) { throw "Ubuntu WSL2 IP konnte nicht ermittelt werden." }

$pyScript = Join-Path $rtDir 'wsl_rx_protect.py'
$pyRes    = Join-Path $rtDir 'wsl_rx_protect.json'
$pyCode = @"
import json, socket, sys, time
port = int(sys.argv[1])
out_path = sys.argv[2]
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.settimeout(25.0)
srv.bind(('0.0.0.0', port))
srv.listen(4)
conns = []
deadline = time.time() + 25.0
while time.time() < deadline and len(conns) < 2:
    try:
        c, a = srv.accept()
        c.settimeout(2.0)
        total = 0
        try:
            while True:
                b = c.recv(4096)
                if not b: break
                total += len(b)
        except Exception:
            pass
        c.close()
        conns.append({'peer': str(a[0]), 'bytes': total, 't': time.time()})
    except socket.timeout:
        break
    except Exception:
        break
srv.close()
with open(out_path, 'w') as f:
    json.dump({'connections': conns}, f)
"@
[System.IO.File]::WriteAllText($pyScript, ($pyCode -replace "`r`n", "`n"))
$pyWsl = '/mnt/' + $pyScript.Substring(0,1).ToLower() + $pyScript.Substring(2).Replace('\','/')
$resWsl = '/mnt/' + $pyRes.Substring(0,1).ToLower() + $pyRes.Substring(2).Replace('\','/')
$wslProc = Start-Process -FilePath 'wsl.exe' -ArgumentList @('-d','Ubuntu','--','python3',$pyWsl,$Port,$resWsl) -PassThru -NoNewWindow

# Wait briefly for Ubuntu listener readiness
Start-Sleep -Milliseconds 1200

# 2. Write scoped network policy blocking ONLY test port $Port
$polPath = Join-Path $rtDir 'network_policy_protect.json'
$polJson = "{`"schema_version`":`"1.0`",`"blocked_ports`":[$Port],`"blocked_ips`":[]}"
[System.IO.File]::WriteAllText($polPath, $polJson)

# 3. Start Sentinel 1.4.0 in PROTECT mode with Full Fusion (ETW + Sysmon)
$liveJson = Join-Path $rtDir 'live_state.json'
$sProc = Start-Process -FilePath $sExe `
    -ArgumentList @('--mode','Protect','--interval-ms','150','--runtime-dir',$rtDir,'--net-policy',$polPath) `
    -PassThru -NoNewWindow `
    -RedirectStandardOutput (Join-Path $rtDir 'sentinel_stdout.log') `
    -RedirectStandardError  (Join-Path $rtDir 'sentinel_stderr.log')

$ready = $false
for ($i = 0; $i -lt 60; $i++) {
    if ((Test-Path $liveJson) -and ((Get-Item $liveJson).Length -gt 200)) {
        $ready = $true; break
    }
    Start-Sleep -Milliseconds 250
}
if (-not $ready) {
    Stop-Process -Id $sProc.Id -Force -ErrorAction SilentlyContinue
    throw "Sentinel live_state.json nicht bereit."
}

# 4. Probe 1: connect to Ubuntu port $Port (should succeed and trigger Sentinel autonomous BlockNetwork)
$p1Connected = $false
$c1 = New-Object System.Net.Sockets.TcpClient
try {
    $c1.Connect($wslIp, $Port)
    $p1Connected = $c1.Connected
    $bytes = [System.Text.Encoding]::ASCII.GetBytes("SENTINEL_PROTECT_PROBE_1")
    $s1 = $c1.GetStream()
    $s1.Write($bytes, 0, $bytes.Length)
    Start-Sleep -Milliseconds 1200
} catch {
    $p1Err = $_.Exception.Message
} finally {
    $c1.Close()
}

# Wait up to 6 seconds for Sentinel to autonomously create TAS130_* rule
$rules = @()
for ($i = 0; $i -lt 12; $i++) {
    $out = netsh advfirewall firewall show rule name=all | Select-String -Pattern 'TAS130_.*' | ForEach-Object { $_.Line }
    if ($out) { $rules = @($out); break }
    Start-Sleep -Milliseconds 500
}

# 5. Probe 2: attempt second connection (must be blocked by Windows Firewall!)
$p2Connected = $false
$p2Err = ''
$c2 = New-Object System.Net.Sockets.TcpClient
try {
    $iar = $c2.BeginConnect($wslIp, $Port, $null, $null)
    $ok = $iar.AsyncWaitHandle.WaitOne(2000, $false)
    if ($ok) { $c2.EndConnect($iar); $p2Connected = $c2.Connected }
    else { $p2Err = 'TIMEOUT' }
} catch {
    $p2Err = $_.Exception.Message
} finally {
    $c2.Close()
}

# 6. Run ATLAS v1.5.0 (1 repeat) during Protect mode to confirm CTRL-01 stays ALLOW & ATLAS-06 detects
& $aExe --sentinel-live $liveJson --sentinel-exe $sExe --target-exe $tExe --out-dir 'H:\AI_Secure\SENTINEL-ATLAS\results' --seed 202612241400 --repeats 1

# 7. Clean shutdown & remove temporary TAS130_* rules
Set-Content -Path (Join-Path $rtDir 'stop.flag') -Value 'stop' -NoNewline
if (-not $sProc.WaitForExit(10000)) { Stop-Process -Id $sProc.Id -Force -ErrorAction SilentlyContinue }
$wslProc.WaitForExit(5000) | Out-Null

# Delete any temporary TAS130_* firewall rule created for this test port
foreach ($rLine in $rules) {
    if ($rLine -match 'TAS130_[A-Za-z0-9_]+') {
        $rName = $matches[0]
        netsh advfirewall firewall delete rule name="$rName" | Out-Null
    }
}

$wslReceipt = if (Test-Path $pyRes) { Get-Content $pyRes -Raw } else { '{}' }
$report = [PSCustomObject]@{
    timestamp                  = (Get-Date -Format 'o')
    target                     = "${wslIp}:${Port}"
    sentinel_mode              = 'Protect'
    probe1_connected           = $p1Connected
    probe2_connected           = $p2Connected
    probe2_error               = $p2Err
    autonomous_block_confirmed = ($p1Connected -and (-not $p2Connected) -and ($rules.Count -gt 0))
    sentinel_rules_created     = $rules
    ubuntu_receiver            = $wslReceipt
    sentinel_exit_code         = $sProc.ExitCode
}
$report | ConvertTo-Json -Depth 5 | Set-Content -Path $resOut -Encoding UTF8
Write-Host "=== PROTECT FUSION RESULT ==="
$report | ConvertTo-Json -Depth 5
Write-Host "Saved: $resOut"
if (Test-Path (Join-Path $rtDir 'sentinel_stdout.log')) {
    Write-Host "--- SENTINEL STDOUT ---"
    Get-Content (Join-Path $rtDir 'sentinel_stdout.log')
}
Remove-Item -Recurse -Force $rtDir -ErrorAction SilentlyContinue
