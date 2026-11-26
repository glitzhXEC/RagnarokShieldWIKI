#requires -RunAsAdministrator
<#
  Capture a fixed window AFTER the game is detected, so post-map OOB traffic
  (Hwban .58/.31, monitor .37, assist .40:3000) is included even if the client
  is still running.

  Usage:
    powershell -File tools\capture_oob.ps1 -Seconds 120

  Flow:
    1. start PktMon with the OOB/game ports and hosts
    2. wait for Rag.exe
    3. capture for -Seconds while you log in, enter the map, and stay there
    4. stop, convert to pcapng, delete ETL, write last-oob.txt
#>
param(
    [int]$Seconds = 120,
    [int]$MaxWaitStartSec = 600
)

$ErrorActionPreference = 'Stop'
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$dir = Join-Path $env:TEMP 'eo_capture'
New-Item -ItemType Directory -Force -Path $dir | Out-Null
$etl = Join-Path $dir "oob-$stamp.etl"
$pcap = Join-Path $dir "oob-$stamp.pcapng"
$status = Join-Path $dir "oob-$stamp.txt"

function Note([string]$s) {
    $line = "$(Get-Date -Format 'HH:mm:ss') $s"
    Add-Content -Path $status -Value $line
    Write-Host $line
}

Note "start etl=$etl seconds=$Seconds"
pktmon filter remove 2>$null | Out-Null
foreach ($port in 6900, 6121, 5121, 3000, 8080, 25603, 443) {
    pktmon filter add -p $port | Out-Null
}
foreach ($ip in '168.222.60.40', '168.222.20.31', '168.222.20.58', '168.222.60.37') {
    pktmon filter add -i $ip | Out-Null
}
Note "filters ready"

try {
    pktmon start --capture --pkt-size 0 -f $etl | Out-Null
    Note "capturing; start Rag.exe now"

    $deadline = (Get-Date).AddSeconds($MaxWaitStartSec)
    $proc = $null
    while ((Get-Date) -lt $deadline) {
        $proc = Get-Process -Name Rag, Ragexe -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($proc) { break }
        Start-Sleep -Milliseconds 500
    }

    if (-not $proc) {
        Note "game not detected within $MaxWaitStartSec s"
    } else {
        Note "game detected pid=$($proc.Id); capturing $Seconds s (enter the map and stay there)"
        Start-Sleep -Seconds $Seconds
        Note "window elapsed"
    }
}
finally {
    pktmon stop 2>$null | Out-Null
    pktmon filter remove 2>$null | Out-Null
    Note "stopped"
}

if (Test-Path $etl) {
    pktmon etl2pcap $etl -o $pcap | Out-Null
    Remove-Item -Force $etl -ErrorAction SilentlyContinue
}
if (Test-Path $pcap) {
    Set-Content -Path (Join-Path $dir 'last-oob.txt') -Value $pcap -Encoding ASCII
    Note "pcap=$pcap"
}
