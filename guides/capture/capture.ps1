# capture.ps1 - generic passive packet capture for Ragnarok private servers
#
# Windows 11 (pktmon). Run from an ELEVATED PowerShell.
#
#   .\capture.ps1 start -Out myserver -FilterIp 1.2.3.4 -FilterPort 6900,6121,5121
#   ... let the client log in ...
#   .\capture.ps1 stop  -Out myserver
#
#   .\capture.ps1 start -Out myserver -NoFilter        # host unknown: capture all
#   .\capture.ps1 status
#
# Notes
#  * filters are INCLUSIVE: traffic must match at least one filter; pktmon has
#    no exclude and no port ranges (one or two ports per filter at most).
#  * -FilterIp accepts CIDR (e.g. 168.222.60.0/24).
#  * DNS (udp/53) is added automatically unless -NoDns, so a hostname-based
#    login server is still visible in the capture.
#  * pktmon writes ETL; `stop` converts to pcapng for pcap_tools.py.

param(
    [Parameter(Mandatory = $true, Position = 0)]
    [ValidateSet('start', 'stop', 'status', 'convert')]
    [string]$Action,

    [string]$Out = 'ro-capture',
    [string[]]$FilterIp = @(),
    [int[]]$FilterPort = @(),
    [switch]$NoFilter,
    [switch]$NoDns,
    [int]$PktSize = 512,
    [int]$FileSizeMB = 128,
    [string]$Dir = (Join-Path $env:TEMP 'ro_capture')
)

$ErrorActionPreference = 'Stop'
$etlBase = Join-Path $Dir $Out
$log = Join-Path $Dir "$Out.log"

function Say($m) {
    $line = "$(Get-Date -Format 'HH:mm:ss')  $m"
    Write-Host $line
    if (Test-Path $Dir) { Add-Content -Path $log -Value $line -Encoding utf8 }
}

function Assert-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p = New-Object Security.Principal.WindowsPrincipal($id)
    if (-not $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'pktmon needs an elevated PowerShell (Run as Administrator).'
    }
}

New-Item -ItemType Directory -Force -Path $Dir | Out-Null

switch ($Action) {
    'start' {
        Assert-Admin
        Remove-Item $log -ErrorAction SilentlyContinue
        Say "=== capture start: $Out ==="
        $prevPref = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        & pktmon stop 2>&1 | Out-Null
        & pktmon filter remove 2>&1 | Out-Null
        $ErrorActionPreference = $prevPref
        Remove-Item "$etlBase*.etl" -ErrorAction SilentlyContinue

        if (-not $NoFilter) {
            $i = 0
            foreach ($ip in $FilterIp) {
                $i++
                & pktmon filter add "$Out-ip$i" -i $ip | Out-Null
                Say "filter ip: $ip"
            }
            $i = 0
            foreach ($port in $FilterPort) {
                $i++
                & pktmon filter add "$Out-port$i" -p $port | Out-Null
                Say "filter port: $port"
            }
            if (-not $NoDns) {
                & pktmon filter add "$Out-dns" -t UDP -p 53 | Out-Null
                Say 'filter: udp/53 (DNS)'
            }
        } else {
            Say 'no filters: capturing ALL traffic (expect unrelated noise)'
        }

        & pktmon start --capture --pkt-size $PktSize --log-mode multi-file `
            --file-size $FileSizeMB --file-name "$etlBase.etl" 2>&1 |
            ForEach-Object { Say "pktmon: $_" }
        Say "=== capturing to $etlBase`*.etl - reproduce the action now ==="
    }
    'stop' {
        Assert-Admin
        Say "=== capture stop: $Out ==="
        $prevPref = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        & pktmon stop 2>&1 | ForEach-Object { Say "pktmon: $_" }
        & pktmon filter remove 2>&1 | Out-Null
        $ErrorActionPreference = $prevPref
        $files = Get-ChildItem "$etlBase*.etl" -ErrorAction SilentlyContinue | Sort-Object Name
        if (-not $files) { Say 'no etl files found'; break }
        Say ('etl: ' + (($files | ForEach-Object { "$($_.Name)=$($_.Length)" }) -join ', '))
        $n = 0
        foreach ($f in $files) {
            $n++
            $pc = Join-Path $Dir ("{0}-{1}.pcapng" -f $Out, $n)
            Say "convert $($f.Name) -> $pc"
            & pktmon etl2pcap $f.FullName --out $pc 2>&1 | ForEach-Object { Say "  $_" }
        }
        Say '=== done: analyse with pcap_tools.py ==='
    }
    'convert' {
        Assert-Admin
        $files = Get-ChildItem "$etlBase*.etl" -ErrorAction SilentlyContinue | Sort-Object Name
        $n = 0
        foreach ($f in $files) {
            $n++
            $pc = Join-Path $Dir ("{0}-{1}.pcapng" -f $Out, $n)
            Say "convert $($f.Name) -> $pc"
            & pktmon etl2pcap $f.FullName --out $pc 2>&1 | ForEach-Object { Say "  $_" }
        }
    }
    'status' {
        & pktmon filter list
        & pktmon status
    }
}
