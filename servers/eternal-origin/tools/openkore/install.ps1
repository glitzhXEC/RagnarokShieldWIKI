#requires -Version 5.1
<#
  Install the Eternal-Origin eoPlayGuard package into a clean OpenKore.

  The game must not be running. Existing files are backed up as *.bak-eo.

  Usage:
    # Multi-server profile install (recommended):
    powershell -File install.ps1 -OpenKore C:\path\to\openkore `
      -Dll C:\path\to\Eternal-Origin\PlayGuard.dll -Profile eternal-origin -SpoofHwid
    # Single-server install (edits global control\sys.txt and control\config.txt):
    powershell -File install.ps1 -OpenKore C:\path\to\openkore `
      -Dll C:\path\to\Eternal-Origin\PlayGuard.dll -SpoofHwid
#>
param(
    [Parameter(Mandatory = $true)][string]$OpenKore,
    [string]$Dll = '',
    [string]$Profile = '',
    [switch]$SpoofHwid
)

$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot
$pluginSrc = Join-Path $here 'eoPlayGuard'
$recvSrc = Join-Path $here 'recvpackets_eo.txt'
$serverEntry = Join-Path $pluginSrc 'servers-entry.txt'

if (!(Test-Path (Join-Path $OpenKore 'start.exe'))) {
    throw "not an OpenKore folder: $OpenKore"
}
if (!(Test-Path $pluginSrc)) { throw "missing plugin folder: $pluginSrc" }

function Backup($path) {
    if (Test-Path $path) {
        $bak = "$path.bak-eo"
        if (!(Test-Path $bak)) { Copy-Item $path $bak -Force }
    }
}

$pluginDst = Join-Path $OpenKore 'plugins\eoPlayGuard'
New-Item -ItemType Directory -Force $pluginDst | Out-Null
Copy-Item (Join-Path $pluginSrc '*') $pluginDst -Recurse -Force
Remove-Item (Join-Path $pluginDst 'servers-entry.txt') -Force -ErrorAction SilentlyContinue

$tableDir = Join-Path $OpenKore 'tables\kRO'
New-Item -ItemType Directory -Force $tableDir | Out-Null
Copy-Item $recvSrc (Join-Path $tableDir 'recvpackets_eo.txt') -Force

$servers = Join-Path $OpenKore 'tables\servers.txt'
Backup $servers
if (!(Select-String -Path $servers -Pattern '^\[Eternal Origin \(20250716\)\]' -Quiet)) {
    Add-Content -Path $servers -Value "`r`n" -NoNewline
    Add-Content -Path $servers -Value (Get-Content $serverEntry -Raw) -NoNewline
    Write-Host 'added [Eternal Origin (20250716)] to tables\servers.txt'
}

function Ensure-CsvItem($path, $key, $item) {
    Backup $path
    $txt = Get-Content $path -Raw
    if ($txt -notmatch "(?m)^$key\b.*\b$([regex]::Escape($item))\b") {
        if ($txt -match "(?m)^$key\s*(.*)$") {
            $txt = [regex]::Replace($txt, "(?m)^$key\s*(.*)$", {
                param($m)
                $list = $m.Groups[1].Value.Trim()
                if ($list.Length -eq 0) { "$key $item" }
                else { "$key $list,$item" }
            })
            Set-Content -Path $path -Value $txt -NoNewline
        } else {
            Add-Content -Path $path -Value "$key $item"
        }
        Write-Host "added $item to $key in $path"
    }
}

if ($Profile -ne '') {
    $profDir = Join-Path $OpenKore "profiles\$Profile"
    New-Item -ItemType Directory -Force $profDir, (Join-Path $profDir 'logs') | Out-Null
    $sys = Join-Path $profDir 'sys.txt'
    if (!(Test-Path $sys)) {
        Set-Content -Path $sys -Value "loadPlugins 2`r`nloadPlugins_list macro,breakTime,raiseStat,raiseSkill,map,reconnect,eventMacro,item_weight_recorder,xconf,OTP,LatamChecksum,AdventureAgency,LATAMTranslate,eoPlayGuard`r`n" -NoNewline
        Write-Host "created $sys (stock utilities + eoPlayGuard, without profiles plugin)"
    } else {
        Ensure-CsvItem $sys 'loadPlugins_list' 'eoPlayGuard'
        if ((Get-Content $sys -Raw) -match '(?m)^loadPlugins_list\b.*\bprofiles\b') {
            Write-Warning "$sys still contains 'profiles' in loadPlugins_list - remove it before launching with --control"
        }
        if ((Get-Content $sys -Raw) -notmatch '(?m)^loadPlugins_list\b.*\breconnect\b') {
            Write-Warning "$sys has no 'reconnect'; add it or use the full stock list from guides/openkore/01-multi-server-profiles.md"
        }
    }
    $cfg = Join-Path $profDir 'config.txt'
    if (!(Test-Path $cfg)) {
        Set-Content -Path $cfg -Value "master Eternal Origin (20250716)`r`nserver 0`r`nXKore 0`r`nportalCompile 1`r`ndebugPacket_exclude 0BF6`r`n# Mode A (default, full login): add 'char 0' and a real loginPinCode.`r`n# Mode B (opt-in hold): leave 'char' empty; add 'pauseCharLogin 86400' only when explicitly holding (see guide 5A).`r`n" -NoNewline
        Write-Host "created $cfg"
    } else {
        Ensure-CsvItem $cfg 'debugPacket_exclude' '0BF6'
    }
} else {
    $sys = Join-Path $OpenKore 'control\sys.txt'
    Ensure-CsvItem $sys 'loadPlugins_list' 'eoPlayGuard'
    $cfg = Join-Path $OpenKore 'control\config.txt'
    Ensure-CsvItem $cfg 'debugPacket_exclude' '0BF6'
}

$hwidDst = Join-Path $pluginDst 'hwid.txt'
if ($Dll -ne '') {
    $mk = Join-Path $here '..\python\make_block1.py'
    python $mk --dll $Dll --write (Join-Path $pluginDst 'block1.txt')
}
if ($SpoofHwid) {
    $mk = Join-Path $here '..\python\make_spoof_hwid.py'
    python $mk --write (Join-Path $here 'spoof_hwid.txt') --sync-openkore $hwidDst
} elseif (!(Test-Path $hwidDst)) {
    Write-Host "NEXT: create $hwidDst (real or synthetic 64-char HWID)."
}

Write-Host ''
Write-Host 'installed. Next:'
Write-Host "  hold at character selection is opt-in: set 'pauseCharLogin 86400' only when you explicitly want to stop at the character list; otherwise the default flow enters the map."
Write-Host "  1. ensure Python is in PATH (or set oob_python in plugins\eoPlayGuard\config.txt)"
if ($Profile -ne '') {
    Write-Host "  2. launch profile:"
    Write-Host "     cd $OpenKore"
    Write-Host "     .\start.exe --control=`"profiles\$Profile;control`" --sys=profiles\$Profile\sys.txt --logs=profiles\$Profile\logs"
    Write-Host "  3. check plugins\eoPlayGuard\packets.log and oob.log"
} else {
    Write-Host "  2. start $OpenKore\start.exe"
    Write-Host "  3. choose [Eternal Origin (20250716)]"
    Write-Host "  4. check plugins\eoPlayGuard\packets.log and oob.log"
}
