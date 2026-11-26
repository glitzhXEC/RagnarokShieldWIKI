#requires -Version 5.1
<#
  Install the Eternal-Origin eoPlayGuard package into a clean OpenKore.

  The game must not be running. Existing files are backed up as *.bak-eo.

  Usage:
    powershell -File install.ps1 -OpenKore C:\path\to\openkore `
      -Dll C:\path\to\Eternal-Origin\PlayGuard.dll -SpoofHwid
#>
param(
    [Parameter(Mandatory = $true)][string]$OpenKore,
    [string]$Dll = '',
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

$sys = Join-Path $OpenKore 'control\sys.txt'
Backup $sys
$sysText = Get-Content $sys -Raw
if ($sysText -notmatch '(?m)^loadPlugins_list\b.*\beoPlayGuard\b') {
    if ($sysText -match '(?m)^loadPlugins_list\s*(.*)$') {
        $sysText = [regex]::Replace($sysText, '(?m)^loadPlugins_list\s*(.*)$', {
            param($m)
            $list = $m.Groups[1].Value.Trim()
            if ($list.Length -eq 0) { 'loadPlugins_list eoPlayGuard' }
            else { 'loadPlugins_list ' + $list + ',eoPlayGuard' }
        })
        Set-Content -Path $sys -Value $sysText -NoNewline
        Write-Host 'added eoPlayGuard to loadPlugins_list'
    } else {
        Add-Content -Path $sys -Value "loadPlugins_list eoPlayGuard"
        Write-Host 'appended loadPlugins_list eoPlayGuard'
    }
}

$cfg = Join-Path $OpenKore 'control\config.txt'
Backup $cfg
$cfgText = Get-Content $cfg -Raw
if ($cfgText -notmatch '(?m)^debugPacket_exclude\b.*\b0BF6\b') {
    if ($cfgText -match '(?m)^debugPacket_exclude\s*(.*)$') {
        $cfgText = [regex]::Replace($cfgText, '(?m)^debugPacket_exclude\s*(.*)$', {
            param($m)
            $list = $m.Groups[1].Value.Trim()
            if ($list.Length -eq 0) { 'debugPacket_exclude 0BF6' }
            else { 'debugPacket_exclude ' + $list + ',0BF6' }
        })
        Set-Content -Path $cfg -Value $cfgText -NoNewline
    } else {
        Add-Content -Path $cfg -Value "debugPacket_exclude 0BF6"
    }
    Write-Host 'added 0BF6 to debugPacket_exclude'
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
Write-Host "  1. ensure Python is in PATH (or set oob_python in plugins\eoPlayGuard\config.txt)"
Write-Host "  2. start $OpenKore\start.exe"
Write-Host "  3. choose [Eternal Origin (20250716)]"
Write-Host "  4. check plugins\eoPlayGuard\packets.log and oob.log"
