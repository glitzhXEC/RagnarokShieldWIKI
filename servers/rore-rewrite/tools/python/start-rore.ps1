<#
.SYNOPSIS
  Start the RoRe : Rewrite stack: pure-Python relay (rore_proxy3.py) + OpenKore.

.DESCRIPTION
  Starts rore_proxy3.py on 127.0.0.1:6910 (login) / :6911 (char) / :6912 (map),
  waits until the login port accepts connections, then starts OpenKore with the
  rore-rewrite profile. Mode comes from profiles\rore-rewrite\config.txt:
  Mode A enters the map, Mode B holds at character selection.

  This script is a launcher only. It does NOT start the game client, does NOT
  contain credentials, and does NOT contain a HWID. All runtime inputs are
  parameters:
    -GameDir  folder with rog_shield.dll, RoRe_Client.exe and rog_shield.grf
    -Dll      optional explicit rog_shield.dll (default <GameDir>\rog_shield.dll);
              it must sit in the same folder as RoRe_Client.exe and rog_shield.grf
              because the relay derives its hash inputs from the DLL's folder
    -Hwid     16-char lowercase hex HWID consistent with -Parts (RSID2 formula)
    -Parts    p= string: guid,vol,smbios,disk,mac,id8,vm
    -SByte    s= byte, hex (default 80)

  Generate -Hwid/-Parts with the local generator:
    python .\gen_synthetic_hwid.py --out .\rore-hwid.json
  Never reuse a HWID while the real client is online, and never commit one.

  Sources: servers/rore-rewrite/rog-shield/07-openkore-integration.md §6.2,
  guides/openkore/01-multi-server-profiles.md §2 (Option A).

.EXAMPLE
  .\start-rore.ps1 -GameDir "C:\Games\RoRe_v6" -Hwid <16-hex> -Parts "<p-string>"
#>
[CmdletBinding()]
param(
    [string]$GameDir,
    [string]$Dll,
    [string]$Hwid,
    [string]$Parts,
    [string]$SByte = "80",
    [string]$LoginUpstream = "35.186.213.204:22093",
    [string]$Python = "python",
    [string]$KoreRoot,
    [int]$RelayWaitSeconds = 60
)

$ErrorActionPreference = "Stop"

function Fail([string]$Message) {
    Write-Host "start-rore: ERROR: $Message" -ForegroundColor Red
    exit 1
}

function Quote-Arg([string]$Value) {
    if ($Value -match '[\s"]') { return '"' + ($Value -replace '"', '\"') + '"' }
    return $Value
}

if (-not $GameDir) { Fail "-GameDir is required (folder containing rog_shield.dll / RoRe_Client.exe / rog_shield.grf)." }
if (-not $Hwid)   { Fail "-Hwid is required (16-char lowercase hex; generate per login, do not store)." }
if (-not $Parts)  { Fail "-Parts is required (p= string: guid,vol,smbios,disk,mac,id8,vm)." }
if ($Hwid -notmatch '^[0-9a-f]{16}$') {
    Fail "-Hwid must be exactly 16 lowercase hex characters (8 bytes), consistent with -Parts (code 16 otherwise)."
}
if ($SByte -notmatch '^(0x)?[0-9A-Fa-f]{1,2}$') {
    Fail "-SByte must be a hex byte, e.g. 80."
}
if (($Parts -split ',').Count -ne 7) {
    Fail "-Parts must have 7 comma-separated fields: guid,vol,smbios,disk,mac,id8,vm."
}

if (-not (Test-Path -LiteralPath $GameDir -PathType Container)) { Fail "game folder not found: $GameDir" }
if (-not $Dll) { $Dll = Join-Path $GameDir "rog_shield.dll" }
if (-not (Test-Path -LiteralPath $Dll -PathType Leaf)) { Fail "rog_shield.dll not found: $Dll" }

$relayDir = $PSScriptRoot
$proxy = Join-Path $relayDir "rore_proxy3.py"
if (-not (Test-Path -LiteralPath $proxy -PathType Leaf)) { Fail "relay not found: $proxy" }

if (-not $KoreRoot) { $KoreRoot = Join-Path (Split-Path -Parent $relayDir) "openkore-master" }
if (-not (Test-Path -LiteralPath $KoreRoot -PathType Container)) { Fail "OpenKore folder not found: $KoreRoot" }
$startExe = Join-Path $KoreRoot "start.exe"
if (-not (Test-Path -LiteralPath $startExe -PathType Leaf)) { Fail "OpenKore start.exe not found: $startExe" }
$recvpackets = Join-Path $KoreRoot "tables\kRO\recvpackets_rore.txt"
if (-not (Test-Path -LiteralPath $recvpackets -PathType Leaf)) { Fail "recvpackets not found: $recvpackets" }
$profileDir = Join-Path $KoreRoot "profiles\rore-rewrite"
if (-not (Test-Path -LiteralPath (Join-Path $profileDir "config.txt") -PathType Leaf)) { Fail "profile config not found: $profileDir\config.txt" }

# Generated relay evidence (frames.log, liveproof.log) goes to %TEMP% by
# default so it never lands in the wiki checkout. Not a credential.
$relayLogs = if ($env:RORE_EVIDENCE_DIR) { $env:RORE_EVIDENCE_DIR } else {
    Join-Path $env:TEMP "rore-smoke\relay-logs"
}
New-Item -ItemType Directory -Force -Path $relayLogs | Out-Null
$env:RORE_EVIDENCE_DIR = $relayLogs
$env:RORE_GAME_DIR = $GameDir

$relayArgs = @(
    (Quote-Arg $proxy),
    "--login-upstream", (Quote-Arg $LoginUpstream),
    "--dll", (Quote-Arg $Dll),
    "--game-dir", (Quote-Arg $GameDir),
    "--recvpackets", (Quote-Arg $recvpackets),
    "--hwid", (Quote-Arg $Hwid),
    "--parts", (Quote-Arg $Parts),
    "--s-byte", (Quote-Arg $SByte)
) -join ' '

$relayOut = Join-Path $relayLogs "relay_stdout.log"
$relayErr = Join-Path $relayLogs "relay_stderr.log"

Write-Host "start-rore: relay  $Python $relayArgs"
Write-Host "start-rore: kore   $startExe (mode from profiles\rore-rewrite\config.txt)"

$relay = Start-Process -FilePath $Python -ArgumentList $relayArgs -WorkingDirectory $relayDir -PassThru -WindowStyle Hidden -RedirectStandardOutput $relayOut -RedirectStandardError $relayErr

function Stop-RelayAndFail([string]$Message) {
    if ($relay -and -not $relay.HasExited) {
        Stop-Process -Id $relay.Id -Force -ErrorAction SilentlyContinue
    }
    Fail $Message
}

try {
    $deadline = (Get-Date).AddSeconds($RelayWaitSeconds)
    $listening = $false
    while ((Get-Date) -lt $deadline) {
        if ($relay.HasExited) { Stop-RelayAndFail "relay exited early (code $($relay.ExitCode)); see $relayOut / $relayErr" }
        $client = New-Object System.Net.Sockets.TcpClient
        try {
            $client.Connect("127.0.0.1", 6910)
            $listening = $client.Connected
        } catch {
            $listening = $false
        } finally {
            $client.Dispose()
        }
        if ($listening) { break }
        Start-Sleep -Milliseconds 500
    }
    if (-not $listening) { Stop-RelayAndFail "relay did not listen on 127.0.0.1:6910 within $RelayWaitSeconds s" }

    Write-Host "start-rore: relay listening on 127.0.0.1:6910/6911/6912; starting OpenKore"
    Write-Host "start-rore: OpenKore will prompt for username/password; they are not stored in this tree."

    $koreArgs = @(
        '--control=profiles\rore-rewrite;control',
        '--sys=profiles\rore-rewrite\sys.txt',
        '--logs=profiles\rore-rewrite\logs',
        '--ai=manual'
    )

    Push-Location -LiteralPath $KoreRoot
    try {
        & $startExe @koreArgs
        $koreExit = $LASTEXITCODE
    } finally {
        Pop-Location
    }
    Write-Host "start-rore: OpenKore exited with code $koreExit"
}
finally {
    if ($relay -and -not $relay.HasExited) {
        Write-Host "start-rore: stopping relay (pid $($relay.Id))"
        Stop-Process -Id $relay.Id -Force -ErrorAction SilentlyContinue
    }
}
