<#
.SYNOPSIS
  Install the gmesdk.dll logging proxy into a Dune: Awakening client (test PCs only).
.DESCRIPTION
  Renames the game's gmesdk.dll to gmesdk_real.dll and puts the proxy in its place.
  Refuses to run while the game or BattlEye is running, or if the game's gmesdk.dll isn't
  a build the proxy was generated for. Undo with restore-proxy.ps1 (or Steam's
  "Verify integrity of game files").
  Launch the game with -nobattleye and join only a test server while the proxy is installed.
#>
param(
    [string]$GameDir = '',  # default: found from Steam's library list
    [string]$ProxyPath = (Join-Path $PSScriptRoot '..\proxy\out\bin\gmesdk.dll'),
    [string[]]$ExpectedSha256 = @(  # game gmesdk.dll builds the proxy works with
        '523D2EB6AADCEC767776482DE717F000835895B330F7654B85113E5110E717D4',  # 1.5
        'E139B263485EF25DBA0C90DFAD18290B7C15944E60EC2D0C5CE29466B7B3C278'   # 1.6.0
    ),
    [string[]]$Overrides = @(),
    [string[]]$Speakers = @(),  # e.g. 10001-10020,13628: fake_speakers (needs fake_join)
    [switch]$Talk,           # speaker_talk: follow each 102 with a 103 (needs -Speakers)
    [string]$Relay = '',     # voice relay (needs fake_join): auto, auto:port or host:port
    [string]$RelayPin = ''   # relay_pin: the fingerprint from `dune voice-relay status` (needs -Relay)
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'find-game.ps1')
if (-not $GameDir) { $GameDir = Find-DuneGameDir }

$allowedOverrides = 'fake_join', 'tone', 'loopback', 'speaker_tone', 'replay'
$Overrides = @($Overrides | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' })
foreach ($o in $Overrides) {
    if ($allowedOverrides -notcontains $o) { throw "Unknown override '$o'. Allowed: $($allowedOverrides -join ', ')." }
}
# Unquoted 10001-10020,13628 arrives as a list; quoted, as one string. Either way: one comma list.
$Speakers = ($Speakers | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ }) -join ','
if ($Speakers) {
    if ($Speakers -notmatch '^\d+(-\d+)?(,\d+(-\d+)?)*$') { throw "-Speakers must look like 10001-10020 or 10006,10007." }
    if ($Overrides -notcontains 'fake_join') { throw '-Speakers needs -Overrides fake_join.' }
}
if ($Talk -and -not $Speakers) { throw '-Talk needs -Speakers.' }
if ($Relay) {
    if ($Relay -notmatch '^(auto(:\d{1,5})?|[A-Za-z0-9.-]+:\d{1,5})$') {
        throw "-Relay must be auto, auto:port, or host:port (e.g. voice.example.com:19790)."
    }
    if ($Overrides -notcontains 'fake_join') { throw '-Relay needs -Overrides fake_join.' }
}
if ($RelayPin) {
    if (-not $Relay) { throw '-RelayPin needs -Relay.' }
    if ($RelayPin -notmatch '^[0-9a-fA-F]{32}$') { throw '-RelayPin must be the 32-character fingerprint from dune voice-relay status.' }
}

$bin = Join-Path $GameDir 'DuneSandbox\Plugins\TencentGME_Wwise\ThirdParty\x64_vc160\Release\bin'
$dll = Join-Path $bin 'gmesdk.dll'
$real = Join-Path $bin 'gmesdk_real.dll'
$state = Join-Path $bin 'gmeproxy-install.json'
$ini = Join-Path $bin 'gmeshim.ini'

if (Get-Process -Name 'DuneSandbox-Win64-Shipping', 'BEService', 'BEService_x64' -ErrorAction SilentlyContinue) {
    throw 'Close the game (and BattlEye) before installing the proxy.'
}
if (-not (Test-Path $dll)) { throw "gmesdk.dll not found at $bin" }
if (Test-Path $real) { throw 'gmesdk_real.dll already exists: the proxy looks installed. Run restore-proxy.ps1 first.' }
if (Test-Path $ini) { throw 'gmeshim.ini already exists: run restore-proxy.ps1 first.' }
if (-not (Test-Path $ProxyPath)) { throw "Proxy not built: $ProxyPath (run proxy\build.cmd)" }

$orig = (Get-FileHash $dll -Algorithm SHA256).Hash
if ($ExpectedSha256 -notcontains $orig) {
    throw "The game's gmesdk.dll ($orig) isn't a build the proxy was generated for. The game was probably patched: regenerate the export list and rebuild, then pass -ExpectedSha256."
}

Rename-Item $dll 'gmesdk_real.dll'
Copy-Item $ProxyPath $dll
@{ originalSha256 = $orig; proxySha256 = (Get-FileHash $dll -Algorithm SHA256).Hash; installedAt = (Get-Date).ToString('o') } |
    ConvertTo-Json | Set-Content $state -Encoding utf8

if ((Get-FileHash $real -Algorithm SHA256).Hash -ne $orig) { throw 'Post-check failed: gmesdk_real.dll does not match the original.' }
if ($Overrides.Count -gt 0) {
    $lines = @('[overrides]') + ($Overrides | ForEach-Object { "$_=1" })
    if ($Speakers) { $lines += "fake_speakers=$Speakers" }
    if ($Talk) { $lines += 'speaker_talk=1' }
    if ($Relay) { $lines += "relay=$Relay" }
    if ($RelayPin) { $lines += "relay_pin=$($RelayPin.ToLowerInvariant())" }
    Set-Content -Path $ini -Value $lines -Encoding ascii
    Write-Host "Overrides enabled: $($Overrides -join ', ')$(if ($Speakers) { "; fake_speakers=$Speakers" })$(if ($Relay) { "; relay=$Relay" })"
} else {
    Write-Host 'Overrides: none (plain logging proxy).'
}
Write-Host 'Proxy installed.'
Write-Host '  Launch with -nobattleye and join only the test server.'
Write-Host "  Logs: $env:LOCALAPPDATA\GmeProxy\"
Write-Host '  Undo: scripts\restore-proxy.ps1'
