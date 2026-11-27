<#
.SYNOPSIS
  Remove the gmesdk.dll logging proxy and restore the game's original DLL.
.DESCRIPTION
  Moves gmesdk_real.dll back to gmesdk.dll, then verifies the restored file's hash against
  the one recorded at install time. If anything doesn't match, run Steam's
  "Verify integrity of game files" before playing on official servers.
#>
param(
    [string]$GameDir = ''  # default: found from Steam's library list
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'find-game.ps1')
if (-not $GameDir) { $GameDir = Find-DuneGameDir }

$bin = Join-Path $GameDir 'DuneSandbox\Plugins\TencentGME_Wwise\ThirdParty\x64_vc160\Release\bin'
$dll = Join-Path $bin 'gmesdk.dll'
$real = Join-Path $bin 'gmesdk_real.dll'
$state = Join-Path $bin 'gmeproxy-install.json'
$ini = Join-Path $bin 'gmeshim.ini'

if (Get-Process -Name 'DuneSandbox-Win64-Shipping' -ErrorAction SilentlyContinue) {
    throw 'Close the game before restoring.'
}
if (-not (Test-Path $real)) {
    $now = if (Test-Path $dll) { (Get-FileHash $dll -Algorithm SHA256).Hash } else { 'missing' }
    Write-Host "Proxy not installed (no gmesdk_real.dll). Current gmesdk.dll: $now"
    if (Test-Path $ini) { Remove-Item $ini -Force }
    exit 0
}
$expected = if (Test-Path $state) { (Get-Content $state -Raw | ConvertFrom-Json).originalSha256 } else { $null }
$realHash = (Get-FileHash $real -Algorithm SHA256).Hash
if ($expected -and $realHash -ne $expected) {
    throw "gmesdk_real.dll ($realHash) doesn't match the recorded original ($expected). Leaving files as they are; use Steam's Verify integrity."
}

Move-Item $real $dll -Force
Remove-Item $state -ErrorAction SilentlyContinue
if (Test-Path $ini) { Remove-Item $ini -Force }

$final = (Get-FileHash $dll -Algorithm SHA256).Hash
if (Test-Path $real) { throw 'Post-check failed: gmesdk_real.dll still present.' }
if (Test-Path $ini) { throw 'Post-check failed: gmeshim.ini still present.' }
if ($expected -and $final -ne $expected) { throw "Post-check failed: gmesdk.dll is $final, expected $expected." }
Write-Host "Original gmesdk.dll restored ($final)."
