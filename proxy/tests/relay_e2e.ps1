<#
.SYNOPSIS
  End-to-end check of the relay client: a local dune-voice-relay plus two proxy instances.
.DESCRIPTION
  Starts the relay on 127.0.0.1 with the dummy AppKey the test tokens were made with, then two
  smoke.exe "relay" clients (voice IDs 10005 and 13628) in the same room. Each must be told about
  the other (category 102), hear the other's test tone (440 or 880 Hz) through its bound receiver,
  and see a non-zero receive level. -Codec 1 (default) sends Opus, -Codec 0 raw 16 kHz PCM.
  Each player gets its own relay pin file (GMEPROXY_PINFILE). -PinMismatch pre-pins a different
  relay identity for the address: both players must then refuse to connect and log
  "relay identity changed".
  Tokens are signed v2 tokens minted by the relay binary (-mint-token) with a dummy key. With
  -Auto the relay port comes from the token's port hint. -VoiceOff (hint enabled=0) and -TooOld
  (minimum shim version 99) must stop the players connecting, with the matching log line.
  -Expired sends an expired token: the relay must refuse it once and the player must wait for a
  new token instead of retrying.
  Build the proxy first (proxy\build.cmd) and the relay for Windows:
    cd <selfhost-docker>\runtime\voice-relay
    docker run --rm -v ${PWD}:/src -w /src -e GOOS=windows -e GOARCH=amd64 golang:1.26-alpine go build -o voice-relay.exe .
#>
param(
    [Parameter(Mandatory)] [string]$RelayExe,
    [int]$Port = 19791,
    [ValidateSet(0, 1)] [int]$Codec = 1,
    # relay=auto: the players get no address. A local TCP listener stands in for the battlegroup
    # RabbitMQ; each player connects to it, and the proxy must find the relay from that.
    [switch]$Auto,
    [switch]$PinMismatch,
    [switch]$VoiceOff,
    [switch]$TooOld,
    [switch]$Expired
)
$negative = $PinMismatch -or $VoiceOff -or $TooOld -or $Expired
$env:SMOKE_RELAY_CODEC = "$Codec"
$env:SMOKE_RMQ_PORT = ''
$env:GMEPROXY_STATS_SECONDS = '5'  # so the network stats line shows up within the run
$rmqListener = $null
if ($Auto) {
    $rmqListener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
    $rmqListener.Start()  # connections complete in the backlog; nothing needs to accept them
    $env:SMOKE_RMQ_PORT = "$($rmqListener.LocalEndpoint.Port)"
}
$ErrorActionPreference = 'Stop'
$bin = Join-Path $PSScriptRoot '..\out\bin'
$work = Join-Path ([IO.Path]::GetTempPath()) ("relay-e2e-" + [guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Force $work | Out-Null

# Signed tokens from the relay binary, with the dummy key 0123456789abcdef, room bgtest_0_Survival_1.
$key = Join-Path $work 'appkey.txt'
Set-Content -Path $key -Value '0123456789abcdef' -NoNewline -Encoding ascii
$env:VOICE_RELAY_APPKEY_FILE = $key
$hints = @("2=$Port")
if ($VoiceOff) { $hints += '5=0' }
if ($TooOld) { $hints += '6=99' }
$mintArgs = @('-mint-token', '-room', 'bgtest_0_Survival_1', '-hints', ($hints -join ','))
if ($Expired) { $mintArgs += '-expired' }
$players = @(
    @{ id = '10005'; peer = '13628'; mic = 440; peerMic = 880 },
    @{ id = '13628'; peer = '10005'; mic = 880; peerMic = 440 }
)
foreach ($p in $players) {
    $p.token = (& $RelayExe @mintArgs -voice $p.id | Out-String).Trim()
    if ($LASTEXITCODE -ne 0 -or $p.token -notmatch '^44565432[0-9A-F]+$') { throw "could not mint a token for $($p.id)" }
}

function New-HexKey { -join ([Security.Cryptography.RandomNumberGenerator]::GetBytes(32) | ForEach-Object { $_.ToString('x2') }) }
$identity = Join-Path $work 'identity.txt'
Set-Content -Path $identity -Value (New-HexKey) -NoNewline -Encoding ascii

$env:VOICE_RELAY_LISTEN = "127.0.0.1:$Port"
$env:VOICE_RELAY_IDENTITY_FILE = $identity
$relayLog = Join-Path $work 'relay.log'
$relay = Start-Process -FilePath $RelayExe -PassThru -NoNewWindow -RedirectStandardError $relayLog
Start-Sleep -Milliseconds 500
$procs = @()
try {
    foreach ($p in $players) {
        $dir = Join-Path $work $p.id
        New-Item -ItemType Directory -Force $dir | Out-Null
        Copy-Item (Join-Path $bin 'gmesdk.dll') $dir
        Copy-Item (Join-Path $bin 'fake_real.dll') (Join-Path $dir 'gmesdk_real.dll')
        $relayAddr = if ($Auto) { 'auto' } else { "127.0.0.1:$Port" }
        $env:GMEPROXY_PINFILE = Join-Path $dir 'relay-pins.ini'
        if ($PinMismatch) {
            # Some other relay's (random) public key, as if this address had been pinned before.
            Set-Content -Path $env:GMEPROXY_PINFILE -Value "[pins]`r`n127.0.0.1:$Port=$(New-HexKey)`r`n" -Encoding ascii
        }
        $args = @('relay', $dir, $relayAddr, $p.id, $p.peer, $p.token, $p.mic, $p.peerMic)
        $procs += Start-Process -FilePath (Join-Path $bin 'smoke.exe') -ArgumentList $args -PassThru -NoNewWindow `
            -RedirectStandardOutput (Join-Path $dir 'out.txt')
    }
    $procs | Wait-Process -Timeout 40
    $failed = 0
    foreach ($i in 0..1) {
        $dir = Join-Path $work $players[$i].id
        $out = Get-Content (Join-Path $dir 'out.txt') -Raw
        Write-Host "--- player $($players[$i].id) (exit $($procs[$i].ExitCode))"
        Write-Host $out.Trim()
        $proxyLog = (Get-ChildItem $dir -Recurse -Filter 'gmeproxy-*.log' | Get-Content -Raw) -join "`n"
        $joined = $proxyLog -match 'joined as voice ID'
        if ($PinMismatch) {
            $refused = $proxyLog -match 'relay identity changed' -and -not $joined
            Write-Host "pin mismatch refused: $refused"
            if (-not $refused) { $failed++ }
        } elseif ($VoiceOff -or $TooOld) {
            $line = if ($VoiceOff) { 'voice is turned off on this server' } else { 'needs voice shim version 99 or newer' }
            $stopped = $proxyLog -match [regex]::Escape($line) -and -not $joined
            Write-Host "stopped by the token ($line): $stopped"
            if (-not $stopped) { $failed++ }
        } elseif ($Expired) {
            $rejects = ([regex]::Matches($proxyLog, 'rejected \(reason 7')).Count
            $held = $proxyLog -match 'waiting for a new voice token'
            Write-Host "expired: $rejects reject(s), waiting for a new token: $held"
            if ($rejects -ne 1 -or -not $held -or $joined) { $failed++ }
        } else {
            if ($proxyLog -match 'first contact with \S+: pinned relay identity ([0-9a-f]{32})') {
                Write-Host "pinned identity $($Matches[1])"
            } else { $failed++; Write-Host 'no first-contact pin logged' }
            if ($Auto -and $proxyLog -notmatch "voice token: relay \(game server\):$Port") {
                $failed++; Write-Host 'relay port not taken from the token'
            }
            if ($proxyLog -match "voice token: port $Port, [^\r\n]*valid 24 h") {
                Write-Host "token line: $($Matches[0])"
            } else { $failed++; Write-Host 'no voice token line logged' }
            if ($proxyLog -match 'last 5 s: [^\r\n]*lost \d+ \([\d.]+%\), late \d+, buffer ran dry \d+ time\(s\), round trip \d+/\d+/\d+ ms') {
                Write-Host "stats line: $($Matches[0])"
            } else { $failed++; Write-Host 'no network stats line with a round trip' }
            if ($procs[$i].ExitCode -ne 0) { $failed++ }
        }
    }
} finally {
    Stop-Process -Id $relay.Id -ErrorAction SilentlyContinue
    $relay.WaitForExit(3000) | Out-Null
    if ($rmqListener) { $rmqListener.Stop() }
}
Write-Host '--- relay log'
Get-Content $relayLog | Write-Host
if ($failed) { Write-Host "relay e2e: FAILED ($failed player(s))"; exit 1 }
Write-Host 'relay e2e: PASS'
Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue
