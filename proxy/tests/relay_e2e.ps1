<#
.SYNOPSIS
  End-to-end check of the relay client: a local dune-voice-relay plus two proxy instances.
.DESCRIPTION
  Starts the relay on 127.0.0.1 with the dummy AppKey the test tokens were made with, then two
  smoke.exe "relay" clients (voice IDs 10005 and 13628) in the same room. Each must be told about
  the other (category 102), hear the other's test tone (440 or 880 Hz) through its bound receiver,
  and see a non-zero receive level. -Codec 1 (default) sends Opus, -Codec 0 raw 16 kHz PCM.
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
    [switch]$Auto
)
$env:SMOKE_RELAY_CODEC = "$Codec"
$env:SMOKE_RMQ_PORT = ''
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

# Tokens made by the Director's libAuthbuffer.so with the dummy key 0123456789abcdef, room bgtest_0_Survival_1.
$key = Join-Path $work 'appkey.txt'
Set-Content -Path $key -Value '0123456789abcdef' -NoNewline -Encoding ascii
$players = @(
    @{ id = '10005'; peer = '13628'; mic = 440; peerMic = 880
       token = '186697DE050BB95E88673A15904746EB653BC6ABB2EFA7C12872BB5A59A86E19D626567C4E5D62E9C85D2AFDCE4773337DA9B9D2696B60B413EFFBC014870445' },
    @{ id = '13628'; peer = '10005'; mic = 880; peerMic = 440
       token = 'FB844600EF8B34EE30D4CAD805745091B292A54F269EB6604B58FBADF90C88C37826AED8941B57FB9561FD110F57183DAB404B8C7588B3EA37FBCD11ADDB9829' }
)

$env:VOICE_RELAY_LISTEN = "127.0.0.1:$Port"
$env:VOICE_RELAY_APPKEY_FILE = $key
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
        $relayAddr = if ($Auto) { "auto:$Port" } else { "127.0.0.1:$Port" }
        $args = @('relay', $dir, $relayAddr, $p.id, $p.peer, $p.token, $p.mic, $p.peerMic)
        $procs += Start-Process -FilePath (Join-Path $bin 'smoke.exe') -ArgumentList $args -PassThru -NoNewWindow `
            -RedirectStandardOutput (Join-Path $dir 'out.txt')
    }
    $procs | Wait-Process -Timeout 40
    $failed = 0
    foreach ($i in 0..1) {
        $out = Get-Content (Join-Path (Join-Path $work $players[$i].id) 'out.txt') -Raw
        Write-Host "--- player $($players[$i].id) (exit $($procs[$i].ExitCode))"
        Write-Host $out.Trim()
        if ($procs[$i].ExitCode -ne 0) { $failed++ }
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
