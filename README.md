<div align="center">

<img src="docs/gme-voice-shim-banner.png" alt="GME Voice Shim, DuneDocker.app" width="800">

**In-game proximity voice for self-hosted Dune: Awakening servers**

A tool in the [DuneDocker.app](https://dunedocker.app/) family.

![Platform](https://img.shields.io/badge/Platform-Windows%20x64-0078D4) ![Language](https://img.shields.io/badge/C%2B%2B-MSVC%202022-00599C) ![Codec](https://img.shields.io/badge/Codec-Opus%201.5.2-blue) ![Encryption](https://img.shields.io/badge/Encryption-X25519%20%2B%20AES--GCM-blue) ![BattlEye](https://img.shields.io/badge/BattlEye-Off%20required-red) ![Status](https://img.shields.io/badge/Status-Experimental-orange) [![License](https://img.shields.io/badge/License-MIT-brightgreen)](LICENSE) [![DuneDocker.app](https://img.shields.io/badge/Website-DuneDocker.app-f47fff)](https://dunedocker.app/)

</div>

A drop-in replacement for the game client's Tencent `gmesdk.dll`. It forwards every call to the
original (renamed `gmesdk_real.dll`) and adds what a self-hosted server is missing: it captures
your microphone, sends it to the [dune-voice-relay](https://github.com/DuneDocker-app/dune-voice-relay)
on your server, and feeds other players' voices back into Dune's own voice path, so you hear
them from their characters with the in-game talking icons.

> [!WARNING]
> This modifies the game client. Use it only with BattlEye off (`-nobattleye`) on self-hosted
> servers. A modified client file on an official server risks a ban.

## Install (players)

1. Close the game and run:
   ```powershell
   scripts\install-proxy.ps1 -Overrides fake_join -Relay auto
   ```
   It refuses while the game or BattlEye is running, or if your `gmesdk.dll` isn't the build the
   proxy was made for.
2. Launch with `-nobattleye`, join the server, and hold **V** to talk near other players.
3. To undo, close the game and run `scripts\restore-proxy.ps1`. It restores the original and
   checks its hash. If in doubt, use Steam's *Verify integrity of game files*.

The server owner must turn on the relay (`dune voice-relay enable`) and forward UDP 19790.

## How it works

| Piece | What it does |
|---|---|
| **Mic capture** | Records your mic directly through WASAPI (the device the game selected), with AGC and an adaptive noise gate. Game music and NPCs are never sent. |
| **Push-to-talk** | Sends only while V is held (`RefEnableSendStream`) and the gate is open. |
| **Relay link** | Finds the relay at the game server's address, logs in with the signed voice token from the Director over an X25519 + AES-128-GCM channel, and pins the relay's identity. |
| **Audio** | 20 ms Opus frames (48 kHz mono, 24 kbit/s unless the server sets another, in-band FEC); per-speaker decoders with loss concealment and a 3-frame jitter buffer. |
| **Game side** | Announces in-range speakers to the game, which binds each one to that player's character and plays their audio through Wwise. |

## Configuration (`gmeshim.ini`)

`install-proxy.ps1` writes this file next to the proxy. Everything is off unless enabled under
`[overrides]`.

### Relay

| Setting | Meaning |
|---|---|
| `fake_join=1` | Required. Tells the game it joined the voice room |
| `relay=auto` | Use the game server's address (its RabbitMQ connection, TCP 31982) and the relay port from the voice token (19790 if the token has none) |
| `relay=auto:PORT` / `relay=HOST:PORT` | Force a port, or an explicit address (the token's hints are then ignored) |
| `relay_pin=FINGERPRINT` | Lock to this relay from the first connection (`install-proxy.ps1 -RelayPin`) |
| `relay_auto_port` | RabbitMQ port used to find the server (default 31982) |
| `relay_codec=0` | Send 16 kHz PCM instead of Opus, for debugging |

Without `relay_pin`, the first identity seen for an address is remembered in
`%LOCALAPPDATA%\GmeProxy\relay-pins.ini`; a different one later is refused with
`relay identity changed for <address>`.

> [!NOTE]
> **Playing on several servers:** keep `relay=auto` and leave `relay_pin` unset. The client then
> follows whichever server you join and remembers each relay separately. `relay_pin` is a single
> value for every server, so any other server's relay is refused; and `relay=HOST:PORT` always
> uses that one relay, which rejects you on other servers.

**Server hints.** This is compatibility version 3 (logged as `voice shim version 3`). The server's signed
voice token can carry hints, which `relay=auto` follows: the relay port and host, the voice range
cap, the Opus bitrate, whether voice is on (`voice is turned off on this server` otherwise), and a
minimum client version (`this server needs voice shim version N or newer; update your kit`). The
client can't check the token's signature, so hints only steer this client; the relay enforces range
itself. Each new token is logged as `voice token: port ..., valid N h` (the hints only, never the
token). Once a minute while connected, the log shows frames sent, received and concealed, frames
lost (with %) and late, how often the jitter buffer ran dry, and the round trip to the relay
(min/avg/max, from a PING every 15 s). When the relay refuses a token (bad, mismatched or expired: `voice token expired; change
map or relog`), the client waits for the game to hand it a new one instead of retrying.

### Audio

| Setting | Default | Meaning |
|---|---|---|
| `level_gate_db` | `-50` | Absolute floor for the speech gate (also needs 6 dB over the noise floor) |
| `recv_gate` | `1` | `0` passes received hiss through the gate |
| `agc` / `agc_target_rms` / `agc_max_gain` | `1` / `4000` / `16` | Mic automatic gain control |
| `mic_capture` | `1` | Capture the mic directly; `0` sends nothing |

### Log level

| `log_level` | Keeps (each adds to the one before) |
|---|---|
| `warn` | Problems: no relay, refused, reconnecting, microphone failed. The first line is always kept |
| `info` (default) | Connection, push-to-talk, microphone, and the statistics once a minute |
| `debug` | Plugin messages, audio levels once a second, call counts |
| `trace` | Every `GMESDK_*` call, with arguments and short memory dumps. Tens of MB a session: research only |

A missing or unknown value is `info`. `GMEPROXY_LOG_LEVEL` overrides the file.

### Testing without a relay

| Setting | Meaning |
|---|---|
| `replay=1` | Record while V is held and play it back once from a fake speaker |
| `loopback=1` | Play your mic back 1 s late |
| `tone=1` | 440 Hz beep, 1 s in every 5 |
| `speaker_tone=1` | Deliver the beep or loopback as a remote speaker |
| `fake_speakers=10001-10020` | Announce these voice IDs as speakers (`install-proxy.ps1 -Speakers`) |
| `send_vtbl` / `recv_vtbl` | Override automatic send/receive delegate detection |

Voice IDs are `10000 + player_state_id` from the game database's `dune.player_state`.

## Building

Needs Visual Studio 2022 with the C++ x64 tools. The first time, fetch and build libopus
(pinned SHA256, static `/MT`, gitignored):

```powershell
proxy\third_party\get-opus.ps1
proxy\build.cmd
```

The output is `proxy\out\bin\gmesdk.dll`.

### Tests

| Command | Checks |
|---|---|
| `smoke.exe fake <dir>` | Forwarding against `tests\fake_real.cpp`: stack and variadic args, float returns, delegate wrapping, out-params, logging and redaction |
| `smoke.exe tone\|loopback\|speaker\|speakers\|agc\|replay\|mic <dir>` | Each override against the fake DLL |
| `smoke.exe logdefault\|logunknown\|logwarn\|loginfo\|logdebug\|logtrace <dir>` | Each log level keeps its own lines, and calls are forwarded and hooked the same at all of them |
| `smoke.exe relaynomix <dir>` | Nothing is sent without mic capture |
| `smoke.exe real <dir>` | The game's DLL loads behind the proxy and all 105 exports resolve |
| `hints_test.exe` | Token-hint parsing against tokens made by the server's token library |
| `tests\relay_e2e.ps1 -RelayExe <exe> [-Codec 0\|1] [-Auto] [-PinMismatch] [-VoiceOff] [-TooOld] [-Expired]` | A local relay and two proxies hear each other's tone and pin the relay; the relay mints signed tokens. The last three check that the client stops for a voice-off hint, a newer minimum version, or an expired token |

Each `<dir>` holds the proxy as `gmesdk.dll` and the target as `gmesdk_real.dll`.

### Versions

| Number | Where | Changes when |
|---|---|---|
| Release, e.g. `0.3.0` | `VERSION`, tag `v0.3.0` | Every release |
| Compatibility, `3` | `kShimVersion` in `relay.cpp` | Servers may need to refuse older clients (`--min-shim`) |
| Wire protocol, `2` | `kProtoVer` in `relay.cpp` | The packet format changes |

While the release is 0.x, its middle number equals the compatibility number, so a client told it
needs voice shim version 4 needs release 0.4.0 or newer; the build fails if the two disagree. Fixes
raise only the last number. The DLL shows its release and commit under Properties > Details (Product
version) and in the log's first line; `-dirty` means it was built with uncommitted changes.

To release: update `VERSION` and [CHANGELOG.md](CHANGELOG.md), commit, build and test from a clean
checkout of that commit, then tag it `v<VERSION>`.

The release zip holds the built `gmesdk.dll`, a `gmeshim.ini` with `fake_join=1` and `relay=auto`
under `[overrides]`, `LICENSE`, `THIRD-PARTY-NOTICES.md`, and
[packaging/INSTRUCTIONS.txt](packaging/INSTRUCTIONS.txt) with its placeholders filled in:

| Placeholder | Value |
|---|---|
| `@VERSION@` | The release in `VERSION` |
| `@COMPAT@` | `kShimVersion` |
| `@SHA256@` | SHA256 of the built `gmesdk.dll` |
| `@GAME_SHA256@` | SHA256 of each supported game `gmesdk.dll`, joined with ` or ` (`-ExpectedSha256` in `install-proxy.ps1`) |

### After a game patch

Generate the new file's export list. If it matches the one in `proxy\exports`, add the file's SHA256
to `-ExpectedSha256` in `install-proxy.ps1`. Otherwise save the new list, rebuild, and replace the hashes:

```powershell
python -I tools\peinfo.py exports <game gmesdk.dll> > proxy\exports\<version>.txt
```

## Logging and research tools

The log is `%LOCALAPPDATA%\GmeProxy\gmeproxy-<time>-<pid>.log` (or in `GMEPROXY_LOGDIR`). At
[`log_level=trace`](#log-level) it holds every `GMESDK_*` call. The prototypes aren't known, so each export is a generated assembly stub
that records the raw x64 argument registers, four stack slots and the return value.

- Values print as integers, `str"..."`, `code(module+off)`, `obj(vtbl=module+off)` or `ptr[hex]`.
  Changed out-params log as `out.<reg>=`.
- Auth data is never read or logged (`ptr<redacted>`), and keys in messages are blanked.
- Each function logs its first 20 calls, then only changes (out-params always, others at most
  every 50 ms), plus one sample in 5000 and a call-count summary every 60 s.
- `RegisterAudioDelegate` objects are wrapped so their virtual slots log as `DelegateN.slotM`
  (`GMEPROXY_WRAP_DELEGATES=0` turns this off).
- Override and relay activity log as `# [override]` and `# [relay]`.

| Tool | Use |
|---|---|
| `tools\peinfo.py` | Export list of a DLL |
| `tools\vtables.py <dll> <rva>...` | A vtable's slots and RTTI name |
| `tools\disasm.py`, `xref.py`, `pestrings.py` | Disassembly, cross-references, strings |
| `tools\pcmstat.py <file>` | Level and pitch per second of a PCM dump |

To dump what reaches Wwise, create `%USERPROFILE%\Desktop\TRAE_DBG_DUMP\WWISE_RECEIVE_DUMP_PCM.config`
(empty) **before** launching. The game then writes `Dump_Receive_*.pcm` (48 kHz stereo 16-bit)
on exit.

## License

This project is under the [MIT license](LICENSE). The built `gmesdk.dll` statically links
[libopus](https://opus-codec.org/) 1.5.2 (BSD 3-Clause); its full license is in
[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md). Ship that file alongside the DLL whenever you
hand the DLL out.

## Credits

- **Red-Blink**, maintainer of Dune Docker, for the original GME voice hand-off, which found that
  the client's AppID is fixed in `Audio.pak` and started this work.
- **Kenny**, for in-game testing as the second player. The two-client runs on 2026-11-27 were the
  first to play another player's voice from their character through Dune's own voice path.
