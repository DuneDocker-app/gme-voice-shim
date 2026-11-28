# gme-voice-shim

Research toward in-game proximity voice for self-hosted Dune: Awakening servers. The plan
is to replace the client's Tencent `gmesdk.dll` with a shim that talks to a self-hosted
voice relay. Findings, decoded interfaces and what's left are in the accompanying hand-off
document, "Dune GME Voice: Shim Hand-off".

## Phase 1: logging proxy (`proxy/`)

A drop-in `gmesdk.dll` that logs every call `TencentGME.dll` makes, then forwards it
unchanged to the original (renamed `gmesdk_real.dll`). We don't know the `GMESDK_*`
prototypes, so each export is an assembly stub (generated from
`proxy/exports/<version>.txt`) that records the raw x64 argument registers (rcx, rdx, r8,
r9, xmm0-3) and the first four stack slots, plus the return value.

- Registers a function doesn't use still show up, holding leftovers from earlier calls.
  Read the arguments across many calls: the real ones change from call to call.
- Values are shown as an integer, `str"..."`, `code(module+off)` (a callback),
  `obj(vtbl=module+off)` (a C++ object), or `ptr[hex]` (the first 24 bytes).
- Data pointers passed to `SetAuthKey`, `GenAuthBuffer` and `SetAppCustomData` are never
  read (`ptr<redacted>`). Integers and code pointers are still shown.
- After each call, pointer arguments whose contents changed are logged as `out.<reg>=`.
  Hex dumps follow pointer fields that point at strings (`+off->str"..."`).
- Each function logs its first 20 calls. After that it logs a call only when its register
  arguments, return value or out-params change: out-param changes always log, other changes
  log at most once per 50 ms. It also samples one call in 5000. A summary of call counts
  is written every 60 s.
- Objects passed to `RegisterAudioDelegate` are swapped for a wrapper whose 8 virtual slots
  log as `DelegateN.slotM` and forward to the original object. `# DelegateN wraps ...`
  lists the original slot targets. Turn this off with `GMEPROXY_WRAP_DELEGATES=0`.
- The log goes to `%LOCALAPPDATA%\GmeProxy\gmeproxy-<time>-<pid>.log`, or to
  `GMEPROXY_LOGDIR` if that's set.

Build and test (VS 2022 with the C++ x64 tools). The first time, fetch and build libopus 1.5.2
(pinned SHA256, static /MT library, gitignored):

```powershell
proxy\third_party\get-opus.ps1
proxy\build.cmd
```

`proxy\out\bin\smoke.exe fake <dir>` checks forwarding against `tests\fake_real.cpp`:
stack and variadic arguments, float returns, delegate wrapping (correct `this`, stack
arguments), out-param capture, change-based logging and redaction.
`tools\vtables.py <dll> <rva>...` prints a vtable's slots and RTTI name, when the binary
has RTTI.
`smoke.exe real <dir>` checks that the game's DLL loads behind the proxy and all 105
exports resolve. Each `<dir>` must hold the proxy as `gmesdk.dll` and the target as
`gmesdk_real.dll`.

## Phase 2a overrides (`gmeshim.ini`)

The proxy can change what the game sees, for experiments. Each override is off unless
`gmeshim.ini` beside the proxy enables it under `[overrides]`:

- `fake_join=1`: after Funcom's SDK reports `room entering`, its next room or error message
  becomes `room entered: appid=...,openid=...,roomID=...` (code `entered_code`, default 2,
  category 101). Later room and error messages are hidden. `GetRoomState()` returns
  `room_state` (default 2).
- `tone=1`: the receive delegate's slot4 buffer gets a 440 Hz beep at -20 dBFS, 1 s in
  every 5.
- `loopback=1`: each send-delegate slot6 frame is played back through slot4 50 frames (1 s)
  later. It takes precedence over `tone`.
- `speaker_tone=1`: deliver the beep (or the loopback audio, with `loopback=1`) as a remote
  speaker instead. `ReceivePlugin_GetReceiveOpenIDWithGameObjectID` answers `fake_openid`
  (default `99999`) for every receive source. On each receive frame the receive object's own
  slot3 `OnReceiving(openID, pcm, bytes, rate)` is called with that ID, which is the path
  real remote voice takes. slot4's buffer is left alone.
- `fake_speakers=10001-10020` (or a comma list; needs `fake_join`): announce those OpenIDs as
  category 102 messages, one per idle `GetMessage` poll, each every `speaker_interval_ms`
  (default 2000). The game ignores its own ID, creates a speaker record for the others, and
  binds each to that player's character with `SetReceiveOpenIDWithGameObjectID`. Every bound
  receive object's slot3 `OnReceiving` then gets that ID and audio: your own mic 1 s late with
  `loopback=1`, otherwise the beep. OpenIDs are `10000` + the player's index on the server.
  Install with `install-proxy.ps1 -Overrides fake_join,loopback -Speakers 10001-10020`.
  OpenIDs are `10000 + player_state_id` (the game DB's `dune.player_state`).
- With `fake_join`, `GetAudioSendStreamLevel` returns the mic level (it drives the talk icon), and
  `GetAudioRecvStreamLevel(fake id)` returns the level of the audio fed to that speaker. Both use an
  adaptive gate: speech is at least 6 dB over the tracked mic noise floor and above `level_gate_db`
  (default -50), held 200 ms after the last speech frame. `recv_gate=0` feeds the hiss through as well.
- `send_vtbl` / `recv_vtbl` (for example `TencentGME.dll+0x31dc0`) override the automatic
  send/receive detection, which picks the delegate whose slot6 or slot4 isn't a
  `return 0` stub.

The log marks override activity with `# [override]` lines. Install with overrides:

```powershell
scripts\install-proxy.ps1 -Overrides fake_join,tone
```

`restore-proxy.ps1` removes `gmeshim.ini` as well. `smoke.exe tone|loopback|speaker|speakers <dir>`
test the overrides against the fake DLL.

To see what reaches Wwise, create `%USERPROFILE%\Desktop\TRAE_DBG_DUMP\` containing an empty
`WWISE_RECEIVE_DUMP_PCM.config` **before** launching. TencentGME's receive source then writes
`Dump_Receive_GME-*.pcm` (pushed in) and `Dump_Receive_Wwise-*.pcm` (pulled by Wwise),
48 kHz stereo 16-bit, flushed when the game exits. `tools\pcmstat.py <file>` prints the
level and pitch per second.

## Voice relay client (`relay=`)

`relay=auto` (with `fake_join=1`) connects to the self-hosted voice relay
(`runtime/voice-relay` in the selfhost-docker repo; its `protocol.go` is the wire spec) instead of
looping audio back:

- **Finding the relay.** `auto` uses the server the game is logged into: the address of the game's
  TCP connection to the battlegroup RabbitMQ (port 31982, or `relay_auto_port`), with relay port
  19790. `auto:<port>` changes the relay port; `relay=host:port` sets both. The proxy rechecks the
  connection every 10 s and reconnects when the game moves to another server. Before the handshake
  it sends the relay's PING and logs `no voice relay answering at ...` if nothing replies. After the
  first round it retries every 10 s from a new socket (new local port), so a router mapping left
  over from a broken port forward can't keep the client stuck.
- The game's `SetUserID`, `SetRoomID` and `SetAuthKey` (the Director's GME token, kept in memory
  only and never logged), `SetSelfPosition` and the range/team calls go to the relay. An empty or
  short token (the game sends one while quitting) is ignored instead of logging out.
- The session uses protocol version 2. The first HELLO gets a RETRY with an address cookie, and the
  HELLO that carries it gets the CHALLENGE. The keys come from two X25519 agreements: with the
  relay's ephemeral key and with its long-term identity key (BCrypt curve25519; the scalar must be
  clamped, and BCrypt returns the shared secret byte-reversed, which a startup self-test against
  RFC 7748 checks). They go through HKDF-SHA256 to AES-128-GCM. The token only travels inside that
  channel. A version-1 relay doesn't answer.
- **Relay identity pinning.** The first identity key seen for a relay address is stored in
  `%LOCALAPPDATA%\GmeProxy\relay-pins.ini` (or `GMEPROXY_PINFILE`). A different key later is refused
  with `relay identity changed for <address>`. `relay_pin=<fingerprint>` (from
  `dune voice-relay status`; `install-proxy.ps1 -RelayPin`) pins it up front instead.
- A REJECT is logged with its reason. "This voice ID is connected from another address" clears
  once the old session has been silent for 3 s.
- While push-to-talk is held and the gate is open, each 20 ms frame from the shim's own WASAPI mic
  capture (after AGC) goes out as Opus (48 kHz mono, 24 kbit/s, in-band FEC); `relay_codec=0` sends
  16 kHz mono PCM instead, for debugging. If that capture isn't running, nothing is sent: the send
  delegate's frames are the Wwise mix with game audio (`relay_test_mix=1` lifts this for the smoke
  tests only).
- The relay's in-range speakers are announced as category 102 (and a 103 when one leaves). Each
  speaker gets its own Opus decoder; up to 3 lost frames are concealed (the last from the next
  packet's FEC). Each bound receiver gets that speaker's decoded audio through a 3-frame jitter
  buffer, and `GetAudioRecvStreamLevel(id)` reports its level.
- Log lines start with `# [relay]`.

`tests\relay_e2e.ps1 -RelayExe <voice-relay.exe> [-Codec 0|1] [-Auto] [-PinMismatch]` runs a local
relay and two proxy instances that must hear each other's test tone and pin the relay's identity
(`-Auto` gives them no address, only a stand-in RabbitMQ connection; `-PinMismatch` pre-pins another
key, and both must refuse). The `relaynomix` smoke mode checks that nothing is sent without the mic
capture. Install with `install-proxy.ps1 -Overrides fake_join -Relay auto`.

Remote players reach the relay at the host's public address, so the host forwards UDP 19790 to the
relay machine, like the game's own UDP ports.

## Running it in the game (test PC only)

Only use this with BattlEye off and on a test server. A modified client file on an official
server risks a ban.

1. Close the game. Run `scripts\install-proxy.ps1`. It refuses if the game or BattlEye is
   running, or if the game's `gmesdk.dll` isn't the build the proxy was generated for.
2. Launch with `-nobattleye` and join the test server. Stay near another player if you can,
   and try party and guild chat.
3. Quit, then run `scripts\restore-proxy.ps1`. It restores the original and checks its hash.
   If in doubt, use Steam's "Verify integrity of game files".

After a game patch, regenerate the export list, rebuild, and pass the new hash to
`install-proxy.ps1 -ExpectedSha256`:

```powershell
python -I tools\peinfo.py exports <game gmesdk.dll> > proxy\exports\<version>.txt
```

## Credits

- **Red-Blink** (maintainer of dune-awakening-selfhost-docker): the original Dune-GME-VOIP
  hand-off, which established that the client's GME AppID is fixed in `Audio.pak` and started this
  investigation.
- **Kenny**: in-game testing as the second player. The two-client runs on 2026-11-27 were the first
  to play audio from another player's character through Dune's own voice path.
