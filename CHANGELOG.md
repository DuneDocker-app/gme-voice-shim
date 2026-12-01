# Changelog

Version numbers are explained in the [README](README.md#versions).

## Unreleased

- The installer also accepts the game's `gmesdk.dll` from game update 1.6.0 (SHA256
  `E139B263485EF25DBA0C90DFAD18290B7C15944E60EC2D0C5CE29466B7B3C278`). It is the same GME
  version with the same exports, so the 0.3.1 DLL works with it.

## 0.3.1

Compatibility version 3 and wire protocol 2, as in 0.3.0.

- Log levels: `log_level=warn|info|debug|trace` in `gmeshim.ini`, `info` by default. The game's calls
  are logged only at `trace`, so a normal session's log is a few KB instead of tens of MB, and the
  shim no longer describes each call's arguments.
- At `info`, the log no longer holds the microphone's device ID or short memory dumps. The room name
  is only at `trace` or in plugin messages at `debug`.

## 0.3.0

First tagged release. Compatibility version 3, wire protocol 2, game `gmesdk.dll`
2.5.11.0fa37e19 (SHA256 `523D2EB6AADCEC767776482DE717F000835895B330F7654B85113E5110E717D4`).

- Proximity voice through [dune-voice-relay](https://github.com/DuneDocker-app/dune-voice-relay):
  push-to-talk, voices played from the speaker's character, and the game's talking icons.
- Direct microphone capture with automatic gain and a noise gate. Game audio is never sent.
- Opus audio with error correction, loss concealment and a jitter buffer.
- `relay=auto` finds the relay of whichever server you join.
- Encrypted connection, with each relay's identity pinned on first contact.
- Reads the hints in signed voice tokens: relay address, range, bitrate, voice on or off, and
  minimum client version.
- Logs network quality once a minute.
- The DLL carries version information, and the log's first line shows the release and commit.
