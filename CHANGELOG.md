# Changelog

Version numbers are explained in the [README](README.md#versions).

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
