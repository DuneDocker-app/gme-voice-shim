// Client side of the self-hosted voice relay (dune-voice-relay; wire format version 2 in the
// relay's protocol.go). A network thread keeps one encrypted UDP session; the overrides feed it the
// game's identity, token, position and mic frames, and read back in-range speakers and their
// audio. Audio travels as Opus (codec 1, 48 kHz mono, 24 kbit/s) or, for debugging, 16 kHz mono
// PCM (codec 0); incoming frames of either codec are accepted.
#pragma once

#include <stdint.h>

static const int kRelayMaxPeers = 32;
static const int kRelayIdLen = 16;

// Starts the network thread for "host:port", "auto" or "auto:port", sending with `codec` (0 or
// 1). "auto" uses the address of the game's TCP connection to the battlegroup RabbitMQ on
// `autoRmqPort` (31982 by default), with relay port 19790 unless given. Safe to call once;
// later calls are ignored.
void Relay_Start(const char* hostPort, int codec, int autoRmqPort);
bool Relay_Enabled();
// relay_pin=: the relay's identity fingerprint (32 hex characters, from `dune voice-relay
// status`). Without it the first identity seen per relay address is pinned in
// %LOCALAPPDATA%\GmeProxy\relay-pins.ini (or GMEPROXY_PINFILE). Call before Relay_Start.
void Relay_SetPin(const char* fingerprint);

// Game state, forwarded from the SDK calls the game makes. The token is the Director's GME
// auth buffer (hex, NUL-padded); it is kept in memory only and never logged.
void Relay_SetUser(const char* voiceId);
void Relay_SetRoom(const char* roomId);
void Relay_SetToken(const char* token);
void Relay_SetPosition(int x, int y, int z);
void Relay_SetRecvRange(int range);
void Relay_SetTeam(int mode, int id);

// One captured 20 ms mic frame (48 kHz, interleaved s16, `channels` channels). Called only
// while push-to-talk is held and the gate is open.
void Relay_SendFrame(const short* pcm, int bytes, int channels);

// Current in-range speakers (excluding us). Returns the count; `version` changes whenever the
// list does.
int Relay_GetPeers(char ids[kRelayMaxPeers][kRelayIdLen], uint32_t* version);
bool Relay_IsPeer(const char* id);

// Next jitter-buffered frame for `id` (decoded, 48 kHz), copied to `channels` channels into
// `out` (`bytes` long). Fills silence when nothing is buffered. Returns the frame's level
// (0-100, held) for GetAudioRecvStreamLevel.
int Relay_PopFrame(const char* id, short* out, int bytes, int channels);
int Relay_Level(const char* id);

// RFC 7748 X25519 check of the BCrypt byte order; logs and returns false on mismatch.
bool Relay_SelfTest();

// Signed (v2) voice tokens carry hints: relay host/port, max range, Opus bitrate, voice on/off
// and a minimum shim version. relay=auto follows the host and port; off or a newer minimum
// stops connecting. Formats what `hex` holds, for the smoke test.
int Relay_DescribeTokenHints(const char* hex, char* out, int outLen);
