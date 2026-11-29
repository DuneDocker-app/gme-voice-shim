// Voice relay client. Wire format: dune-voice-relay protocol.go (version 2).
// HELLO -> RETRY (address cookie) -> HELLO with cookie -> CHALLENGE with the relay's ephemeral
// and static X25519 keys. Keys: HKDF-SHA256 over both key agreements -> AES-128-GCM per
// direction. The static key is pinned per relay address (trust on first use, or relay_pin=).
// The GME token only ever travels inside the sealed channel.

#include <winsock2.h>
#include <ws2tcpip.h>
#include <bcrypt.h>
#include <iphlpapi.h>
#include <limits.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#include <opus/opus.h>

#include "gmecall.h"
#include "relay.h"

#ifndef BCRYPT_ECC_CURVE_25519
#define BCRYPT_ECC_CURVE_25519 L"curve25519"
#endif
#ifndef NT_SUCCESS
#define NT_SUCCESS(s) (((NTSTATUS)(s)) >= 0)
#endif

namespace {

const char kMagic[4] = {'D', 'V', 'R', '2'};
const unsigned char kProtoVer = 2;
const int kHelloLen = 96, kChallengeLen = 93, kRetryLen = 21, kCookieLen = 16, kHeaderLen = 21, kTagLen = 16;
const unsigned char tPing = 0x01, tPong = 0x02, tHello = 0x10, tChallenge = 0x11, tRetry = 0x12, tSealed = 0x20;
const unsigned char mAuth = 0x30, mState = 0x31, mAudio = 0x32, mBye = 0x33;
const unsigned char mWelcome = 0x50, mReject = 0x51, mPeers = 0x52, mAudioFwd = 0x53;
const int kPcmSamples = 320;  // codec 0: 20 ms at 16 kHz
const int kFrame = 960;       // 20 ms at 48 kHz: what the jitter buffer holds and Opus codes
const int kJitterFrames = 12, kJitterStart = 3;
const int kOpusBitrate = 24000;  // unless the voice token says otherwise
// Servers can require at least this version through the token's minimum-version hint.
// 2 = protocol v2 (Phase A); 3 = reads signed-token hints. While ../../VERSION is 0.x, its minor
// version must equal this (gen_version.py checks).
const int kShimVersion = 3;

// ---- small helpers -------------------------------------------------------------------------

void PutU16(unsigned char* p, unsigned v) { p[0] = (unsigned char)(v >> 8); p[1] = (unsigned char)v; }
void PutU32(unsigned char* p, uint32_t v) {
    for (int i = 0; i < 4; i++) p[i] = (unsigned char)(v >> (24 - 8 * i));
}
void PutU64(unsigned char* p, uint64_t v) {
    for (int i = 0; i < 8; i++) p[i] = (unsigned char)(v >> (56 - 8 * i));
}
uint64_t GetU64(const unsigned char* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v = v << 8 | p[i];
    return v;
}
void Reverse(unsigned char* p, int n) {
    for (int i = 0; i < n / 2; i++) {
        unsigned char t = p[i];
        p[i] = p[n - 1 - i];
        p[n - 1 - i] = t;
    }
}

// ---- crypto ----------------------------------------------------------------------------------

BCRYPT_ALG_HANDLE g_ecdh, g_aes, g_hmac, g_sha;
bool g_revKeys, g_revSecret;  // byte order BCrypt uses for curve25519, found by Relay_SelfTest

bool OpenAlgs() {
    if (g_ecdh) return true;
    if (!NT_SUCCESS(BCryptOpenAlgorithmProvider(&g_ecdh, BCRYPT_ECDH_ALGORITHM, NULL, 0))) return false;
    if (!NT_SUCCESS(BCryptSetProperty(g_ecdh, BCRYPT_ECC_CURVE_NAME, (PUCHAR)BCRYPT_ECC_CURVE_25519,
                                      (ULONG)((wcslen(BCRYPT_ECC_CURVE_25519) + 1) * sizeof(wchar_t)), 0)))
        return false;
    if (!NT_SUCCESS(BCryptOpenAlgorithmProvider(&g_aes, BCRYPT_AES_ALGORITHM, NULL, 0))) return false;
    if (!NT_SUCCESS(BCryptSetProperty(g_aes, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
                                      sizeof(BCRYPT_CHAIN_MODE_GCM), 0)))
        return false;
    if (!NT_SUCCESS(BCryptOpenAlgorithmProvider(&g_sha, BCRYPT_SHA256_ALGORITHM, NULL, 0))) return false;
    return NT_SUCCESS(BCryptOpenAlgorithmProvider(&g_hmac, BCRYPT_SHA256_ALGORITHM, NULL,
                                                  BCRYPT_ALG_HANDLE_HMAC_FLAG));
}

// The relay's fingerprint: SHA-256 of its static public key, first 16 bytes, lowercase hex.
bool Fingerprint(const unsigned char pub[32], char out[33]) {
    BCRYPT_HASH_HANDLE h;
    unsigned char d[32];
    if (!NT_SUCCESS(BCryptCreateHash(g_sha, &h, NULL, 0, NULL, 0, 0))) return false;
    bool ok = NT_SUCCESS(BCryptHashData(h, (PUCHAR)pub, 32, 0)) && NT_SUCCESS(BCryptFinishHash(h, d, 32, 0));
    BCryptDestroyHash(h);
    for (int i = 0; ok && i < 16; i++) sprintf_s(out + 2 * i, 3, "%02x", d[i]);
    return ok;
}

bool HmacSha256(const unsigned char* key, ULONG klen, const unsigned char* a, ULONG alen,
                const unsigned char* b, ULONG blen, unsigned char out[32]) {
    BCRYPT_HASH_HANDLE h;
    if (!NT_SUCCESS(BCryptCreateHash(g_hmac, &h, NULL, 0, (PUCHAR)key, klen, 0))) return false;
    bool ok = NT_SUCCESS(BCryptHashData(h, (PUCHAR)a, alen, 0)) &&
              (!blen || NT_SUCCESS(BCryptHashData(h, (PUCHAR)b, blen, 0))) &&
              NT_SUCCESS(BCryptFinishHash(h, out, 32, 0));
    BCryptDestroyHash(h);
    return ok;
}

// HKDF-SHA256 (RFC 5869) with a 16-byte output, as Go's hkdf.Key(sha256.New, ..., 16). `info`
// must be shorter than 63 characters.
bool Hkdf16(const unsigned char* secret, ULONG slen, const unsigned char* salt, ULONG saltLen,
            const char* info, unsigned char out[16]) {
    unsigned char prk[32], t[32];
    if (!HmacSha256(salt, saltLen, secret, slen, NULL, 0, prk)) return false;
    unsigned char msg[64];
    size_t n = strlen(info);
    memcpy(msg, info, n);
    msg[n] = 1;
    if (!HmacSha256(prk, 32, msg, (ULONG)n + 1, NULL, 0, t)) return false;
    memcpy(out, t, 16);
    SecureZeroMemory(prk, sizeof prk);
    return true;
}

// X25519 public value (RFC 7748 encoding) of a fresh key pair.
bool GenKey(BCRYPT_KEY_HANDLE* key, unsigned char pub[32]) {
    if (!NT_SUCCESS(BCryptGenerateKeyPair(g_ecdh, key, 255, 0)) || !NT_SUCCESS(BCryptFinalizeKeyPair(*key, 0)))
        return false;
    unsigned char blob[sizeof(BCRYPT_ECCKEY_BLOB) + 64];
    ULONG cb = 0;
    if (!NT_SUCCESS(BCryptExportKey(*key, NULL, BCRYPT_ECCPUBLIC_BLOB, blob, sizeof blob, &cb, 0))) return false;
    memcpy(pub, blob + sizeof(BCRYPT_ECCKEY_BLOB), 32);
    if (g_revKeys) Reverse(pub, 32);
    return true;
}

bool ImportKey(const unsigned char pub[32], const unsigned char* priv, BCRYPT_KEY_HANDLE* key) {
    unsigned char blob[sizeof(BCRYPT_ECCKEY_BLOB) + 96] = {0};
    BCRYPT_ECCKEY_BLOB* h = (BCRYPT_ECCKEY_BLOB*)blob;
    h->dwMagic = priv ? BCRYPT_ECDH_PRIVATE_GENERIC_MAGIC : BCRYPT_ECDH_PUBLIC_GENERIC_MAGIC;
    h->cbKey = 32;
    unsigned char* x = blob + sizeof *h;
    memcpy(x, pub, 32);
    if (g_revKeys) Reverse(x, 32);
    if (priv) {
        // BCrypt rejects an unclamped scalar (STATUS_INVALID_PARAMETER); X25519 clamps anyway.
        unsigned char* d = x + 64;
        memcpy(d, priv, 32);
        d[0] &= 248;
        d[31] &= 127;
        d[31] |= 64;
        if (g_revKeys) Reverse(d, 32);
    }
    ULONG len = (ULONG)(sizeof *h + (priv ? 96 : 64));
    return NT_SUCCESS(BCryptImportKeyPair(g_ecdh, NULL, priv ? BCRYPT_ECCPRIVATE_BLOB : BCRYPT_ECCPUBLIC_BLOB,
                                          key, blob, len, 0));
}

bool Shared(BCRYPT_KEY_HANDLE mine, BCRYPT_KEY_HANDLE peer, unsigned char out[32]) {
    BCRYPT_SECRET_HANDLE s;
    if (!NT_SUCCESS(BCryptSecretAgreement(mine, peer, &s, 0))) return false;
    ULONG cb = 0;
    bool ok = NT_SUCCESS(BCryptDeriveKey(s, BCRYPT_KDF_RAW_SECRET, NULL, out, 32, &cb, 0)) && cb == 32;
    BCryptDestroySecret(s);
    if (ok && g_revSecret) Reverse(out, 32);
    return ok;
}

struct Gcm {
    BCRYPT_KEY_HANDLE key = NULL;
    bool Init(const unsigned char k[16]) {
        if (key) BCryptDestroyKey(key);
        key = NULL;
        return NT_SUCCESS(BCryptGenerateSymmetricKey(g_aes, &key, NULL, 0, (PUCHAR)k, 16, 0));
    }
    // out = ciphertext || tag (Go's AEAD layout).
    bool Seal(uint64_t seq, const unsigned char* aad, const unsigned char* in, ULONG n, unsigned char* out) {
        unsigned char nonce[12] = {0};
        PutU64(nonce + 4, seq);
        BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
        BCRYPT_INIT_AUTH_MODE_INFO(info);
        info.pbNonce = nonce;
        info.cbNonce = 12;
        info.pbAuthData = (PUCHAR)aad;
        info.cbAuthData = kHeaderLen;
        info.pbTag = out + n;
        info.cbTag = kTagLen;
        ULONG cb = 0;
        return NT_SUCCESS(BCryptEncrypt(key, (PUCHAR)in, n, &info, NULL, 0, out, n, &cb, 0));
    }
    bool Open(uint64_t seq, const unsigned char* aad, const unsigned char* in, ULONG n, unsigned char* out) {
        if (n < (ULONG)kTagLen) return false;
        unsigned char nonce[12] = {0};
        PutU64(nonce + 4, seq);
        BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
        BCRYPT_INIT_AUTH_MODE_INFO(info);
        info.pbNonce = nonce;
        info.cbNonce = 12;
        info.pbAuthData = (PUCHAR)aad;
        info.cbAuthData = kHeaderLen;
        info.pbTag = (PUCHAR)in + n - kTagLen;
        info.cbTag = kTagLen;
        ULONG cb = 0;
        return NT_SUCCESS(BCryptDecrypt(key, (PUCHAR)in, n - kTagLen, &info, NULL, 0, out, n - kTagLen, &cb, 0));
    }
};

bool Hex(const char* s, unsigned char* out, int n) {
    for (int i = 0; i < n; i++) {
        unsigned v;
        if (sscanf_s(s + 2 * i, "%2x", &v) != 1) return false;
        out[i] = (unsigned char)v;
    }
    return true;
}

// ---- state shared with the game threads ----------------------------------------------------

SRWLOCK g_lock = SRWLOCK_INIT;  // everything below
bool g_started;
char g_hostPort[128];
char g_user[kRelayIdLen], g_room[160], g_token[1024];
uint32_t g_identityGen;  // bumped when user/room/token change: triggers a new AUTH
// After the relay refuses this login (bad, mismatched or expired token), don't log in again
// until the game hands us a new identity: retrying the same token only earns a login block.
bool g_hold;
uint32_t g_holdGen;

// Hints from a signed voice token (TLV, see the relay's token.go). The shim can't check the
// token's MAC, so these only steer this client; the relay enforces range itself.
struct TokenHints {
    char host[64];
    int port;      // 0 = none
    int maxRange;  // cm, 0 = none
    int bitrate;   // 0 = none
    int enabled;   // -1 = not said
    int minShim;   // 0 = none
    uint32_t issuedAt, expiresAt;  // 0 for a stock (unsigned) token
};
TokenHints g_hints = {"", 0, 0, 0, -1, 0, 0, 0};
uint32_t g_hintsGen;
int g_pos[3], g_range = 10000, g_teamMode, g_teamId;
uint32_t g_stateGen;
char g_peers[kRelayMaxPeers][kRelayIdLen];
int g_peerCount;
uint32_t g_peersVersion;

struct Speaker {
    char id[kRelayIdLen];
    short frames[kJitterFrames][kFrame];  // decoded, 48 kHz mono
    int head, count;
    bool playing, haveSeq;
    uint32_t lastSeq;
    LONG level;
    ULONGLONG lastPushMs;
    OpusDecoder* dec;
};
Speaker g_spk[kRelayMaxPeers];

// Session (the send path runs on the game's audio thread, so it is shared too).
SOCKET g_sock = INVALID_SOCKET;
bool g_sealed, g_authed;
uint64_t g_session, g_sendSeq;
Gcm g_c2s, g_s2c;
uint32_t g_frameSeq;
LONG g_framesSent, g_framesRecv, g_framesConcealed;
// Network quality, per minute: frames missing from a speaker's sequence, frames that arrived
// late or twice, and times a playing speaker's jitter buffer ran dry.
LONG g_framesLost, g_framesLate, g_underruns;
int g_codec = 1;  // what we send: 0 = 16 kHz PCM (debug), 1 = Opus
int g_autoRmqPort = 31982;  // relay=auto: the battlegroup RabbitMQ port the game connects to
char g_pin[40];             // relay_pin= (a fingerprint); empty = trust on first use
OpusEncoder* g_enc;

Speaker* FindSpeaker(const char* id, bool create) {
    Speaker* freeSlot = NULL;
    Speaker* oldest = &g_spk[0];
    for (auto& s : g_spk) {
        if (!strcmp(s.id, id) && s.id[0]) return &s;
        if (!s.id[0] && !freeSlot) freeSlot = &s;
        if (s.lastPushMs < oldest->lastPushMs) oldest = &s;
    }
    if (!create) return NULL;
    Speaker* s = freeSlot ? freeSlot : oldest;
    if (s->dec) opus_decoder_destroy(s->dec);
    memset(s, 0, sizeof *s);
    strncpy_s(s->id, id, _TRUNCATE);
    return s;
}

// Append one decoded 48 kHz frame; a full buffer drops its oldest frame. Caller holds g_lock.
void PushFrame(Speaker* s, const short* frame) {
    if (s->count == kJitterFrames) {
        s->head = (s->head + 1) % kJitterFrames;
        s->count--;
    }
    memcpy(s->frames[(s->head + s->count) % kJitterFrames], frame, kFrame * sizeof(short));
    s->count++;
    s->lastPushMs = GetTickCount64();
}

// Seal and send one inner message. Caller holds g_lock (exclusive).
void SendSealedLocked(const unsigned char* inner, ULONG n) {
    if (!g_sealed || g_sock == INVALID_SOCKET || n > 1300) return;
    unsigned char pkt[1400];
    memcpy(pkt, kMagic, 4);
    pkt[4] = tSealed;
    PutU64(pkt + 5, g_session);
    PutU64(pkt + 13, ++g_sendSeq);
    if (g_c2s.Seal(g_sendSeq, pkt, inner, n, pkt + kHeaderLen))
        send(g_sock, (const char*)pkt, (int)(kHeaderLen + n + kTagLen), 0);
}

// ---- network thread ---------------------------------------------------------------------------

struct ReplayWindow {
    uint64_t max = 0, bits = 0;
    bool any = false;
    bool Accept(uint64_t seq) {
        if (!any) { any = true; max = seq; bits = 1; return true; }
        if (seq > max) {
            uint64_t shift = seq - max;
            bits = shift >= 64 ? 1 : (bits << shift | 1);
            max = seq;
            return true;
        }
        uint64_t d = max - seq;
        if (d >= 64 || (bits & (1ull << d))) return false;
        bits |= 1ull << d;
        return true;
    }
};

void HandleInner(const unsigned char* m, int n) {
    if (n < 1) return;
    switch (m[0]) {
    case mWelcome:
        AcquireSRWLockExclusive(&g_lock);
        g_authed = true;
        g_stateGen++;  // send our position right away
        ReleaseSRWLockExclusive(&g_lock);
        GmeProxy_Logf(kLogInfo, "# [relay] joined as voice ID %s\r\n", g_user);
        break;
    case mReject: {
        static const char* why[] = {"?", "bad token", "token is for another voice ID or room", "AppID differs",
                                    "relay full", "not logged in", "this voice ID is connected from another address",
                                    "voice token expired; change map or relog"};
        int r = n > 1 ? m[1] : 0;
        bool hold = r == 1 || r == 2 || r == 3 || r == 7;
        GmeProxy_Logf(kLogWarn, "# [relay] rejected (reason %d: %s)%s\r\n", r, why[r >= 0 && r < 8 ? r : 0],
                      hold ? "; waiting for a new voice token" : "");
        AcquireSRWLockExclusive(&g_lock);
        g_sealed = g_authed = false;
        if (hold) {
            g_hold = true;
            g_holdGen = g_identityGen;
        }
        ReleaseSRWLockExclusive(&g_lock);
        break;
    }
    case mPeers: {
        if (n < 3) return;
        int count = m[1] << 8 | m[2], off = 3;
        char ids[kRelayMaxPeers][kRelayIdLen] = {};
        int got = 0;
        for (int i = 0; i < count && off < n; i++) {
            int len = m[off++];
            if (off + len > n) return;
            if (got < kRelayMaxPeers && len < kRelayIdLen) {
                memcpy(ids[got], m + off, len);
                got++;
            }
            off += len;
        }
        AcquireSRWLockExclusive(&g_lock);
        bool changed = got != g_peerCount || memcmp(ids, g_peers, sizeof ids) != 0;
        if (changed) {
            memcpy(g_peers, ids, sizeof ids);
            g_peerCount = got;
            g_peersVersion++;
        }
        ReleaseSRWLockExclusive(&g_lock);
        if (changed) GmeProxy_Logf(kLogDebug, "# [relay] %d speaker(s) in range\r\n", got);
        break;
    }
    case mAudioFwd: {
        if (n < 2) return;
        int len = m[1];
        if (len >= kRelayIdLen || 2 + len + 5 > n) return;
        char id[kRelayIdLen] = {};
        memcpy(id, m + 2, len);
        uint32_t seq = (uint32_t)m[2 + len] << 24 | (uint32_t)m[3 + len] << 16 | (uint32_t)m[4 + len] << 8 |
                       m[5 + len];
        const unsigned char* p = m + 2 + len + 4;
        int codec = *p++;
        int payload = (int)(m + n - p);
        if (payload <= 0 || (codec == 0 && payload != kPcmSamples * 2) || codec > 1) return;
        short frame[kFrame];
        AcquireSRWLockExclusive(&g_lock);
        Speaker* s = FindSpeaker(id, true);
        if (s->haveSeq && seq <= s->lastSeq && s->lastSeq - seq < 1000) {  // late or duplicate
            ReleaseSRWLockExclusive(&g_lock);
            InterlockedIncrement(&g_framesLate);
            break;
        }
        uint32_t gap = s->haveSeq ? seq - s->lastSeq - 1 : 0;
        // A jump of 1000+ frames (20 s) is the speaker reconnecting with a new sequence, not loss.
        if (gap > 0 && gap < 1000) InterlockedExchangeAdd(&g_framesLost, (LONG)gap);
        s->haveSeq = true;
        s->lastSeq = seq;
        if (codec == 1) {
            int err = 0;
            if (!s->dec) s->dec = opus_decoder_create(48000, 1, &err);
            if (s->dec) {
                // Up to 3 lost frames: Opus conceals them (the first from this packet's FEC data).
                for (uint32_t k = 0; k < gap && k < 3; k++) {
                    int fec = k + 1 == gap ? 1 : 0;
                    if (opus_decode(s->dec, fec ? p : NULL, fec ? payload : 0, frame, kFrame, fec) == kFrame) {
                        PushFrame(s, frame);
                        InterlockedIncrement(&g_framesConcealed);
                    }
                }
                if (opus_decode(s->dec, p, payload, frame, kFrame, 0) == kFrame) PushFrame(s, frame);
            }
        } else {
            // 16 kHz -> 48 kHz: linear interpolation.
            const short* pcm = (const short*)p;
            for (int f = 0; f < kFrame; f++) {
                int i = f / 3, k = f % 3;
                int a = pcm[i], b = pcm[i + 1 < kPcmSamples ? i + 1 : kPcmSamples - 1];
                frame[f] = (short)(a + (b - a) * k / 3);
            }
            PushFrame(s, frame);
        }
        ReleaseSRWLockExclusive(&g_lock);
        InterlockedIncrement(&g_framesRecv);
        break;
    }
    }
}

// relay=auto: the server the game is logged into. The game keeps TCP connections to the
// battlegroup's RabbitMQ (port `rmqPort`, 31982 by default); the relay runs on the same host.
// Picks the remote address with the most such connections. False if there are none yet.
bool FindGameServer(int rmqPort, char* out, size_t cap) {
    DWORD size = 0;
    GetExtendedTcpTable(NULL, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_CONNECTIONS, 0);
    if (!size) return false;
    MIB_TCPTABLE_OWNER_PID* t = (MIB_TCPTABLE_OWNER_PID*)HeapAlloc(GetProcessHeap(), 0, size + 4096);
    if (!t) return false;
    size += 4096;
    bool found = false;
    if (GetExtendedTcpTable(t, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_CONNECTIONS, 0) == NO_ERROR) {
        DWORD pid = GetCurrentProcessId(), best = 0;
        int bestCount = 0;
        for (DWORD i = 0; i < t->dwNumEntries; i++) {
            const MIB_TCPROW_OWNER_PID& r = t->table[i];
            if (r.dwOwningPid != pid || r.dwState != MIB_TCP_STATE_ESTAB || ntohs((u_short)r.dwRemotePort) != rmqPort)
                continue;
            int count = 0;
            for (DWORD j = 0; j < t->dwNumEntries; j++)
                count += t->table[j].dwOwningPid == pid && t->table[j].dwRemoteAddr == r.dwRemoteAddr &&
                         ntohs((u_short)t->table[j].dwRemotePort) == rmqPort;
            if (count > bestCount) bestCount = count, best = r.dwRemoteAddr;
        }
        if (bestCount > 0) {
            in_addr a;
            a.s_addr = best;
            found = inet_ntop(AF_INET, &a, out, cap) != NULL;
        }
    }
    HeapFree(GetProcessHeap(), 0, t);
    return found;
}

// %LOCALAPPDATA%\GmeProxy\relay-pins.ini ([pins] host:port=static key hex), or GMEPROXY_PINFILE.
void PinFile(char* out, DWORD cap) {
    DWORD n = GetEnvironmentVariableA("GMEPROXY_PINFILE", out, cap);
    if (n && n < cap) return;
    char base[MAX_PATH];
    n = GetEnvironmentVariableA("LOCALAPPDATA", base, sizeof base);
    if (!n || n >= sizeof base) strcpy_s(base, ".");
    char dir[MAX_PATH];
    _snprintf_s(dir, sizeof dir, _TRUNCATE, "%s\\GmeProxy", base);
    CreateDirectoryA(dir, NULL);
    _snprintf_s(out, cap, _TRUNCATE, "%s\\relay-pins.ini", dir);
}

// Whether `pub` may be the relay at target:port. relay_pin= decides when set; otherwise the
// first key seen for that address is stored and later ones must match it.
bool CheckRelayIdentity(const char* target, const char* port, const unsigned char pub[32]) {
    char fp[33] = "", hex[65], key[160], file[MAX_PATH], stored[80] = "";
    if (!Fingerprint(pub, fp)) return false;
    for (int i = 0; i < 32; i++) sprintf_s(hex + 2 * i, 3, "%02x", pub[i]);
    if (g_pin[0]) {
        if (!_stricmp(g_pin, fp)) return true;
        GmeProxy_Logf(kLogWarn, "# [relay] relay identity %s doesn't match relay_pin=%s: not connecting\r\n", fp, g_pin);
        return false;
    }
    _snprintf_s(key, sizeof key, _TRUNCATE, "%s:%s", target, port);
    PinFile(file, sizeof file);
    GetPrivateProfileStringA("pins", key, "", stored, sizeof stored, file);
    if (!stored[0]) {
        WritePrivateProfileStringA("pins", key, hex, file);
        GmeProxy_Logf(kLogInfo, "# [relay] first contact with %s: pinned relay identity %s\r\n", key, fp);
        return true;
    }
    if (!_stricmp(stored, hex)) return true;
    unsigned char old[32];
    char oldFp[33] = "?";
    if (strlen(stored) == 64 && Hex(stored, old, 32)) Fingerprint(old, oldFp);
    GmeProxy_Logf(kLogWarn, "# [relay] relay identity changed for %s: expected %s, got %s; not connecting. If the "
                  "server owner rotated it, delete that line in %s\r\n", key, oldFp, fp, file);
    return false;
}

void CloseSocket() {
    AcquireSRWLockExclusive(&g_lock);
    if (g_sock != INVALID_SOCKET) closesocket(g_sock);
    g_sock = INVALID_SOCKET;
    g_sealed = g_authed = false;
    g_peerCount = 0;
    g_peersVersion++;
    ReleaseSRWLockExclusive(&g_lock);
}

DWORD WINAPI NetThread(void*) {
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return 0;
    // "host:port", "auto" or "auto:port".
    char host[128], port[16] = "19790";
    strncpy_s(host, g_hostPort, _TRUNCATE);
    bool portExplicit = false;
    if (char* colon = strrchr(host, ':')) {
        strncpy_s(port, colon + 1, _TRUNCATE);
        *colon = 0;
        portExplicit = true;
    }
    char cfgPort[16];
    strncpy_s(cfgPort, port, _TRUNCATE);
    bool autoHost = !_stricmp(host, "auto");
    char target[128] = "";  // the address in use
    char hintHost[64] = "";  // relay=auto with a host hint: use it instead of the game server
    uint32_t seenHintsGen = 0;
    bool voiceOff = false;
    BCRYPT_KEY_HANDLE myKey = NULL;
    unsigned char myPub[32], cookie[kCookieLen] = {0};
    bool haveCookie = false;
    ReplayWindow recvWin;
    ULONGLONG helloAt = 0, lastRecv = 0, lastState = 0, lastStats = GetTickCount64(), retryAfter = 0;
    ULONGLONG lastFind = 0, pingAt = 0, lastNoServerLog = 0;
    uint32_t authedGen = 0, sentStateGen = 0;
    bool helloSent = false, probed = false, silentLogged = false, keepProbe = false, reopenLogged = false,
         freshSocket = false;
    int pings = 0;
    unsigned char pingNonce[8] = {0};
    // Stats period: 60 s; GMEPROXY_STATS_SECONDS (5-3600) shortens it for tests.
    ULONGLONG statsMs = 60000;
    {
        char v[16] = "";
        DWORD got = GetEnvironmentVariableA("GMEPROXY_STATS_SECONDS", v, sizeof v);
        int sec = got && got < sizeof v ? atoi(v) : 0;
        if (sec >= 5 && sec <= 3600) statsMs = (ULONGLONG)sec * 1000;
    }
    ULONGLONG rttPingAt = 0;
    LARGE_INTEGER rttSentQpc = {}, qpcFreq = {};  // GetTickCount64 is too coarse (~16 ms) for this
    QueryPerformanceFrequency(&qpcFreq);
    unsigned char rttNonce[8] = {0};
    bool rttWaiting = false;
    unsigned rttMin = 0, rttMax = 0, rttSum = 0, rttCount = 0;
    for (;;) {
        ULONGLONG now = GetTickCount64();
        // Hints from the latest voice token. An explicit relay=host:port in gmeshim.ini wins;
        // relay=auto takes the token's port (unless auto:port) and host (if the server set one).
        AcquireSRWLockShared(&g_lock);
        uint32_t hintsGen = g_hintsGen;
        TokenHints th = g_hints;
        ReleaseSRWLockShared(&g_lock);
        if (hintsGen != seenHintsGen) {
            seenHintsGen = hintsGen;
            // One line per new token: what the server asked for (nothing secret).
            if (th.expiresAt) {
                // Only the hints the token carries.
                char line[200] = "";
                size_t w = 0;
                auto add = [&](const char* fmt, auto v) {
                    w += (size_t)sprintf_s(line + w, sizeof line - w, fmt, v);
                };
                if (th.host[0]) add("host %s, ", th.host);
                if (th.port) add("port %d, ", th.port);
                if (th.maxRange) add("range %d cm, ", th.maxRange);
                if (th.bitrate) add("bitrate %d, ", th.bitrate);
                if (th.enabled >= 0) add("voice %s, ", th.enabled ? "on" : "off");
                if (th.minShim) add("min version %d, ", th.minShim);
                GmeProxy_Logf(kLogInfo, "# [relay] voice token: %svalid %u h\r\n", line,
                              (unsigned)((th.expiresAt - th.issuedAt) / 3600));
            } else {
                GmeProxy_Logf(kLogInfo, "# [relay] voice token is unsigned (an older server): no server hints\r\n");
            }
            bool off = th.enabled == 0, old = th.minShim > kShimVersion;
            if (off && !voiceOff) GmeProxy_Logf(kLogWarn, "# [relay] voice is turned off on this server\r\n");
            if (old && !voiceOff)
                GmeProxy_Logf(kLogWarn, "# [relay] this server needs voice shim version %d or newer; update your kit "
                              "(this is version %d)\r\n", th.minShim, kShimVersion);
            if (!off && !old && voiceOff) GmeProxy_Logf(kLogInfo, "# [relay] voice is on again\r\n");
            voiceOff = off || old;
            if (voiceOff) CloseSocket();
            if (autoHost) {
                char newPort[16];
                if (!portExplicit && th.port > 0) sprintf_s(newPort, "%d", th.port);
                else strncpy_s(newPort, cfgPort, _TRUNCATE);
                if (strcmp(newPort, port) != 0 || strcmp(th.host, hintHost) != 0) {
                    strncpy_s(port, newPort, _TRUNCATE);
                    strncpy_s(hintHost, th.host, _TRUNCATE);
                    CloseSocket();
                    target[0] = 0;
                    if (hintHost[0]) strncpy_s(target, hintHost, _TRUNCATE);
                    lastFind = 0;
                    retryAfter = 0;
                    GmeProxy_Logf(kLogInfo, "# [relay] voice token: relay %s:%s\r\n", hintHost[0] ? hintHost : "(game server)",
                                  port);
                }
            }
        }
        if (voiceOff) {
            Sleep(100);
            continue;
        }
        // relay=auto: find (and keep following) the server the game is connected to.
        if (autoHost && !hintHost[0] && now - lastFind >= (g_sock == INVALID_SOCKET ? 2000u : 10000u)) {
            lastFind = now;
            char found[64];
            if (FindGameServer(g_autoRmqPort, found, sizeof found)) {
                if (strcmp(found, target) != 0) {
                    if (target[0]) GmeProxy_Logf(kLogInfo, "# [relay] game server changed, reconnecting\r\n");
                    CloseSocket();
                    strncpy_s(target, found, _TRUNCATE);
                    retryAfter = 0;
                    GmeProxy_Logf(kLogInfo, "# [relay] auto: game server %s (RabbitMQ port %d), relay port %s\r\n", target,
                                  g_autoRmqPort, port);
                }
            } else if (g_sock == INVALID_SOCKET && now - lastNoServerLog >= 60000) {
                lastNoServerLog = now;
                GmeProxy_Logf(kLogInfo, "# [relay] auto: no game server connection on port %d yet\r\n", g_autoRmqPort);
            }
        } else if (!autoHost && !target[0]) {
            strncpy_s(target, host, _TRUNCATE);
        }
        if (g_sock == INVALID_SOCKET && target[0] && now >= retryAfter) {
            addrinfo hints = {}, *ai = NULL;
            hints.ai_family = AF_INET;
            hints.ai_socktype = SOCK_DGRAM;
            if (getaddrinfo(target, port, &hints, &ai) == 0 && ai) {
                SOCKET s = socket(ai->ai_family, SOCK_DGRAM, IPPROTO_UDP);
                if (s != INVALID_SOCKET && connect(s, ai->ai_addr, (int)ai->ai_addrlen) == 0) {
                    DWORD tmo = 100;
                    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char*)&tmo, sizeof tmo);
                    AcquireSRWLockExclusive(&g_lock);
                    g_sock = s;
                    ReleaseSRWLockExclusive(&g_lock);
                } else if (s != INVALID_SOCKET) {
                    closesocket(s);
                }
                freeaddrinfo(ai);
            }
            if (g_sock == INVALID_SOCKET) {
                retryAfter = now + 5000;
                Sleep(100);
                continue;
            }
            helloSent = false;
            if (!keepProbe) {  // a reopen during probing keeps the counters (no repeat logging)
                probed = silentLogged = false;
                pings = 0;
            }
            keepProbe = false;
            freshSocket = true;
            pingAt = 0;
        }
        if (g_sock == INVALID_SOCKET) {
            Sleep(100);
            continue;
        }
        // Probe with PING until the relay answers (three quick tries, then every 10 s), so a
        // missing or blocked relay is logged plainly instead of retrying the handshake forever.
        if (!probed && now - pingAt >= (pings < 3 ? 1000u : 10000u)) {
            if (pings == 3 && !silentLogged) {
                silentLogged = true;
                GmeProxy_Logf(kLogWarn, "# [relay] no voice relay answering at %s:%s (UDP); retrying every 10 s\r\n", target,
                              port);
            }
            if (pings >= 4 && !freshSocket) {
                // Retry from a new socket, so a new local port: a router can keep a stale mapping
                // for this flow (e.g. from before a port forward was fixed) alive as long as we
                // keep sending from the same port.
                if (!reopenLogged) {
                    reopenLogged = true;
                    GmeProxy_Logf(kLogInfo, "# [relay] retrying from a new local port each time\r\n");
                }
                CloseSocket();
                keepProbe = true;
                retryAfter = 0;
                pingAt = now;  // count this as the attempt; the reopened socket pings straight away
                continue;
            }
            unsigned char ping[13];
            memcpy(ping, kMagic, 4);
            ping[4] = tPing;
            for (int i = 0; i < 8; i++) pingNonce[i] = (unsigned char)(GetTickCount64() >> (i * 3)) ^ (unsigned char)(i * 37);
            memcpy(ping + 5, pingNonce, 8);
            send(g_sock, (const char*)ping, sizeof ping, 0);
            pingAt = now;
            pings++;
            freshSocket = false;
        }
        AcquireSRWLockShared(&g_lock);
        bool haveIdentity = g_user[0] && g_room[0] && g_token[0] && !(g_hold && g_holdGen == g_identityGen);
        bool sealed = g_sealed, authed = g_authed;
        uint32_t idGen = g_identityGen, stGen = g_stateGen;
        ReleaseSRWLockShared(&g_lock);

        // Handshake: HELLO until a CHALLENGE arrives (a fresh key every 3 s). The relay answers the
        // first HELLO with a RETRY cookie, which the next HELLO (same key) carries.
        if (probed && haveIdentity && !sealed && (!helloSent || now - helloAt > 3000) && now >= retryAfter) {
            if (myKey) BCryptDestroyKey(myKey);
            myKey = NULL;
            haveCookie = false;
            if (GenKey(&myKey, myPub)) {
                unsigned char hello[kHelloLen] = {0};
                memcpy(hello, kMagic, 4);
                hello[4] = tHello;
                hello[5] = kProtoVer;
                memcpy(hello + 6, myPub, 32);
                send(g_sock, (const char*)hello, kHelloLen, 0);
                helloSent = true;
                helloAt = now;
                recvWin = ReplayWindow();
                authedGen = 0;
            }
        }
        if (sealed && authedGen != idGen) {
            unsigned char m[1300];
            int off = 0;
            AcquireSRWLockExclusive(&g_lock);
            const char* parts[3] = {g_user, g_room, g_token};
            m[off++] = mAuth;
            for (const char* s : parts) {
                size_t len = strlen(s);
                if (off + 2 + len > sizeof m) len = 0;  // can't happen with the field sizes above
                PutU16(m + off, (unsigned)len);
                memcpy(m + off + 2, s, len);
                off += 2 + (int)len;
            }
            SendSealedLocked(m, (ULONG)off);
            SecureZeroMemory(m, sizeof m);
            ReleaseSRWLockExclusive(&g_lock);
            authedGen = idGen;
        }
        if (authed && ((sentStateGen != stGen && now - lastState >= 200) || now - lastState >= 2000)) {
            unsigned char m[25];
            m[0] = mState;
            AcquireSRWLockExclusive(&g_lock);
            int range = g_hints.maxRange > 0 && g_range > g_hints.maxRange ? g_hints.maxRange : g_range;
            int v[6] = {g_pos[0], g_pos[1], g_pos[2], range, g_teamMode, g_teamId};
            for (int i = 0; i < 6; i++) PutU32(m + 1 + 4 * i, (uint32_t)v[i]);
            SendSealedLocked(m, sizeof m);
            ReleaseSRWLockExclusive(&g_lock);
            sentStateGen = stGen;
            lastState = now;
        }

        unsigned char buf[2048];
        int n = recv(g_sock, (char*)buf, sizeof buf, 0);
        if (n > 0 && memcmp(buf, kMagic, 4) == 0) {
            if (buf[4] == tPong && n == 13 && probed && rttWaiting && memcmp(buf + 5, rttNonce, 8) == 0) {
                rttWaiting = false;
                LARGE_INTEGER t;
                QueryPerformanceCounter(&t);
                unsigned ms = (unsigned)((t.QuadPart - rttSentQpc.QuadPart) * 1000 / qpcFreq.QuadPart);
                if (!rttCount || ms < rttMin) rttMin = ms;
                if (ms > rttMax) rttMax = ms;
                rttSum += ms;
                rttCount++;
            } else if (buf[4] == tPong && n == 13 && !probed) {
                if (memcmp(buf + 5, pingNonce, 8) == 0) {
                    probed = true;
                    GmeProxy_Logf(kLogInfo, "# [relay] relay answering at %s:%s\r\n", target, port);
                }
            } else if (buf[4] == tRetry && n == kRetryLen && helloSent && !sealed && !haveCookie && myKey) {
                memcpy(cookie, buf + 5, kCookieLen);
                haveCookie = true;
                unsigned char hello[kHelloLen] = {0};
                memcpy(hello, kMagic, 4);
                hello[4] = tHello;
                hello[5] = kProtoVer;
                memcpy(hello + 6, myPub, 32);
                memcpy(hello + 38, cookie, kCookieLen);
                send(g_sock, (const char*)hello, kHelloLen, 0);
                helloAt = now;
            } else if (buf[4] == tChallenge && n == kChallengeLen && helloSent && !sealed && haveCookie) {
                // session u64 | serverEph[32] | serverStatic[32] | salt[16]
                const unsigned char *eph = buf + 13, *stat = buf + 45, *salt = buf + 77;
                if (!CheckRelayIdentity(target, port, stat)) {
                    helloSent = false;
                    retryAfter = now + 30000;
                } else {
                    BCRYPT_KEY_HANDLE pe = NULL, ps = NULL;
                    unsigned char ikm[64], kc[16], ks[16], hs[16 + 96];
                    memcpy(hs, salt, 16);
                    memcpy(hs + 16, myPub, 32);
                    memcpy(hs + 48, eph, 32);
                    memcpy(hs + 80, stat, 32);
                    if (ImportKey(eph, NULL, &pe) && ImportKey(stat, NULL, &ps) && Shared(myKey, pe, ikm) &&
                        Shared(myKey, ps, ikm + 32) && Hkdf16(ikm, 64, hs, sizeof hs, "dvr2 c2s", kc) &&
                        Hkdf16(ikm, 64, hs, sizeof hs, "dvr2 s2c", ks)) {
                        AcquireSRWLockExclusive(&g_lock);
                        g_session = GetU64(buf + 5);
                        g_sendSeq = 0;
                        g_sealed = g_c2s.Init(kc) && g_s2c.Init(ks);
                        g_authed = false;
                        ReleaseSRWLockExclusive(&g_lock);
                        lastRecv = now;
                        helloSent = false;
                    }
                    if (pe) BCryptDestroyKey(pe);
                    if (ps) BCryptDestroyKey(ps);
                    SecureZeroMemory(ikm, sizeof ikm);
                    SecureZeroMemory(kc, sizeof kc);
                    SecureZeroMemory(ks, sizeof ks);
                }
            } else if (buf[4] == tSealed && n >= kHeaderLen + kTagLen && sealed) {
                uint64_t seq = GetU64(buf + 13);
                unsigned char inner[2048];
                AcquireSRWLockShared(&g_lock);
                bool mine = GetU64(buf + 5) == g_session;
                bool ok = mine && g_s2c.Open(seq, buf, buf + kHeaderLen, (ULONG)(n - kHeaderLen), inner);
                ReleaseSRWLockShared(&g_lock);
                if (ok && recvWin.Accept(seq)) {
                    lastRecv = now;
                    HandleInner(inner, n - kHeaderLen - kTagLen);
                    AcquireSRWLockShared(&g_lock);
                    bool stillSealed = g_sealed;
                    ReleaseSRWLockShared(&g_lock);
                    if (!stillSealed) retryAfter = now + 10000;  // rejected: back off
                }
            }
        }
        // Nothing from the relay for 10 s: start over (relay restarted, or we timed out there).
        if (sealed && now - lastRecv > 10000) {
            GmeProxy_Logf(kLogWarn, "# [relay] no reply for 10 s, reconnecting\r\n");
            AcquireSRWLockExclusive(&g_lock);
            g_sealed = g_authed = false;
            g_peerCount = 0;
            g_peersVersion++;
            ReleaseSRWLockExclusive(&g_lock);
        }
        // Round trip: a PING every 15 s while logged in (the relay answers it like any PING).
        if (authed && now - rttPingAt >= 15000) {
            unsigned char ping[13];
            memcpy(ping, kMagic, 4);
            ping[4] = tPing;
            for (int i = 0; i < 8; i++) rttNonce[i] = (unsigned char)(now >> (i * 5)) ^ (unsigned char)(0xA5 + i * 29);
            memcpy(ping + 5, rttNonce, 8);
            QueryPerformanceCounter(&rttSentQpc);
            send(g_sock, (const char*)ping, sizeof ping, 0);
            rttPingAt = now;
            rttWaiting = true;
        }
        if (now - lastStats >= statsMs) {
            lastStats = now;
            LONG sent = InterlockedExchange(&g_framesSent, 0), recv = InterlockedExchange(&g_framesRecv, 0);
            LONG concealed = InterlockedExchange(&g_framesConcealed, 0), lost = InterlockedExchange(&g_framesLost, 0);
            LONG late = InterlockedExchange(&g_framesLate, 0), dry = InterlockedExchange(&g_underruns, 0);
            char rtt[64] = "no round trip measured";
            if (rttCount) sprintf_s(rtt, "round trip %u/%u/%u ms (min/avg/max)", rttMin, rttSum / rttCount, rttMax);
            GmeProxy_Logf(kLogInfo, "# [relay] last %u s: sent %ld frames, received %ld frames, concealed %ld, lost %ld "
                          "(%.1f%%), late %ld, buffer ran dry %ld time(s), %s\r\n",
                          (unsigned)(statsMs / 1000), sent, recv, concealed, lost,
                          recv + lost ? 100.0 * lost / (recv + lost) : 0.0, late, dry, rtt);
            rttMin = rttMax = rttSum = rttCount = 0;
        }
    }
}

int Rms16(const short* s, int n) {
    double acc = 0;
    for (int i = 0; i < n; i++) acc += (double)s[i] * s[i];
    return n ? (int)sqrt(acc / n) : 0;
}

int LevelOfRms(int rms) {
    if (rms <= 0) return 0;
    int level = (int)((20.0 * log10(rms / 32767.0) + 60.0) * 100.0 / 60.0);
    return level < 0 ? 0 : level > 100 ? 100 : level;
}

}  // namespace

// ---- public API ------------------------------------------------------------------------------

bool Relay_SelfTest() {
    // RFC 7748 section 6.1.
    static const char* aPriv = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a";
    static const char* aPub = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
    static const char* bPub = "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f";
    static const char* want = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742";
    if (!OpenAlgs()) {
        GmeProxy_Logf(kLogWarn, "# [relay] self-test: BCrypt curve25519/AES-GCM/HMAC unavailable\r\n");
        return false;
    }
    unsigned char ap[32], apub[32], bp[32], w[32], got[32];
    Hex(aPriv, ap, 32);
    Hex(aPub, apub, 32);
    Hex(bPub, bp, 32);
    Hex(want, w, 32);
    for (int combo = 0; combo < 4; combo++) {
        g_revKeys = (combo & 1) != 0;
        g_revSecret = (combo & 2) != 0;
        BCRYPT_KEY_HANDLE mine = NULL, peer = NULL;
        bool ok = ImportKey(apub, ap, &mine) && ImportKey(bp, NULL, &peer) && Shared(mine, peer, got) &&
                  memcmp(got, w, 32) == 0;
        if (mine) BCryptDestroyKey(mine);
        if (peer) BCryptDestroyKey(peer);
        if (ok) {
            GmeProxy_Logf(kLogInfo, "# [relay] self-test ok (key bytes %s, secret %s)\r\n", g_revKeys ? "reversed" : "as is",
                          g_revSecret ? "reversed" : "as is");
            return true;
        }
    }
    GmeProxy_Logf(kLogWarn, "# [relay] self-test FAILED: X25519 result doesn't match RFC 7748\r\n");
    return false;
}

void Relay_Start(const char* hostPort, int codec, int autoRmqPort) {
    AcquireSRWLockExclusive(&g_lock);
    bool start = !g_started && hostPort && hostPort[0];
    if (start) {
        g_started = true;
        strncpy_s(g_hostPort, hostPort, _TRUNCATE);
        g_codec = codec == 0 ? 0 : 1;
        if (autoRmqPort > 0 && autoRmqPort < 65536) g_autoRmqPort = autoRmqPort;
    }
    ReleaseSRWLockExclusive(&g_lock);
    if (!start) return;
    GmeProxy_Logf(kLogInfo, "# [relay] voice shim version %d\r\n", kShimVersion);
    bool ok = Relay_SelfTest();
    if (ok && g_codec == 1) {
        // Voice, 48 kHz mono, 24 kbit/s, with in-band FEC so a single lost packet can be rebuilt.
        int err = 0;
        g_enc = opus_encoder_create(48000, 1, OPUS_APPLICATION_VOIP, &err);
        ok = g_enc != NULL;
        if (ok) {
            opus_encoder_ctl(g_enc, OPUS_SET_BITRATE(kOpusBitrate));
            opus_encoder_ctl(g_enc, OPUS_SET_INBAND_FEC(1));
            opus_encoder_ctl(g_enc, OPUS_SET_PACKET_LOSS_PERC(5));
            opus_encoder_ctl(g_enc, OPUS_SET_SIGNAL(OPUS_SIGNAL_VOICE));
        }
        GmeProxy_Logf(ok ? kLogInfo : kLogWarn, "# [relay] opus %s (%s, %d bit/s)\r\n", ok ? "ready" : "encoder failed", opus_get_version_string(),
                      kOpusBitrate);
    }
    if (!ok) {
        AcquireSRWLockExclusive(&g_lock);
        g_started = false;
        ReleaseSRWLockExclusive(&g_lock);
        return;
    }
    HANDLE t = CreateThread(NULL, 0, NetThread, NULL, 0, NULL);
    if (t) CloseHandle(t);
}

void Relay_SetPin(const char* fingerprint) {
    AcquireSRWLockExclusive(&g_lock);
    if (!g_started) strncpy_s(g_pin, fingerprint ? fingerprint : "", _TRUNCATE);
    ReleaseSRWLockExclusive(&g_lock);
}

bool Relay_Enabled() {
    AcquireSRWLockShared(&g_lock);
    bool on = g_started;
    ReleaseSRWLockShared(&g_lock);
    return on;
}

static void SetIdentityPart(char* dst, size_t cap, const char* v) {
    AcquireSRWLockExclusive(&g_lock);
    if (strcmp(dst, v) != 0 || dst == g_room) {  // every SetRoomID is a (re)join: re-authenticate
        strncpy_s(dst, cap, v, _TRUNCATE);
        g_identityGen++;
    }
    ReleaseSRWLockExclusive(&g_lock);
}

void Relay_SetUser(const char* v) { SetIdentityPart(g_user, sizeof g_user, v); }
void Relay_SetRoom(const char* v) { SetIdentityPart(g_room, sizeof g_room, v); }

// Reads the hint TLV from a signed (v2) voice token:
//   "DVT2" | u32 issued | u32 expires | u32 appId | nonce[8] | u8 len+openId | u8 len+room |
//   u16 len+TLV | mac[16]
// A stock token, or one that doesn't parse, gives no hints (false).
static bool ParseTokenHints(const char* hex, size_t hexLen, TokenHints* h) {
    *h = TokenHints{"", 0, 0, 0, -1, 0, 0, 0};
    unsigned char b[512];
    size_t n = hexLen / 2;
    if (hexLen % 2 || n < 44 || n > sizeof b || !Hex(hex, b, (int)n) || memcmp(b, "DVT2", 4) != 0) return false;
    auto be32 = [&](size_t at) { return (uint32_t)b[at] << 24 | (uint32_t)b[at + 1] << 16 | (uint32_t)b[at + 2] << 8 | b[at + 3]; };
    size_t p = 24;  // past magic, times, appId and nonce
    for (int i = 0; i < 2; i++) {
        if (p + 1 > n) return false;
        p += 1 + b[p];
    }
    if (p + 2 > n) return false;
    size_t tlvLen = (size_t)b[p] << 8 | b[p + 1];
    p += 2;
    if (p + tlvLen + 16 != n) return false;
    size_t end = p + tlvLen;
    TokenHints t = {"", 0, 0, 0, -1, 0, be32(4), be32(8)};
    while (p < end) {
        if (p + 2 > end || p + 2 + b[p + 1] > end) return false;
        unsigned tag = b[p], len = b[p + 1];
        const unsigned char* v = b + p + 2;
        auto u = [&](unsigned bytes) -> int {
            uint32_t x = 0;
            for (unsigned i = 0; i < bytes; i++) x = x << 8 | v[i];
            return (int)x;
        };
        switch (tag) {
        case 1:
            if (len > 0 && len < sizeof t.host) {
                bool okHost = true;
                for (unsigned i = 0; i < len; i++) {
                    char c = (char)v[i];
                    okHost &= (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                              c == '.' || c == '-';
                }
                if (okHost) {
                    memcpy(t.host, v, len);
                    t.host[len] = 0;
                }
            }
            break;
        case 2: if (len == 2 && u(2) >= 1024) t.port = u(2); break;
        case 3: if (len == 4 && u(4) >= 1000 && u(4) <= 50000) t.maxRange = u(4); break;
        case 4: if (len == 4 && u(4) >= 12000 && u(4) <= 64000) t.bitrate = u(4); break;
        case 5: if (len == 1 && v[0] <= 1) t.enabled = v[0]; break;
        case 6: if (len == 2) t.minShim = u(2); break;
        default: break;  // unknown tags are skipped
        }
        p += 2 + len;
    }
    *h = t;
    return true;
}

void Relay_SetToken(const char* tok) {
    // The buffer is the hex token followed by NULs; keep only hex digits.
    char clean[sizeof g_token] = {};
    size_t n = 0;
    for (; tok[n] && n + 1 < sizeof clean; n++) {
        char c = tok[n];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) break;
        clean[n] = c;
    }
    // The game also calls SetAuthKey with an empty or cleared buffer (seen while quitting). A real
    // token is at least two TEA blocks (32 hex digits); anything shorter keeps the current session
    // instead of triggering a login the relay would reject.
    if (n < 32) {
        static bool s_logged;
        if (!s_logged) {
            s_logged = true;
            GmeProxy_Logf(kLogDebug, "# [relay] ignored an empty or short voice token (%u hex digits)\r\n", (unsigned)n);
        }
        return;
    }
    TokenHints h;
    ParseTokenHints(clean, n, &h);
    AcquireSRWLockExclusive(&g_lock);
    if (memcmp(&h, &g_hints, sizeof h) != 0) {
        g_hints = h;
        g_hintsGen++;
    }
    ReleaseSRWLockExclusive(&g_lock);
    SetIdentityPart(g_token, sizeof g_token, clean);
    SecureZeroMemory(clean, sizeof clean);
}

int Relay_DescribeTokenHints(const char* hex, char* out, int outLen) {
    TokenHints h;
    size_t n = strlen(hex);
    bool v2 = ParseTokenHints(hex, n, &h);
    int w = sprintf_s(out, (size_t)outLen, "v2=%d host=%s port=%d range=%d bitrate=%d enabled=%d min=%d", v2 ? 1 : 0,
                      h.host, h.port, h.maxRange, h.bitrate, h.enabled, h.minShim);
    return w;
}

void Relay_SetPosition(int x, int y, int z) {
    AcquireSRWLockExclusive(&g_lock);
    g_pos[0] = x, g_pos[1] = y, g_pos[2] = z;
    g_stateGen++;
    ReleaseSRWLockExclusive(&g_lock);
}

void Relay_SetRecvRange(int range) {
    AcquireSRWLockExclusive(&g_lock);
    g_range = range;
    g_stateGen++;
    ReleaseSRWLockExclusive(&g_lock);
}

void Relay_SetTeam(int mode, int id) {
    AcquireSRWLockExclusive(&g_lock);
    if (mode != INT_MIN) g_teamMode = mode;
    if (id != INT_MIN) g_teamId = id;
    g_stateGen++;
    ReleaseSRWLockExclusive(&g_lock);
}

void Relay_SendFrame(const short* pcm, int bytes, int channels) {
    if (channels < 1) channels = 1;
    int frames = bytes / 2 / channels;
    if (frames < kFrame) return;  // expect 960 frames (20 ms at 48 kHz)
    // Downmix to 48 kHz mono.
    short mono[kFrame];
    for (int f = 0; f < kFrame; f++) {
        int acc = 0;
        for (int ch = 0; ch < channels; ch++) acc += pcm[f * channels + ch];
        mono[f] = (short)(acc / channels);
    }
    unsigned char m[6 + 1200];
    m[0] = mAudio;
    int payload = 0;
    AcquireSRWLockExclusive(&g_lock);
    if (!g_authed) {
        ReleaseSRWLockExclusive(&g_lock);
        return;
    }
    if (g_codec == 1 && g_enc) {
        static int s_bitrate = kOpusBitrate;
        int want = g_hints.bitrate > 0 ? g_hints.bitrate : kOpusBitrate;
        if (want != s_bitrate) {
            s_bitrate = want;
            opus_encoder_ctl(g_enc, OPUS_SET_BITRATE(want));
            GmeProxy_Logf(kLogDebug, "# [relay] opus bitrate %d bit/s (from the voice token)\r\n", want);
        }
        m[5] = 1;
        payload = opus_encode(g_enc, mono, kFrame, m + 6, 1200);
    } else {
        m[5] = 0;  // 16 kHz mono PCM: average each group of 3 samples
        for (int i = 0; i < kPcmSamples; i++) {
            short v = (short)((mono[3 * i] + mono[3 * i + 1] + mono[3 * i + 2]) / 3);
            m[6 + 2 * i] = (unsigned char)v;  // little-endian samples
            m[7 + 2 * i] = (unsigned char)((unsigned short)v >> 8);
        }
        payload = kPcmSamples * 2;
    }
    if (payload > 0) {
        PutU32(m + 1, ++g_frameSeq);
        SendSealedLocked(m, (ULONG)(6 + payload));
        InterlockedIncrement(&g_framesSent);
    }
    ReleaseSRWLockExclusive(&g_lock);
}

int Relay_GetPeers(char ids[kRelayMaxPeers][kRelayIdLen], uint32_t* version) {
    AcquireSRWLockShared(&g_lock);
    int n = g_peerCount;
    memcpy(ids, g_peers, sizeof g_peers);
    if (version) *version = g_peersVersion;
    ReleaseSRWLockShared(&g_lock);
    return n;
}

bool Relay_IsPeer(const char* id) {
    AcquireSRWLockShared(&g_lock);
    bool found = false;
    for (int i = 0; i < g_peerCount && !found; i++) found = !strcmp(g_peers[i], id);
    ReleaseSRWLockShared(&g_lock);
    return found;
}

int Relay_PopFrame(const char* id, short* out, int bytes, int channels) {
    memset(out, 0, (size_t)bytes);
    if (channels < 1) channels = 1;
    short frame[kFrame];
    bool have = false;
    AcquireSRWLockExclusive(&g_lock);
    Speaker* s = FindSpeaker(id, false);
    if (s) {
        if (!s->playing && s->count >= kJitterStart) s->playing = true;
        if (s->playing && s->count > 0) {
            memcpy(frame, s->frames[s->head], sizeof frame);
            s->head = (s->head + 1) % kJitterFrames;
            s->count--;
            have = true;
        } else {
            if (s->playing) InterlockedIncrement(&g_underruns);
            s->playing = false;  // ran dry: buffer up again before playing
        }
    }
    int level = 0;
    if (have) {
        int raw = LevelOfRms(Rms16(frame, kFrame));
        LONG held = s->level - 3;
        s->level = raw > held ? raw : (held > 0 ? held : 0);
        level = s->level;
    } else if (s) {
        s->level = s->level > 3 ? s->level - 3 : 0;
        level = s->level;
    }
    ReleaseSRWLockExclusive(&g_lock);
    if (!have) return level;
    // The same 48 kHz mono sample on every channel.
    int frames = bytes / 2 / channels;
    for (int f = 0; f < frames && f < kFrame; f++)
        for (int ch = 0; ch < channels; ch++) out[f * channels + ch] = frame[f];
    return level;
}

int Relay_Level(const char* id) {
    AcquireSRWLockShared(&g_lock);
    Speaker* s = FindSpeaker(id, false);
    int level = s ? (int)s->level : 0;
    ReleaseSRWLockShared(&g_lock);
    return level;
}
