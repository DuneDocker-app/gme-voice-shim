// Phase 2a overrides on top of the logging proxy. Enabled per key in gmeshim.ini beside the
// DLL ([overrides] fake_join, tone, loopback = 1). With no ini, every hook is a no-op.
//
// fake_join: after each SetRoomID, the next two GetMessage polls deliver our own
//            "room entering" and "room entered" (code entered_code) events, and from then on
//            GetRoomState() reports room_state. Every real room or error message is
//            neutralized. Funcom's SDK only reports after its own 10 s auth attempt, which
//            is as long as the game waits for a join, so its messages can't be reused.
// tone:      fill the receive delegate's slot4 buffer with a 440 Hz beep (1 s in every 5).
// loopback:  copy each send-delegate slot6 frame into a ring and play it back through the
//            receive delegate's slot4 50 frames (1 s) later. Takes precedence over tone.
// speaker_tone: deliver the beep (or the loopback audio, if loopback=1) as a remote speaker
//            instead: GetReceiveOpenIDWithGameObjectID answers fake_openid (default 99999),
//            and on each receive frame the receive object's own slot3
//            OnReceiving(openID, pcm, bytes, rate) gets that ID and the audio. This is the
//            per-speaker path real remote voice takes; slot4's buffer is left alone.
// fake_speakers: OpenIDs (e.g. "10001-10020" or "10006,10007") announced to the game as
//            category 102 messages, one per idle poll, each id every speaker_interval_ms.
//            The game creates a speaker record per id (not our own) and later binds it to the
//            player's character with SetReceiveOpenIDWithGameObjectID. Each bound receive
//            object's slot3 then gets that id plus audio: our own mic 1 s late with
//            loopback=1, else the beep. Replaces the slot4 and speaker_tone paths.
//            speaker_talk=1 follows each 102 with a category 103 for the same id on the next
//            idle poll (103 looks the id up in the game's speaker map; meaning unconfirmed).
// relay=host:port (needs fake_join): the speaker list comes from the self-hosted voice relay
//            instead of fake_speakers. The game's SetUserID/SetRoomID/SetAuthKey, position and
//            range calls go to the relay; captured mic frames go to it while push-to-talk is held
//            and the gate is open; in-range speakers are announced as 102 (and a 103 when one
//            leaves), and each bound receiver is fed that speaker's audio from the relay.
// Event layout (Phase 1b/2a): GetMessage(rcx stamp*, rdx category*, r8 {code, category}*,
// r9 text, 5th = text length). The game zeroes *rdx and the first 8 bytes of *r8 before each
// poll and treats nonzero values as a message; the return value is not what it checks.
// rcx's first dword is a Unix timestamp.

#include "gmecall.h"

#include <limits.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "names.h"
#include "relay.h"

static const int kCatRoom = 101;
static const int kCatError = 1;
static const int kCatSpeaker = 102;
static const int kCatTalk = 103;
static const int kMaxSpeakers = 64;
static const int kMaxBindings = 64;
static const int kCodeEntering = 1;
static const int kRate = 48000;
static const int kDelayFrames = 50;
static const int kRingFrames = 64;
static const int kMaxFrameBytes = 3840 * 4;

struct Config {
    bool fakeJoin, tone, loopback, speakerTone, speakerTalk, recvGate;
    int enteredCode, roomState, speakerIntervalMs, speakerCode, speakerCount, levelGateDb, loopbackGainPct;
    bool agc, replay, micCapture, relayTestMix;
    int agcTargetRms, agcMaxGain;
    char sendVtbl[96], recvVtbl[96], fakeOpenId[64], relay[128];
    char speakers[kMaxSpeakers][16];
};
static bool g_relayOn;  // relay= set together with fake_join
typedef int (*OnReceivingFn)(void* self, const char* openId, const short* pcm, int bytes, int rate);
static Config g_cfg;
static bool g_any;

static int g_idxGetMessage = -1, g_idxGetRoomState = -1, g_idxSetRoomID = -1,
           g_idxSetUserID = -1, g_idxSetAppID = -1, g_idxGetRecvOpenId = -1,
           g_idxSetRecvOpenId = -1, g_idxSendLevel = -1, g_idxRecvLevel = -1, g_idxSendStream = -1,
           g_idxSelectMic = -1,
           g_idxSetAuthKey = -1, g_idxSetSelfPosition = -1, g_idxSetRecvRange = -1, g_idxSetTeamMode = -1,
           g_idxSetTeamID = -1;
// Push-to-talk: TencentGME's send source calls RefEnableSendStream(1) when V is pressed and (0)
// on release. The mic is captured all the time, so only frames while this is on are speech.
static volatile LONG g_sendRefs;
// fake_join: last captured send frame's level (0-100), answered for GetAudioSendStreamLevel,
// which the real SDK reports as 0 outside a real room. It drives the talk indicator.
static volatile LONG g_sendLevel;
// fake_speakers: level answered for GetAudioRecvStreamLevel(fake id); the game polls it per
// speaker, and the real SDK says 0 outside a real room.
static volatile LONG g_recvLevel;
static double g_noiseFloor;  // send-side rms noise floor for the adaptive gate
static double g_agcGain = 1.0;
static short g_speakerFrame[kMaxFrameBytes / 2];
static ULONGLONG g_lastSpeakerMs;
static int g_sendWrap = -1, g_recvWrap = -1;
static bool g_isRecv[GMEPROXY_DELEGATE_MAX];

// fake_speakers state: round-robin announcement, and goid -> OpenID as the game binds them.
static int g_nextSpeaker;
static ULONGLONG g_lastAnnounceMs;
static char g_pendingTalk[16];  // speaker_talk: id whose 103 goes out on the next idle poll
static SRWLOCK g_bindLock = SRWLOCK_INIT;
struct Binding { uint64_t goid; char openId[16]; ULONGLONG lastLogMs; };
static Binding g_bind[kMaxBindings];
static int g_bindCount;

static SRWLOCK g_joinLock = SRWLOCK_INIT;
// kRoomSet: SetRoomID seen, "entering" not yet delivered. kEntering: "entering" delivered,
// "entered" next. kEntered: both delivered.
enum JoinState { kIdle, kRoomSet, kEntering, kEntered };
static JoinState g_join = kIdle;
static char g_room[160], g_user[64], g_appid[32];

static SRWLOCK g_ringLock = SRWLOCK_INIT;
static unsigned char g_ring[kRingFrames][kMaxFrameBytes];
static int g_ringLen[kRingFrames];
static bool g_ringOpen[kRingFrames];  // recv gate open for this frame (speech, or its hangover)
static int g_speechHang;              // frames left of hangover after the last speech frame
static const int kHangFrames = 10;    // 200 ms, so word endings and short pauses aren't clipped
static long long g_ringWritten;

static double g_tonePhase;
static long long g_toneSamples;
static ULONGLONG g_lastSendRmsMs, g_lastRecvRmsMs;
static bool g_reportedDirection;
static unsigned char g_injected[256];
static __declspec(thread) int t_sendRmsBefore = -1;

static int Rms(const short* s, int samples);

// "10001-10020,10030" -> individual decimal ids (at most kMaxSpeakers).
static void ParseSpeakers(const wchar_t* w) {
    const wchar_t* p = w;
    while (*p && g_cfg.speakerCount < kMaxSpeakers) {
        while (*p == L' ' || *p == L',') p++;
        if (!*p) break;
        wchar_t* end;
        unsigned long a = wcstoul(p, &end, 10);
        if (end == p) break;
        unsigned long b = a;
        p = end;
        if (*p == L'-') {
            b = wcstoul(p + 1, &end, 10);
            if (end == p + 1) break;
            p = end;
        }
        for (unsigned long v = a; v <= b && g_cfg.speakerCount < kMaxSpeakers; v++)
            _snprintf_s(g_cfg.speakers[g_cfg.speakerCount++], 16, _TRUNCATE, "%lu", v);
    }
}

void Ov_Init(const wchar_t* dllDir) {
    wchar_t ini[MAX_PATH];
    if (swprintf_s(ini, L"%s\\gmeshim.ini", dllDir) < 0) return;
    if (GetFileAttributesW(ini) == INVALID_FILE_ATTRIBUTES) {
        GmeProxy_Logf(kLogInfo, "# [override] no gmeshim.ini: overrides off\r\n");
        return;
    }
    g_cfg.fakeJoin = GetPrivateProfileIntW(L"overrides", L"fake_join", 0, ini) != 0;
    g_cfg.tone = GetPrivateProfileIntW(L"overrides", L"tone", 0, ini) != 0;
    g_cfg.loopback = GetPrivateProfileIntW(L"overrides", L"loopback", 0, ini) != 0;
    g_cfg.speakerTone = GetPrivateProfileIntW(L"overrides", L"speaker_tone", 0, ini) != 0;
    wchar_t oid[64];
    GetPrivateProfileStringW(L"overrides", L"fake_openid", L"99999", oid, 64, ini);
    _snprintf_s(g_cfg.fakeOpenId, sizeof g_cfg.fakeOpenId, _TRUNCATE, "%ls", oid);
    g_cfg.enteredCode = (int)GetPrivateProfileIntW(L"overrides", L"entered_code", 2, ini);
    g_cfg.roomState = (int)GetPrivateProfileIntW(L"overrides", L"room_state", 2, ini);
    wchar_t w[96];
    GetPrivateProfileStringW(L"overrides", L"send_vtbl", L"", w, 96, ini);
    _snprintf_s(g_cfg.sendVtbl, sizeof g_cfg.sendVtbl, _TRUNCATE, "%ls", w);
    GetPrivateProfileStringW(L"overrides", L"recv_vtbl", L"", w, 96, ini);
    _snprintf_s(g_cfg.recvVtbl, sizeof g_cfg.recvVtbl, _TRUNCATE, "%ls", w);
    wchar_t sp[512];
    GetPrivateProfileStringW(L"overrides", L"fake_speakers", L"", sp, 512, ini);
    ParseSpeakers(sp);
    g_cfg.speakerIntervalMs = (int)GetPrivateProfileIntW(L"overrides", L"speaker_interval_ms", 2000, ini);
    if (g_cfg.speakerIntervalMs < 100) g_cfg.speakerIntervalMs = 100;
    g_cfg.speakerCode = (int)GetPrivateProfileIntW(L"overrides", L"speaker_code", 1, ini);
    g_cfg.speakerTalk = GetPrivateProfileIntW(L"overrides", L"speaker_talk", 0, ini) != 0;
    g_cfg.recvGate = GetPrivateProfileIntW(L"overrides", L"recv_gate", 1, ini) != 0;
    g_cfg.loopbackGainPct = (int)GetPrivateProfileIntW(L"overrides", L"loopback_gain_pct", 50, ini);
    if (g_cfg.loopbackGainPct < 0 || g_cfg.loopbackGainPct > 100) g_cfg.loopbackGainPct = 50;
    g_cfg.agc = GetPrivateProfileIntW(L"overrides", L"agc", 1, ini) != 0;
    g_cfg.replay = GetPrivateProfileIntW(L"overrides", L"replay", 0, ini) != 0;
    g_cfg.micCapture = GetPrivateProfileIntW(L"overrides", L"mic_capture", 1, ini) != 0;
    // Tests only: lets the relay send the send delegate's frames (the fake SDK's "mic"). In the
    // game those are the Wwise mix, with game audio, so this must stay off there.
    g_cfg.relayTestMix = GetPrivateProfileIntW(L"overrides", L"relay_test_mix", 0, ini) != 0;
    g_cfg.agcTargetRms = (int)GetPrivateProfileIntW(L"overrides", L"agc_target_rms", 4000, ini);
    if (g_cfg.agcTargetRms < 100 || g_cfg.agcTargetRms > 20000) g_cfg.agcTargetRms = 4000;
    g_cfg.agcMaxGain = (int)GetPrivateProfileIntW(L"overrides", L"agc_max_gain", 16, ini);
    if (g_cfg.agcMaxGain < 1 || g_cfg.agcMaxGain > 64) g_cfg.agcMaxGain = 16;
    // Signed: GetPrivateProfileIntW parses "-36" as -36.
    g_cfg.levelGateDb = (int)GetPrivateProfileIntW(L"overrides", L"level_gate_db", -50, ini);
    GetPrivateProfileStringW(L"overrides", L"relay", L"", w, 96, ini);
    _snprintf_s(g_cfg.relay, sizeof g_cfg.relay, _TRUNCATE, "%ls", w);
    g_relayOn = g_cfg.relay[0] && g_cfg.fakeJoin;
    if (g_cfg.relay[0] && !g_cfg.fakeJoin) GmeProxy_Logf(kLogWarn, "# [override] relay= needs fake_join=1: relay off\r\n");
    g_any = g_cfg.fakeJoin || g_cfg.tone || g_cfg.loopback || g_cfg.speakerTone ||
            g_cfg.speakerCount > 0 || g_relayOn;

    for (int i = 0; i < GMEPROXY_COUNT; i++) {
        const char* n = kGmeNames[i];
        if (!strcmp(n, "GMESDK_GetMessage")) g_idxGetMessage = i;
        if (!strcmp(n, "GMESDK_GetRoomState")) g_idxGetRoomState = i;
        if (!strcmp(n, "GMESDK_SetRoomID")) g_idxSetRoomID = i;
        if (!strcmp(n, "GMESDK_SetUserID")) g_idxSetUserID = i;
        if (!strcmp(n, "GMESDK_SetAppID")) g_idxSetAppID = i;
        if (!strcmp(n, "GMESDK_ReceivePlugin_GetReceiveOpenIDWithGameObjectID")) g_idxGetRecvOpenId = i;
        if (!strcmp(n, "GMESDK_GetAudioSendStreamLevel")) g_idxSendLevel = i;
        if (!strcmp(n, "GMESDK_GetAudioRecvStreamLevel")) g_idxRecvLevel = i;
        if (!strcmp(n, "GMESDK_RefEnableSendStream")) g_idxSendStream = i;
        if (!strcmp(n, "GMESDK_SelectMicDeviceByDevId")) g_idxSelectMic = i;
        if (!strcmp(n, "GMESDK_ReceivePlugin_SetReceiveOpenIDWithGameObjectID")) g_idxSetRecvOpenId = i;
        if (!strcmp(n, "GMESDK_SetAuthKey")) g_idxSetAuthKey = i;
        if (!strcmp(n, "GMESDK_SetSelfPosition")) g_idxSetSelfPosition = i;
        if (!strcmp(n, "GMESDK_SetRangeAudioRecvRange")) g_idxSetRecvRange = i;
        if (!strcmp(n, "GMESDK_SetRangeAudioTeamMode")) g_idxSetTeamMode = i;
        if (!strcmp(n, "GMESDK_SetRangeAudioTeamID")) g_idxSetTeamID = i;
    }
    if (g_relayOn) {
        GmeProxy_Logf(kLogInfo, "# [override] relay=%s\r\n", g_cfg.relay);
        wchar_t pinW[40];
        char pin[40];
        GetPrivateProfileStringW(L"overrides", L"relay_pin", L"", pinW, 40, ini);
        _snprintf_s(pin, sizeof pin, _TRUNCATE, "%ls", pinW);
        if (pin[0]) GmeProxy_Logf(kLogInfo, "# [override] relay_pin=%s\r\n", pin);
        Relay_SetPin(pin);
        Relay_Start(g_cfg.relay, (int)GetPrivateProfileIntW(L"overrides", L"relay_codec", 1, ini),
                    (int)GetPrivateProfileIntW(L"overrides", L"relay_auto_port", 31982, ini));
        g_relayOn = Relay_Enabled();  // off if the crypto self-test failed
    }
    if (g_cfg.speakerCount > 0)
        GmeProxy_Logf(kLogInfo, "# [override] fake_speakers %s..%s (%d ids) every %d ms, code=%d talk=%d recv_gate=%d "
                      "loopback_gain_pct=%d agc=%d target=%d max_gain=%d\r\n",
                      g_cfg.speakers[0], g_cfg.speakers[g_cfg.speakerCount - 1], g_cfg.speakerCount,
                      g_cfg.speakerIntervalMs, g_cfg.speakerCode, g_cfg.speakerTalk, g_cfg.recvGate,
                      g_cfg.loopbackGainPct, g_cfg.agc, g_cfg.agcTargetRms, g_cfg.agcMaxGain);
    GmeProxy_Logf(kLogInfo, "# [override] fake_join=%d tone=%d loopback=%d speaker_tone=%d fake_openid=%s "
                  "entered_code=%d room_state=%d send_vtbl=%s recv_vtbl=%s level_gate_db=%d\r\n",
                  g_cfg.fakeJoin, g_cfg.tone, g_cfg.loopback, g_cfg.speakerTone, g_cfg.fakeOpenId,
                  g_cfg.enteredCode, g_cfg.roomState, g_cfg.sendVtbl[0] ? g_cfg.sendVtbl : "auto",
                  g_cfg.recvVtbl[0] ? g_cfg.recvVtbl : "auto", g_cfg.levelGateDb);
}

static bool IsReturnZeroStub(void* fn) {
    const unsigned char* p = (const unsigned char*)fn;
    return GmeProxy_ReadableRange((uint64_t)p, 3) && p[0] == 0x33 && p[1] == 0xc0 && p[2] == 0xc3;
}

void Ov_DelegateWrapped(int k, void** vt, const char* vtblDesc) {
    if (!g_any) return;
    const char* role = NULL;
    if (g_cfg.sendVtbl[0] || g_cfg.recvVtbl[0]) {
        if (g_cfg.sendVtbl[0] && !strcmp(vtblDesc, g_cfg.sendVtbl)) role = "send";
        if (g_cfg.recvVtbl[0] && !strcmp(vtblDesc, g_cfg.recvVtbl)) role = "recv";
    } else {
        bool real4 = !IsReturnZeroStub(vt[4]), real6 = !IsReturnZeroStub(vt[6]);
        if (real6 && !real4) role = "send";
        if (real4 && !real6) role = "recv";
    }
    if (role && role[0] == 's') g_sendWrap = k;
    if (role && role[0] == 'r') {
        if (g_recvWrap < 0) g_recvWrap = k;  // the first one (object 1001) for slot4/speaker_tone
        g_isRecv[k] = true;
    }
    GmeProxy_Logf(kLogDebug, "# [override] Delegate%d (%s) role=%s\r\n", k, vtblDesc, role ? role : "none");
}

static void CopyArgString(uint64_t p, char* out, size_t n) {
    out[0] = 0;
    if (!GmeProxy_ReadableRange(p, 1)) return;
    __try {
        strncpy_s(out, n, (const char*)p, _TRUNCATE);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        out[0] = 0;
    }
}

static int Rms(const short* s, int samples) {
    if (samples <= 0) return 0;
    double acc = 0;
    for (int i = 0; i < samples; i++) acc += (double)s[i] * s[i];
    return (int)sqrt(acc / samples);
}

// rms -> 0-100 over -60..0 dBFS.
static int LevelOf(int rms) {
    if (rms <= 0) return 0;
    int level = (int)((20.0 * log10(rms / 32767.0) + 60.0) * 100.0 / 60.0);
    return level < 0 ? 0 : level > 100 ? 100 : level;
}

// Peak hold, falling 3 per 20 ms frame (60 -> 0 in 0.4 s): the game samples levels every
// 0.33 s and would otherwise mostly land on a gap between syllables.
static void HoldLevel(volatile LONG* v, int level) {
    LONG held = *v - 3;
    InterlockedExchange(v, level > held ? level : (held > 0 ? held : 0));
}

// Speakers come from fake_speakers or the relay.
static bool SpeakersOn() { return g_cfg.speakerCount > 0 || g_relayOn; }

// One of our fake_speakers ids (or a relay peer), and not our own OpenID.
static bool IsFakeSpeaker(const char* id) {
    if (!id[0]) return false;
    AcquireSRWLockShared(&g_joinLock);
    bool self = !strcmp(id, g_user);
    ReleaseSRWLockShared(&g_joinLock);
    if (self) return false;
    if (g_relayOn) return Relay_IsPeer(id);
    for (int k = 0; k < g_cfg.speakerCount; k++)
        if (!strcmp(id, g_cfg.speakers[k])) return true;
    return false;
}

static void FillTone(short* s, int frames, int channels) {
    const double step = 2.0 * 3.14159265358979323846 * 440.0 / kRate;
    for (int f = 0; f < frames; f++) {
        bool on = (g_toneSamples % (5LL * kRate)) < kRate;
        short v = on ? (short)(3277.0 * sin(g_tonePhase)) : 0;
        for (int ch = 0; ch < channels; ch++) s[f * channels + ch] = v;
        g_tonePhase += step;
        if (g_tonePhase > 2.0 * 3.14159265358979323846) g_tonePhase -= 2.0 * 3.14159265358979323846;
        g_toneSamples++;
    }
}

static void MethodOf(GmeCall* c, int* wrap, int* slot) {
    int m = (int)c->idx - GMEPROXY_COUNT;
    *wrap = m / GMEPROXY_DELEGATE_SLOTS;
    *slot = m % GMEPROXY_DELEGATE_SLOTS;
}

// SetReceiveOpenIDWithGameObjectID(goid, openID): an empty openID unbinds.
static void RecordBinding(uint64_t goid, uint64_t openIdP) {
    char id[16];
    CopyArgString(openIdP, id, sizeof id);
    AcquireSRWLockExclusive(&g_bindLock);
    int at = -1;
    for (int k = 0; k < g_bindCount; k++)
        if (g_bind[k].goid == goid) at = k;
    if (!id[0]) {
        if (at >= 0) g_bind[at] = g_bind[--g_bindCount];
    } else {
        if (at < 0 && g_bindCount < kMaxBindings) at = g_bindCount++;
        if (at >= 0) {
            g_bind[at].goid = goid;
            strncpy_s(g_bind[at].openId, id, _TRUNCATE);
            g_bind[at].lastLogMs = 0;
        }
    }
    int count = g_bindCount;
    ReleaseSRWLockExclusive(&g_bindLock);
    GmeProxy_Logf(kLogDebug, "# [override] speaker %s goid=%llu openid=%s (%d bound)\r\n", id[0] ? "bound" : "unbound",
                  (unsigned long long)goid, id[0] ? id : "-", count);
}

// replay=1: record (after AGC) while V is held, play the take back once after release. Nothing
// is recorded while playing, so speaker or headphone leakage can't loop. g_ringLock guards it.
static const int kRecFrames = 500;  // 10 s
static short g_rec[kRecFrames][kMaxFrameBytes / 2];
static int g_recLen[kRecFrames];
static bool g_recOpen[kRecFrames];
static int g_recCount, g_playPos = -1;
static bool g_wasTalking;

// Called once per captured frame (20 ms): records or advances playback; returns the level of
// the frame now playing (0 if none).
static int ReplayTick(const short* in, int bytes, double gain, bool gateOpen) {
    bool talking = g_sendRefs > 0;
    int playingRms = 0;
    AcquireSRWLockExclusive(&g_ringLock);
    if (talking) {
        if (!g_wasTalking) g_recCount = 0;
        g_playPos = -1;
        if (g_recCount < kRecFrames) {
            short* out = g_rec[g_recCount];
            for (int k = 0; k < bytes / 2; k++) {
                double v = in[k] * gain;
                out[k] = (short)(v > 32767 ? 32767 : v < -32768 ? -32768 : v);
            }
            g_recLen[g_recCount] = bytes;
            g_recOpen[g_recCount] = gateOpen;
            g_recCount++;
        }
    } else if (g_wasTalking) {
        g_playPos = g_recCount > 0 ? 0 : -1;
    } else if (g_playPos >= 0 && ++g_playPos >= g_recCount) {
        g_playPos = -1;
    }
    g_wasTalking = talking;
    if (g_playPos >= 0 && g_recOpen[g_playPos])
        playingRms = Rms(g_rec[g_playPos], g_recLen[g_playPos] / 2) * g_cfg.loopbackGainPct / 100;
    ReleaseSRWLockExclusive(&g_ringLock);
    return playingRms;
}

// Audio for one fake speaker frame: the replayed take (replay=1), our mic 1 s late
// (loopback=1) or the beep. A frame the recv gate closed (mic noise, not speech) is silence.
static void FillSpeakerAudio(short* s, int bytes, int channels) {
    memset(s, 0, (size_t)bytes);
    if (g_cfg.replay) {
        AcquireSRWLockShared(&g_ringLock);
        if (g_playPos >= 0 && g_recOpen[g_playPos]) {
            int n = g_recLen[g_playPos] < bytes ? g_recLen[g_playPos] : bytes;
            memcpy(s, g_rec[g_playPos], (size_t)n);
            for (int i = 0; i < n / 2; i++) s[i] = (short)(s[i] * g_cfg.loopbackGainPct / 100);
        }
        ReleaseSRWLockShared(&g_ringLock);
    } else if (g_cfg.loopback) {
        AcquireSRWLockShared(&g_ringLock);
        long long r = g_ringWritten - kDelayFrames;
        if (r >= 0 && g_ringOpen[r % kRingFrames]) {
            int slotR = (int)(r % kRingFrames);
            int n = g_ringLen[slotR] < bytes ? g_ringLen[slotR] : bytes;
            memcpy(s, g_ring[slotR], (size_t)n);
            // Below unity gain, so speaker-to-mic pickup dies away instead of building up.
            for (int i = 0; i < n / 2; i++) s[i] = (short)(s[i] * g_cfg.loopbackGainPct / 100);
        }
        ReleaseSRWLockShared(&g_ringLock);
    } else {
        FillTone(s, bytes / 2 / channels, channels);
    }
}

// Receive slot4(this, buf, bytes, rate, channels) on a bound receive object: call its own
// slot3 OnReceiving(this, openID, pcm, bytes, rate) first, as gmesdk would for remote voice.
// this+0x38 is the object's Wwise game-object id (TencentGME.dll static analysis).
static void FeedBoundSpeaker(GmeCall* c, int wrap) {
    uint64_t self = c->gpr[0];
    int bytes = (int)c->gpr[2], rate = (int)c->gpr[3];
    int channels = (int)(c->stackArgs[0] & 0xffffffff);
    if (bytes <= 0 || bytes > kMaxFrameBytes || channels < 1 || channels > 8) return;
    if (!GmeProxy_ReadableRange(self + 0x38, 8)) return;
    uint64_t goid = *(const uint64_t*)(self + 0x38);
    char id[16] = "";
    bool logNow = false;
    ULONGLONG now = GetTickCount64();
    AcquireSRWLockExclusive(&g_bindLock);
    for (int k = 0; k < g_bindCount; k++) {
        if (g_bind[k].goid != goid) continue;
        strncpy_s(id, g_bind[k].openId, _TRUNCATE);
        if (now - g_bind[k].lastLogMs >= 1000) {
            g_bind[k].lastLogMs = now;
            logNow = true;
        }
    }
    ReleaseSRWLockExclusive(&g_bindLock);
    if (!id[0]) return;
    short pcm[kMaxFrameBytes / 2];
    if (g_relayOn) Relay_PopFrame(id, pcm, bytes, channels);
    else FillSpeakerAudio(pcm, bytes, channels);
    OnReceivingFn onReceiving =
        (OnReceivingFn)g_gmeproxy_real[GMEPROXY_COUNT + wrap * GMEPROXY_DELEGATE_SLOTS + 3];
    int r = onReceiving((void*)self, id, pcm, bytes, rate);
    if (logNow)
        GmeProxy_Logf(kLogDebug, "# [override] speaker slot3 Delegate%d goid=%llu openid=%s ret=%d %s rms=%d bytes=%d\r\n",
                      wrap, (unsigned long long)goid, id, r,
                      g_relayOn ? "relay" : g_cfg.loopback ? "loopback" : "tone", Rms(pcm, bytes / 2), bytes);
}

void Ov_Before(GmeCall* c) {
    if (!g_any) return;
    int i = (int)c->idx;
    if (i < GMEPROXY_COUNT) {
        if (i == g_idxSetRecvOpenId && SpeakersOn()) RecordBinding(c->gpr[0], c->gpr[1]);
        if (g_relayOn) {
            if (i == g_idxSetAuthKey) {
                // The Director's token: hex, NUL-padded. Memory only, never logged.
                char tok[600];
                CopyArgString(c->gpr[0], tok, sizeof tok);
                Relay_SetToken(tok);
                SecureZeroMemory(tok, sizeof tok);
            }
            if (i == g_idxSetSelfPosition)
                Relay_SetPosition((int)c->gpr[0], (int)c->gpr[1], (int)c->gpr[2]);
            if (i == g_idxSetRecvRange) Relay_SetRecvRange((int)c->gpr[0]);
            if (i == g_idxSetTeamMode) Relay_SetTeam((int)c->gpr[0], INT_MIN);
            if (i == g_idxSetTeamID) Relay_SetTeam(INT_MIN, (int)c->gpr[0]);
        }
        if (i == g_idxSendStream) {
            LONG refs = (c->gpr[0] & 0xffffffff) ? InterlockedIncrement(&g_sendRefs)
                                                 : InterlockedDecrement(&g_sendRefs);
            if (refs < 0) InterlockedExchange(&g_sendRefs, refs = 0);
            GmeProxy_Logf(kLogInfo, "# [override] push-to-talk %s (send refs %ld)\r\n", refs > 0 ? "on" : "off", refs);
        }
        if (!g_cfg.fakeJoin) return;
        if (i == g_idxSelectMic && g_cfg.micCapture) {
            char dev[256];
            CopyArgString(c->gpr[0], dev, sizeof dev);
            Mic_Start(dev);
        }
        if (i == g_idxSetAppID || i == g_idxSetUserID || i == g_idxSetRoomID) {
            char v[160];
            CopyArgString(c->gpr[0], v, sizeof v);
            AcquireSRWLockExclusive(&g_joinLock);
            if (i == g_idxSetAppID) strncpy_s(g_appid, v, _TRUNCATE);
            if (i == g_idxSetUserID) strncpy_s(g_user, v, _TRUNCATE);
            if (i == g_idxSetRoomID) {
                // Every SetRoomID is a (re)join attempt, including retries for the same room.
                strncpy_s(g_room, v, _TRUNCATE);
                g_join = kRoomSet;
            }
            ReleaseSRWLockExclusive(&g_joinLock);
            if (g_relayOn && i == g_idxSetUserID) Relay_SetUser(v);
            if (g_relayOn && i == g_idxSetRoomID) Relay_SetRoom(v);
        }
        return;
    }
    int wrap, slot;
    MethodOf(c, &wrap, &slot);
    if (wrap == g_sendWrap && slot == 6) {
        // Level before the call, compared with the level after it to see who fills the buffer.
        t_sendRmsBefore = -1;
        uint64_t buf = c->gpr[1], info = c->gpr[2];
        if (GmeProxy_ReadableRange(info, 4)) {
            int bytes = *(const int*)info;
            if (bytes > 0 && bytes <= kMaxFrameBytes && GmeProxy_ReadableRange(buf, (size_t)bytes))
                t_sendRmsBefore = Rms((const short*)buf, bytes / 2);
        }
        return;
    }
    if (SpeakersOn()) {
        if (slot == 4 && wrap >= 0 && wrap < GMEPROXY_DELEGATE_MAX && g_isRecv[wrap])
            FeedBoundSpeaker(c, wrap);
        return;
    }
    // Receive delegate slot4(buf, bytes, rate, channels): inject before the original reads it,
    // or with speaker_tone, deliver the audio through slot3 as a remote speaker first.
    if (wrap != g_recvWrap || slot != 4 || !(g_cfg.tone || g_cfg.loopback || g_cfg.speakerTone))
        return;
    uint64_t buf = c->gpr[1];
    int bytes = (int)c->gpr[2], rate = (int)c->gpr[3];
    int channels = (int)(c->stackArgs[0] & 0xffffffff);
    if (bytes <= 0 || bytes > kMaxFrameBytes || channels < 1 || channels > 8) return;
    if (!g_cfg.speakerTone && !GmeProxy_Writable(buf, (size_t)bytes)) return;
    short* s = g_cfg.speakerTone ? g_speakerFrame : (short*)buf;
    int samples = bytes / 2;
    if (g_cfg.speakerTone) memset(s, 0, (size_t)bytes);
    if (g_cfg.loopback) {
        AcquireSRWLockShared(&g_ringLock);
        long long r = g_ringWritten - kDelayFrames;
        if (r >= 0) {
            int slotR = (int)(r % kRingFrames);
            int n = g_ringLen[slotR] < bytes ? g_ringLen[slotR] : bytes;
            memcpy(s, g_ring[slotR], (size_t)n);
        }
        ReleaseSRWLockShared(&g_ringLock);
    } else {
        FillTone(s, samples / channels, channels);
    }
    if (g_cfg.speakerTone) {
        // The receive object's own per-speaker entry point. this = the original object
        // (the proxy already swapped it in), so this is the call gmesdk makes for remote voice.
        OnReceivingFn onReceiving =
            (OnReceivingFn)g_gmeproxy_real[GMEPROXY_COUNT + g_recvWrap * GMEPROXY_DELEGATE_SLOTS + 3];
        int r = onReceiving((void*)c->gpr[0], g_cfg.fakeOpenId, s, bytes, rate);
        ULONGLONG now = GetTickCount64();
        if (now - g_lastSpeakerMs >= 1000) {
            g_lastSpeakerMs = now;
            GmeProxy_Logf(kLogDebug, "# [override] speaker slot3 openid=%s ret=%d %s rms=%d bytes=%d rate=%d\r\n",
                          g_cfg.fakeOpenId, r, g_cfg.loopback ? "loopback" : "tone", Rms(s, samples),
                          bytes, rate);
        }
        return;  // slot4 then runs unchanged and sees the "speaker data" flag
    }
    memcpy(g_injected, s, bytes < (int)sizeof g_injected ? (size_t)bytes : sizeof g_injected);
    ULONGLONG now = GetTickCount64();
    if (now - g_lastRecvRmsMs >= 1000) {
        g_lastRecvRmsMs = now;
        GmeProxy_Logf(kLogDebug, "# [override] recv slot4 injected %s rms=%d bytes=%d ch=%d\r\n",
                      g_cfg.loopback ? "loopback" : "tone", Rms(s, samples), bytes, channels);
    }
}

// True the first time (id, category) is seen in a minute.
static bool LogOncePerMinute(const char* id, int category) {
    static struct { char id[16]; int cat; ULONGLONG at; } s_seen[128];
    ULONGLONG now = GetTickCount64();
    int slot = -1, oldest = 0;
    for (int k = 0; k < 128; k++) {
        if (s_seen[k].cat == category && !strcmp(s_seen[k].id, id)) slot = k;
        if (s_seen[k].at < s_seen[oldest].at) oldest = k;
    }
    if (slot >= 0 && now - s_seen[slot].at < 60000) return false;
    if (slot < 0) slot = oldest;
    strncpy_s(s_seen[slot].id, id, _TRUNCATE);
    s_seen[slot].cat = category;
    s_seen[slot].at = now;
    return true;
}

static void RewriteMessage(GmeCall* c) {
    uint64_t stampP = c->gpr[0], catP = c->gpr[1], pairP = c->gpr[2], msgP = c->gpr[3];
    int len = (int)(c->stackArgs[0] & 0xffffffff);
    if (!GmeProxy_Writable(catP, 4) || !GmeProxy_Writable(pairP, 8)) return;
    int* catOut = (int*)catP;
    int* pair = (int*)pairP;
    bool msgOk = len > 0 && len <= 4096 && GmeProxy_Writable(msgP, (size_t)len);
    int code = pair[0], cat = pair[1];
    bool realRoomOrError = (cat == kCatRoom || cat == kCatError) && (*catOut != 0 || code != 0);

    AcquireSRWLockExclusive(&g_joinLock);
    JoinState st = g_join;
    if (st == kIdle) {
        ReleaseSRWLockExclusive(&g_joinLock);
        return;  // no join seen yet: leave everything as Funcom's SDK reported it
    }
    char note[96] = "";
    if (realRoomOrError) {
        // Undo the real message: these are the fields the game zeroes before each poll.
        *catOut = 0;
        pair[0] = pair[1] = 0;
        if (msgOk) ((char*)msgP)[0] = 0;
        c->retRax = 1;
        _snprintf_s(note, sizeof note, _TRUNCATE, "neutralized real code=%d category=%d", code, cat);
    }
    const char* injected = NULL;
    if (st == kRoomSet || st == kEntering) {
        bool entering = st == kRoomSet;
        *catOut = kCatRoom;
        pair[0] = entering ? kCodeEntering : g_cfg.enteredCode;
        pair[1] = kCatRoom;
        if (msgOk)
            _snprintf_s((char*)msgP, (size_t)len, _TRUNCATE, "room %s: appid=%s,openid=%s,roomID=%s",
                        entering ? "entering" : "entered", g_appid, g_user, g_room);
        if (GmeProxy_Writable(stampP, 4)) *(int*)stampP = (int)time(NULL);
        c->retRax = 0;
        g_join = entering ? kEntering : kEntered;
        injected = entering ? "injected entering" : "injected entered";
    }
    char announce[48] = "", talked[16] = "";
    // The ids to announce: fake_speakers, or the relay's in-range speakers. A relay speaker who
    // leaves gets a 103, which makes the game drop its speaker record.
    static char s_ids[kMaxSpeakers][16], s_leaving[kRelayMaxPeers][16];
    static int s_idCount, s_leavingCount;
    static uint32_t s_peersVersion = 0xffffffff;
    if (g_relayOn) {
        char ids[kRelayMaxPeers][kRelayIdLen];
        uint32_t ver;
        int n = Relay_GetPeers(ids, &ver);
        if (ver != s_peersVersion) {
            for (int a = 0; a < s_idCount; a++) {
                bool still = false;
                for (int b = 0; b < n; b++) still |= !strcmp(s_ids[a], ids[b]);
                if (!still && s_leavingCount < kRelayMaxPeers) strncpy_s(s_leaving[s_leavingCount++], s_ids[a], _TRUNCATE);
            }
            memcpy(s_ids, ids, sizeof ids);
            s_idCount = n;
            s_peersVersion = ver;
            if (g_nextSpeaker >= n) g_nextSpeaker = 0;
        }
    } else if (s_idCount != g_cfg.speakerCount) {
        memcpy(s_ids, g_cfg.speakers, sizeof g_cfg.speakers);
        s_idCount = g_cfg.speakerCount;
    }
    if (st == kEntered && (s_idCount > 0 || s_leavingCount > 0) && msgOk && *catOut == 0 && pair[0] == 0 &&
        pair[1] == 0) {
        // One speaker per idle poll, spread so each id comes round every interval.
        ULONGLONG now = GetTickCount64();
        ULONGLONG gap = (ULONGLONG)g_cfg.speakerIntervalMs / (ULONGLONG)(s_idCount > 0 ? s_idCount : 1);
        if (s_leavingCount > 0) {
            const char* id = s_leaving[--s_leavingCount];
            *catOut = kCatTalk;
            pair[0] = g_cfg.speakerCode;
            pair[1] = kCatTalk;
            strncpy_s((char*)msgP, (size_t)len, id, _TRUNCATE);
            if (GmeProxy_Writable(stampP, 4)) *(int*)stampP = (int)time(NULL);
            c->retRax = 0;
            strncpy_s(talked, id, _TRUNCATE);
        } else if (g_pendingTalk[0]) {
            // The 103 for the id announced on the previous idle poll.
            *catOut = kCatTalk;
            pair[0] = g_cfg.speakerCode;
            pair[1] = kCatTalk;
            strncpy_s((char*)msgP, (size_t)len, g_pendingTalk, _TRUNCATE);
            if (GmeProxy_Writable(stampP, 4)) *(int*)stampP = (int)time(NULL);
            c->retRax = 0;
            strncpy_s(talked, g_pendingTalk, _TRUNCATE);
            g_pendingTalk[0] = 0;
        } else if (s_idCount > 0 && now - g_lastAnnounceMs >= gap) {
            for (int tries = 0; tries < s_idCount; tries++) {
                const char* id = s_ids[g_nextSpeaker];
                g_nextSpeaker = (g_nextSpeaker + 1) % s_idCount;
                if (!strcmp(id, g_user)) continue;  // the game ignores its own id anyway
                g_lastAnnounceMs = now;
                *catOut = kCatSpeaker;
                pair[0] = g_cfg.speakerCode;
                pair[1] = kCatSpeaker;
                strncpy_s((char*)msgP, (size_t)len, id, _TRUNCATE);
                if (GmeProxy_Writable(stampP, 4)) *(int*)stampP = (int)time(NULL);
                c->retRax = 0;
                strncpy_s(announce, id, _TRUNCATE);
                if (g_cfg.speakerTalk) strncpy_s(g_pendingTalk, id, _TRUNCATE);
                break;
            }
        }
    }
    ReleaseSRWLockExclusive(&g_joinLock);
    // Logged at most once per id per minute: the poll runs every frame.
    if (announce[0] && LogOncePerMinute(announce, kCatSpeaker))
        GmeProxy_Logf(kLogDebug, "# [override] GetMessage announced speaker %s (category %d, code %d)\r\n", announce,
                      kCatSpeaker, g_cfg.speakerCode);
    if (talked[0] && LogOncePerMinute(talked, kCatTalk))
        GmeProxy_Logf(kLogDebug, "# [override] GetMessage talk %s (category %d, code %d)\r\n", talked, kCatTalk,
                      g_cfg.speakerCode);
    if (note[0] || injected)
        GmeProxy_Logf(kLogDebug, "# [override] GetMessage %s%s%s\r\n", note, note[0] && injected ? ", " : "",
                      injected ? injected : "");
}

void Ov_After(GmeCall* c) {
    if (!g_any) return;
    int i = (int)c->idx;
    if (i < GMEPROXY_COUNT) {
        if (g_cfg.speakerTone && i == g_idxGetRecvOpenId) {
            // GetReceiveOpenIDWithGameObjectID(goid, buf, len): bind every receive source to
            // the fake speaker, so slot3's strcmp(openID, target) matches.
            uint64_t outP = c->gpr[1];
            int len = (int)(c->gpr[2] & 0xffffffff);
            if (len > 0 && len <= 4096 && GmeProxy_Writable(outP, (size_t)len))
                strncpy_s((char*)outP, (size_t)len, g_cfg.fakeOpenId, _TRUNCATE);
        }
        if (!g_cfg.fakeJoin) return;
        if (i == g_idxGetMessage) RewriteMessage(c);
        if (i == g_idxSendLevel) c->retRax = (uint64_t)(unsigned)g_sendLevel;
        if (i == g_idxRecvLevel && SpeakersOn()) {
            char id[16];
            CopyArgString(c->gpr[0], id, sizeof id);
            if (IsFakeSpeaker(id)) c->retRax = (uint64_t)(unsigned)(g_relayOn ? Relay_Level(id) : g_recvLevel);
        }
        if (i == g_idxGetRoomState) {
            AcquireSRWLockShared(&g_joinLock);
            bool entered = g_join == kEntered;
            ReleaseSRWLockShared(&g_joinLock);
            if (entered) c->retRax = (uint64_t)(unsigned)g_cfg.roomState;
        }
        return;
    }
    int wrap, slot;
    MethodOf(c, &wrap, &slot);
    if (wrap == g_recvWrap && slot == 4 && !g_reportedDirection && (g_cfg.tone || g_cfg.loopback)) {
        uint64_t buf = c->gpr[1];
        if (GmeProxy_ReadableRange(buf, sizeof g_injected)) {
            bool kept = !memcmp((const void*)buf, g_injected, sizeof g_injected);
            bool nonzero = false;
            for (size_t b = 0; b < sizeof g_injected; b++) nonzero |= g_injected[b] != 0;
            if (nonzero) {
                g_reportedDirection = true;
                GmeProxy_Logf(kLogDebug, "# [override] recv slot4: injected buffer %s after the call\r\n",
                              kept ? "kept" : "OVERWRITTEN (callee writes this buffer)");
            }
        }
    }
    // Send delegate slot6(buf, frameInfo*, format*): the frame bytes are frameInfo's first int.
    if (wrap == g_sendWrap && slot == 6) {
        uint64_t buf = c->gpr[1], info = c->gpr[2];
        if (!GmeProxy_ReadableRange(info, 4)) return;
        int bytes = *(const int*)info;
        if (bytes <= 0 || bytes > kMaxFrameBytes || !GmeProxy_ReadableRange(buf, (size_t)bytes)) return;
        // With the shim's own capture running, the frame is the real mic (upmixed to the send
        // format), not the Wwise mix in buf, which also carries game music and NPC voices.
        static short micStereo[kMaxFrameBytes / 2];
        if (g_cfg.fakeJoin && Mic_GetState() == kMicRunning && bytes == kMicFrameSamples * 4) {
            short mono[kMicFrameSamples];
            if (!Mic_Pop(mono)) memset(mono, 0, sizeof mono);
            for (int k = 0; k < kMicFrameSamples; k++) micStereo[2 * k] = micStereo[2 * k + 1] = mono[k];
            buf = (uint64_t)micStereo;
        }
        bool gateOpen = true;
        if (g_cfg.fakeJoin) {
            // Adaptive gate: speech is at least 6 dB over the tracked noise floor and above
            // level_gate_db. The floor drops at once to a quieter frame and rises with a ~4 s
            // time constant; all-zero frames (V released) don't move it.
            int rms = Rms((const short*)buf, bytes / 2);
            if (rms > 0) {
                if (g_noiseFloor <= 0 || rms < g_noiseFloor) g_noiseFloor = rms;
                else g_noiseFloor += (rms - g_noiseFloor) * 0.005;
            }
            double gateAbs = 32767.0 * pow(10.0, g_cfg.levelGateDb / 20.0);
            bool speech = g_sendRefs > 0 && rms > 0 && rms >= gateAbs && rms >= 2.0 * g_noiseFloor;
            HoldLevel(&g_sendLevel, speech ? LevelOf(rms) : 0);
            // AGC, as GME's own capture path does: on speech frames, steer the gain toward
            // agc_target_rms (falling fast, rising slowly), capped at agc_max_gain.
            if (g_cfg.agc && speech) {
                double desired = (double)g_cfg.agcTargetRms / rms;
                if (desired < 1.0) desired = 1.0;
                if (desired > g_cfg.agcMaxGain) desired = g_cfg.agcMaxGain;
                g_agcGain += (desired - g_agcGain) * (desired < g_agcGain ? 0.3 : 0.05);
            }
            if (speech) g_speechHang = kHangFrames;
            else if (g_speechHang > 0) g_speechHang--;
            gateOpen = !g_cfg.recvGate || g_speechHang > 0;
            if (g_cfg.replay)
                HoldLevel(&g_recvLevel, LevelOf(ReplayTick((const short*)buf, bytes,
                                                           g_cfg.agc ? g_agcGain : 1.0, gateOpen)));
        }
        if (g_relayOn && gateOpen && g_sendRefs > 0) {
            // Only the shim's own mic capture goes to the relay: without it, buf is the Wwise mix
            // with game music and NPC voices, which must never be broadcast.
            if (g_cfg.relayTestMix && buf != (uint64_t)micStereo) {
                Relay_SendFrame((const short*)buf, bytes, 2);  // tests only: the fake SDK's "mic"
            } else if (buf != (uint64_t)micStereo) {
                static bool s_warned;
                if (!s_warned) {
                    s_warned = true;
                    GmeProxy_Logf(kLogWarn, "# [relay] not sending: the mic capture isn't running (state %d)\r\n",
                                  (int)Mic_GetState());
                }
            } else {
                // micStereo is 48 kHz stereo; apply the AGC gain like the loopback path does.
                static short scaled[kMaxFrameBytes / 2];
                double gain = g_cfg.agc ? g_agcGain : 1.0;
                for (int k = 0; k < bytes / 2; k++) {
                    double v = micStereo[k] * gain;
                    scaled[k] = (short)(v > 32767 ? 32767 : v < -32768 ? -32768 : v);
                }
                Relay_SendFrame(scaled, bytes, 2);
            }
        }
        if (g_cfg.loopback) {
            AcquireSRWLockExclusive(&g_ringLock);
            int w = (int)(g_ringWritten % kRingFrames);
            const short* in = (const short*)buf;
            short* out = (short*)g_ring[w];
            double gain = g_cfg.agc ? g_agcGain : 1.0;
            for (int k = 0; k < bytes / 2; k++) {
                double v = in[k] * gain;
                out[k] = (short)(v > 32767 ? 32767 : v < -32768 ? -32768 : v);
            }
            g_ringLen[w] = bytes;
            g_ringOpen[w] = gateOpen;
            g_ringWritten++;
            // The fake speakers' receive level: the frame they are about to be fed.
            long long r = g_ringWritten - kDelayFrames;
            int delayedRms = r >= 0 && g_ringOpen[r % kRingFrames]
                                 ? Rms((const short*)g_ring[r % kRingFrames], g_ringLen[r % kRingFrames] / 2)
                                 : 0;
            ReleaseSRWLockExclusive(&g_ringLock);
            HoldLevel(&g_recvLevel, LevelOf(delayedRms * g_cfg.loopbackGainPct / 100));
        }
        ULONGLONG now = GetTickCount64();
        if (now - g_lastSendRmsMs >= 1000) {
            g_lastSendRmsMs = now;
            GmeProxy_Logf(kLogDebug, "# [override] send slot6 rms before=%d after=%d bytes=%d\r\n",
                          t_sendRmsBefore, Rms((const short*)buf, bytes / 2), bytes);
        }
    }
}
