// Proxy smoke test.
//   smoke.exe fake <dir>  : <dir> holds the proxy as gmesdk.dll and fake_real.dll as
//                           gmesdk_real.dll. Checks forwarding, delegate wrapping,
//                           out-params, change-based logging, redaction and the log.
//   smoke.exe real <dir>  : <dir> holds the proxy and a copy of the game's gmesdk.dll as
//                           gmesdk_real.dll. Only checks that the real DLL loads and that
//                           every export resolves; it calls nothing in the real DLL.
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#include <string>

#include "fake_delegate.h"
#include "version.h"

#pragma comment(lib, "ws2_32.lib")

static int g_failures;
#define CHECK(cond)                                                     \
    do {                                                                \
        if (!(cond)) {                                                  \
            printf("FAIL line %d: %s\n", __LINE__, #cond);              \
            g_failures++;                                               \
        }                                                               \
    } while (0)

static std::string ReadLogs(const std::string& dir) {
    std::string all;
    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA((dir + "\\gmeproxy-*.log").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return all;
    do {
        // The proxy still holds the log open for writing, so share write access.
        HANDLE f = CreateFileA((dir + "\\" + fd.cFileName).c_str(), GENERIC_READ,
                               FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        if (f != INVALID_HANDLE_VALUE) {
            char buf[4096];
            DWORD n;
            while (ReadFile(f, buf, sizeof buf, &n, NULL) && n > 0) all.append(buf, n);
            CloseHandle(f);
        }
    } while (FindNextFileA(h, &fd));
    FindClose(h);
    return all;
}

static size_t CountOf(const std::string& hay, const std::string& needle) {
    size_t n = 0;
    for (size_t p = hay.find(needle); p != std::string::npos; p = hay.find(needle, p + 1)) n++;
    return n;
}

// Delegate whose results depend on a member, so a wrong `this` would show up.
class Delegate : public IFakeDelegate {
public:
    int base = 1000;
    int OnA(int v) override { return base + v; }
    int OnB(const char* s, int n) override { return base + (int)strlen(s) * 10 + n; }
    int OnC(long long a, long long b, long long c, long long d, long long e, long long f) override {
        return (int)(base + a + 2 * b + 3 * c + 4 * d + 5 * e + 6 * f);
    }
};

template <typename T>
static T Get(HMODULE m, const char* name) {
    FARPROC p = GetProcAddress(m, name);
    if (!p) {
        printf("FAIL: export %s not found on proxy\n", name);
        g_failures++;
    }
    return (T)p;
}

static int RunFake(HMODULE m, const std::string& logDir) {
    int pos[3] = {100000, -2000, 30};
    float fwd[3] = {1.5f, 0, 0}, right[3] = {0, 2.5f, 0}, up[3] = {0, 0, 3.0f};
    auto setPos = Get<int (*)(int*, float*, float*, float*)>(m, "GMESDK_SetSelfPosition");
    if (setPos) CHECK(setPos(pos, fwd, right, up) == 100000 - 2000 + 30 + 7);

    auto route = Get<long long (*)(int, const char*, int, int, const char*, long long, double,
                                   int, int, int, int, int, int)>(m, "GMESDK_SetServerAudioRoute");
    if (route) {
        long long expect = 1 + 2 * 2 + 3 * 3 + 4000000000LL * 5 + 6 * 7 + 8 * 11 + 9 * 13 +
                           10 * 17 + 11 * 19 + 12 * 23 + 13 * 29 + 7 * 31 + 7 * 37;
        CHECK(route(1, "route-b", 2, 3, "route-e", 4000000000LL, 6.9, 8, 9, 10, 11, 12, 13) ==
              expect);
    }

    auto gain = Get<float (*)(float, double, float, int)>(m, "GMESDK_SetAudioCaptureDeviceGain");
    if (gain) CHECK(fabsf(gain(2.0f, 1.25, 0.5f, 4) - 7.0f) < 1e-6f);

    auto ver = Get<const char* (*)()>(m, "GMESDK_GetSDKVersion");
    if (ver) CHECK(strcmp(ver(), "fake-1.0") == 0);

    static const char kSecret[] = "TOPSECRET-TOKEN-1234";
    auto auth = Get<int (*)(const char*, int)>(m, "GMESDK_SetAuthKey");
    if (auth) CHECK(auth(kSecret, (int)sizeof kSecret - 1) == (int)sizeof kSecret - 1);

    auto wlog = Get<int (*)(int, const char*, ...)>(m, "GMESDK_WriteLog");
    if (wlog) CHECK(wlog(3, "%d-%s-%.1f-%lld", 7, "xy", 2.5, 123456789012LL) == 3000 + 21);
    // TencentGME's shape: WriteLog(level, tag, file, line, func, message).
    if (wlog) {
        wlog(1, "GMEReceive", "x.cpp", 94, "TencentGMEReceiveAudio::Init", "Receive Init gameobjectid[1001]");
        for (int i = 0; i < 100; i++)
            wlog(3, "GMEReceive", "x.cpp", 189, "TencentGMEReceiveAudio::OnReceiving",
                 "openID = 99999, targetOpenID = 99999");
        wlog(1, "GMESession", "x.cpp", 70, "TencentGMESessionParams::SetParamsBlock",
             "Session Set parameter(authKey) = SECRETVALUE123");
    }

    // Delegate wrapping: calls from the fake reach our object with the right `this`.
    Delegate d;
    auto reg = Get<int (*)(IFakeDelegate*)>(m, "GMESDK_RegisterAudioDelegate");
    auto unreg = Get<int (*)(IFakeDelegate*)>(m, "GMESDK_UnregisterAudioDelegate");
    auto fire = Get<int (*)()>(m, "GMESDK_PTT_GetPTTState");
    if (reg && fire && unreg) {
        CHECK(reg(&d) == 1);
        CHECK(fire() == 1005 + 1033 + 1091);
        d.base = 2000;
        CHECK(fire() == 2005 + 2033 + 2091);
        CHECK(unreg(&d) == 1);  // the fake sees the same (wrapper) pointer on both calls
    }

    // Out-params and change-based logging: 300 empty polls, then the fake's join events.
    auto setRoom = Get<int (*)(const char*)>(m, "GMESDK_SetRoomID");
    auto poll = Get<int (*)(int*, int*, int*, char*, int)>(m, "GMESDK_GetMessage");
    if (setRoom && poll) {
        int stamp = 0, cat = 0, pair[2] = {0, 0};
        char msg[1024] = {0};
        for (int i = 0; i < 300; i++) CHECK(poll(&stamp, &cat, pair, msg, 1024) == 1);
        setRoom("room-1");
        CHECK(poll(&stamp, &cat, pair, msg, 1024) == 0 && pair[0] == 1 && pair[1] == 101);
        for (int i = 0; i < 300; i++) poll(&stamp, &cat, pair, msg, 1024);
    }

    auto pause = Get<int (*)()>(m, "GMESDK_Pause");  // absent from the fake: proxy returns 0
    if (pause) CHECK(pause() == 0);

    for (int i = 0; i < 1500; i++) ver();  // identical calls: only the first 20 are logged

    std::string log = ReadLogs(logDir);
    CHECK(!log.empty());
    CHECK(log.find("# gme-voice-shim " GMESHIM_VERSION " (" GMESHIM_COMMIT ") pid=") != std::string::npos);
    CHECK(log.find("resolved 21/105") != std::string::npos);
    CHECK(log.find("# [override] no gmeshim.ini: overrides off") != std::string::npos);
    CHECK(log.find("> GMESDK_SetServerAudioRoute") != std::string::npos);
    CHECK(log.find("rdx=str\"route-b\"") != std::string::npos);
    CHECK(log.find("s5=str\"route-e\"") != std::string::npos);
    CHECK(log.find("< GMESDK_GetSDKVersion rax=str\"fake-1.0\"") != std::string::npos);
    CHECK(log.find("> GMESDK_GetSDKVersion #20 ") != std::string::npos);
    CHECK(log.find("> GMESDK_GetSDKVersion #21 ") == std::string::npos);
    // Redaction: the buffer is hidden, the length is not.
    CHECK(log.find("> GMESDK_SetAuthKey #1 rcx=ptr<redacted> rdx=20 ") != std::string::npos);
    CHECK(log.find("TOPSECRET") == std::string::npos);
    // Plugin messages: every distinct one kept, repeats within a second collapsed, credentials cut.
    CHECK(log.find("# [plugin] t=") != std::string::npos);
    CHECK(log.find("lvl=1 GMEReceive TencentGMEReceiveAudio::Init: Receive Init gameobjectid[1001]") !=
          std::string::npos);
    CHECK(CountOf(log, "# [plugin]") >= 3);
    CHECK(CountOf(log, "OnReceiving: openID = 99999, targetOpenID = 99999") == 1);
    CHECK(log.find("SetParamsBlock: Session Set parameter(authKey) = <redacted>") != std::string::npos);
    CHECK(log.find("SECRETVALUE123") == std::string::npos);  // also absent from the argument log
    // Delegates.
    CHECK(log.find("> GMESDK_RegisterAudioDelegate #1 rcx=obj(vtbl=smoke.exe+") != std::string::npos);
    CHECK(log.find("# Delegate0 wraps object vtbl=smoke.exe+") != std::string::npos);
    CHECK(log.find("> Delegate0.slot2 #1 ") != std::string::npos);
    CHECK(log.find("rdx=str\"pcm\"") != std::string::npos);
    CHECK(log.find("> Delegate0.slot3 #2 ") != std::string::npos);
    CHECK(log.find("< Delegate0.slot1 rax=2005 ") != std::string::npos);
    // Out-params: the events show up, and idle polls are not all logged.
    CHECK(log.find("out.r9=str\"room entering: appid=0,openid=0,roomID=room-1\"") != std::string::npos);
    CHECK(log.find("out.r9=str\"room exited:") != std::string::npos);
    CHECK(CountOf(log, "> GMESDK_GetMessage #") <= 30);
    return g_failures;
}

// Each log level keeps its own lines and the ones below it, and every call is forwarded and hooked
// the same at all of them. The relay is 127.0.0.1:9, where nothing answers.
static int RunLevel(HMODULE m, const std::string& logDir, const std::string& mode) {
    int level = mode == "logwarn" ? 0 : mode == "logdebug" ? 2 : mode == "logtrace" ? 3 : 1;  // else info
    int pos[3] = {100000, -2000, 30};
    float fwd[3] = {1.5f, 0, 0}, right[3] = {0, 2.5f, 0}, up[3] = {0, 0, 3.0f};
    auto setPos = Get<int (*)(int*, float*, float*, float*)>(m, "GMESDK_SetSelfPosition");
    if (setPos) CHECK(setPos(pos, fwd, right, up) == 100000 - 2000 + 30 + 7);
    auto gain = Get<float (*)(float, double, float, int)>(m, "GMESDK_SetAudioCaptureDeviceGain");
    if (gain) CHECK(fabsf(gain(2.0f, 1.25, 0.5f, 4) - 7.0f) < 1e-6f);
    static const char kSecret[] = "TOPSECRET-TOKEN-1234";
    auto auth = Get<int (*)(const char*, int)>(m, "GMESDK_SetAuthKey");
    if (auth) CHECK(auth(kSecret, (int)sizeof kSecret - 1) == (int)sizeof kSecret - 1);
    auto wlog = Get<int (*)(int, const char*, ...)>(m, "GMESDK_WriteLog");
    if (wlog) {
        CHECK(wlog(3, "%d-%s-%.1f-%lld", 7, "xy", 2.5, 123456789012LL) == 3000 + 21);
        wlog(1, "GMEReceive", "x.cpp", 94, "TencentGMEReceiveAudio::Init", "Receive Init gameobjectid[1001]");
    }
    Delegate d;
    auto reg = Get<int (*)(IFakeDelegate*)>(m, "GMESDK_RegisterAudioDelegate");
    auto unreg = Get<int (*)(IFakeDelegate*)>(m, "GMESDK_UnregisterAudioDelegate");
    auto fire = Get<int (*)()>(m, "GMESDK_PTT_GetPTTState");
    if (reg && fire && unreg) {
        CHECK(reg(&d) == 1);
        CHECK(fire() == 1005 + 1033 + 1091);
        CHECK(unreg(&d) == 1);
    }
    auto send = Get<int (*)(int)>(m, "GMESDK_RefEnableSendStream");
    if (send) {
        send(1);
        send(0);
    }
    Sleep(500);  // the relay client's first lines
    std::string log = ReadLogs(logDir);
    auto has = [&](const char* s) { return log.find(s) != std::string::npos; };
    static const char* const names[] = {"warn", "info", "debug", "trace"};
    CHECK(log.rfind("# gme-voice-shim " GMESHIM_VERSION " (" GMESHIM_COMMIT ") pid=", 0) == 0);  // the first line, always
    CHECK(has((std::string(" log_level=") + names[level] + "\r\n").c_str()));
    CHECK(has("# missing in real dll: "));  // a warning
    CHECK(has("# resolved ") == (level >= 1));
    CHECK(has("# [relay] voice shim version ") == (level >= 1));
    CHECK(has("# [override] push-to-talk on (send refs 1)") == (level >= 1));
    CHECK(has("# [override] push-to-talk off (send refs 0)") == (level >= 1));
    CHECK(has("# Delegate0 wraps object ") == (level >= 2));
    CHECK(has("# [plugin] ") == (level >= 2));
    CHECK(has("> GMESDK_SetSelfPosition #1 ") == (level >= 3));
    CHECK(has("> Delegate0.slot") == (level >= 3));
    CHECK(has(" tid=") == (level >= 3));
    CHECK(log.find("TOPSECRET") == std::string::npos);
    return g_failures;
}

// Phase 2a override objects, shaped like TencentGME's: the send object only implements
// slot6, the receive object only slot4.
class SendObj : public IFakeDelegate {
public:
    int frame = 0;
    bool mute = false;
    int noise = 0;  // nonzero: a constant hiss of that level instead of the rising "voice"
    int toneHz = 0;  // nonzero: a 6000-amplitude sine instead (survives a lossy codec)
    double phase = 0;
    int Send(short* buf, FakeFrameInfo* info, FakeFormat*) override {
        frame++;
        if (toneHz) {
            for (int i = 0; i < info->bytes / 4; i++) {
                buf[2 * i] = buf[2 * i + 1] = (short)(6000 * sin(phase));
                phase += 2 * 3.14159265358979 * toneHz / 48000;
            }
            return 1;
        }
        short v = mute ? 0 : noise ? (short)noise : (short)(frame * 100);  // "mic"
        for (int i = 0; i < info->bytes / 2; i++) buf[i] = v;
        return 1;
    }
};

class RecvObj : public IFakeDelegate {
public:
    int frame = 0;
    short history[64] = {0};  // first sample heard per frame
    short last[1920] = {0};
    // slot3 OnReceiving(openID, pcm, bytes, rate), as delivered by speaker_tone
    int speakerCalls = 0, speakerBytes = 0, speakerRate = 0;
    char speakerId[64] = {0};
    short speakerLast[1920] = {0};
    int Recv(short* buf, int bytes, int, int) override {
        memcpy(last, buf, (size_t)bytes);
        if (frame < 64) history[frame] = buf[0];
        frame++;
        return 1;
    }
    int OnC(long long openId, long long pcm, long long bytes, long long rate, long long, long long) override {
        speakerCalls++;
        strncpy_s(speakerId, (const char*)openId, _TRUNCATE);
        speakerBytes = (int)bytes;
        speakerRate = (int)rate;
        if (bytes > 0 && bytes <= (long long)sizeof speakerLast)
            memcpy(speakerLast, (const void*)pcm, (size_t)bytes);
        return 1;
    }
};

// A receive object with its Wwise game-object id at +0x38, like TencentGMEReceiveAudio.
// Fields are laid out so goid lands at +0x38 (checked at run time).
class SpeakerRecvObj : public IFakeDelegate {
public:
    int speakerCalls = 0, mixCalls = 0;  // +0x08, +0x0c
    long long firstSample = 0;            // +0x10
    char speakerId[32] = {0};             // +0x18
    unsigned long long goid = 0;          // +0x38
    int matchHz = 0;                      // relay mode: count frames carrying this tone
    int matches = 0;
    int Recv(short*, int, int, int) override {
        mixCalls++;
        return 1;
    }
    int OnC(long long openId, long long pcm, long long bytes, long long, long long, long long) override {
        speakerCalls++;
        strncpy_s(speakerId, (const char*)openId, _TRUNCATE);
        const short* s = (const short*)pcm;
        firstSample = s[0];
        if (matchHz && bytes >= 8) {
            // Channel 0 of interleaved stereo: level near the sent 4243 rms, and the zero
            // crossings of a matchHz tone (2 per cycle over 20 ms).
            int n = (int)(bytes / 4), crossings = 0;
            double acc = 0;
            for (int i = 0; i < n; i++) {
                acc += (double)s[2 * i] * s[2 * i];
                if (i && ((s[2 * i] < 0) != (s[2 * i - 2] < 0))) crossings++;
            }
            double rms = sqrt(acc / n), want = 2.0 * matchHz * n / 48000.0;
            if (rms > 2000 && rms < 7000 && crossings > want * 0.75 && crossings < want * 1.25) matches++;
        }
        return 1;
    }
};

// AGC: quiet speech (400 rms, -38 dBFS) is raised toward agc_target_rms before it is fed.
static int RunAgc(HMODULE m, const std::string& logDir) {
    auto setUser = Get<int (*)(const char*)>(m, "GMESDK_SetUserID");
    auto setRoom = Get<int (*)(const char*)>(m, "GMESDK_SetRoomID");
    auto poll = Get<int (*)(int*, int*, int*, char*, int)>(m, "GMESDK_GetMessage");
    auto reg = Get<int (*)(IFakeDelegate*)>(m, "GMESDK_RegisterAudioDelegate");
    auto pump = Get<int (*)(int)>(m, "GMESDK_Resume");
    auto bind = Get<int (*)(unsigned long long, const char*)>(
        m, "GMESDK_ReceivePlugin_SetReceiveOpenIDWithGameObjectID");
    auto sendStream = Get<int (*)(int)>(m, "GMESDK_RefEnableSendStream");
    if (!setUser || !setRoom || !poll || !reg || !pump || !bind || !sendStream) return g_failures;
    setUser("10005");
    setRoom("room-1");
    int stamp, cat, pair[2];
    char msg[1024];
    for (int i = 0; i < 4; i++) {
        stamp = cat = pair[0] = pair[1] = 0;
        msg[0] = 0;
        poll(&stamp, &cat, pair, msg, 1024);
    }
    SendObj send;
    SpeakerRecvObj other;
    other.goid = 4242;
    CHECK(reg(&send) == 1);
    CHECK(reg(&other) == 1);
    CHECK(bind(4242, "10006") == 0);
    sendStream(1);
    send.noise = 50;  // room noise below the gate sets a low noise floor
    CHECK(pump(20) == 20);
    send.noise = 400;  // quiet speech
    CHECK(pump(100) == 100);
    // The frame fed now was captured 50 speech frames in: gain 1 + 9 * (1 - 0.95^50) = 9.3,
    // so 400 * 9.3 = 3720, at loopback_gain_pct=50 about 1860.
    CHECK(other.firstSample > 1700 && other.firstSample < 2000);
    std::string log = ReadLogs(logDir);
    CHECK(log.find("agc=1 target=4000 max_gain=16") != std::string::npos);
    return g_failures;
}

// Shared set-up for the replay and mic modes: join, register a send object and a receive
// object bound to 10006 (game object 4242).
struct JoinedSession {
    SendObj send;
    SpeakerRecvObj other;
    int (*pump)(int) = nullptr;
    int (*sendStream)(int) = nullptr;
};

static bool JoinAndBind(HMODULE m, JoinedSession& js) {
    auto setUser = Get<int (*)(const char*)>(m, "GMESDK_SetUserID");
    auto setRoom = Get<int (*)(const char*)>(m, "GMESDK_SetRoomID");
    auto poll = Get<int (*)(int*, int*, int*, char*, int)>(m, "GMESDK_GetMessage");
    auto reg = Get<int (*)(IFakeDelegate*)>(m, "GMESDK_RegisterAudioDelegate");
    auto bind = Get<int (*)(unsigned long long, const char*)>(
        m, "GMESDK_ReceivePlugin_SetReceiveOpenIDWithGameObjectID");
    js.pump = Get<int (*)(int)>(m, "GMESDK_Resume");
    js.sendStream = Get<int (*)(int)>(m, "GMESDK_RefEnableSendStream");
    if (!setUser || !setRoom || !poll || !reg || !bind || !js.pump || !js.sendStream) return false;
    setUser("10005");
    setRoom("room-1");
    int stamp, cat, pair[2];
    char msg[1024];
    for (int i = 0; i < 4; i++) {
        stamp = cat = pair[0] = pair[1] = 0;
        msg[0] = 0;
        poll(&stamp, &cat, pair, msg, 1024);
    }
    js.other.goid = 4242;
    CHECK(reg(&js.send) == 1);
    CHECK(reg(&js.other) == 1);
    CHECK(bind(4242, "10006") == 0);
    return true;
}

// replay=1: record while V is held, play the take back once after release, record nothing then.
static int RunReplay(HMODULE m, const std::string&) {
    JoinedSession js;
    if (!JoinAndBind(m, js)) return g_failures;
    js.sendStream(1);
    CHECK(js.pump(30) == 30);              // frames 1..30 (100..3000 rms) recorded
    CHECK(js.other.speakerCalls == 30);
    CHECK(js.other.firstSample == 0);      // nothing plays while V is held
    js.sendStream(0);
    CHECK(js.pump(5) == 5);                // 5th tick after release plays frame 5: 500 at 50%
    CHECK(js.other.firstSample == 250);
    CHECK(js.pump(40) == 40);              // the 30-frame take has ended; the mic frames since
    CHECK(js.other.firstSample == 0);      // release (V up) were not recorded
    return g_failures;
}

// mic_capture=1: SelectMicDeviceByDevId starts the shim's own WASAPI capture. An unknown ID
// falls back to the default communications mic. Skipped on a machine with no capture device.
static int RunMic(HMODULE m, const std::string& logDir) {
    JoinedSession js;
    if (!JoinAndBind(m, js)) return g_failures;
    auto selectMic = Get<int (*)(const char*)>(m, "GMESDK_SelectMicDeviceByDevId");
    if (!selectMic) return g_failures;
    selectMic("{0.0.1.00000000}.{00000000-0000-0000-0000-000000000000}");
    js.sendStream(1);
    for (int i = 0; i < 100; i++) {  // 2 s of real time, so the capture thread delivers frames
        Sleep(20);
        js.pump(1);
    }
    std::string log = ReadLogs(logDir);
    if (log.find("[mic] default capture endpoint failed") != std::string::npos) {
        printf("SKIP: no capture device on this machine\n");
        return g_failures;
    }
    CHECK(log.find("not found") != std::string::npos);  // the bogus ID fell back to the default
    CHECK(log.find("[mic] capturing ") != std::string::npos);
    return g_failures;
}

// relay= pointing at a port where nothing answers: the failure is logged once, and after the first
// round the client retries from a new socket (new local port) so a stale router mapping can't stick.
static int RunRelayProbe(HMODULE m, const std::string& logDir) {
    auto setUser = Get<int (*)(const char*)>(m, "GMESDK_SetUserID");
    if (!setUser) return g_failures;
    setUser("10005");  // first call: runs the proxy's init, which starts the relay client
    Sleep(25000);      // pings at 0, 1, 2 s, then 12 s (logs the failure), then 22 s from a new port
    std::string log = ReadLogs(logDir);
    CHECK(CountOf(log, "[relay] no voice relay answering at 127.0.0.1:9 (UDP)") == 1);
    CHECK(CountOf(log, "[relay] retrying from a new local port each time") == 1);
    CHECK(log.find("[relay] relay answering") == std::string::npos);
    return g_failures;
}

// relay= with no mic capture: the send frames (in the game, the Wwise mix with game audio) must
// never go to the relay.
static int RunRelayNoMix(HMODULE m, const std::string& logDir) {
    JoinedSession js;
    if (!JoinAndBind(m, js)) return g_failures;
    js.sendStream(1);
    CHECK(js.pump(10) == 10);
    std::string log = ReadLogs(logDir);
    CHECK(log.find("[relay] not sending: the mic capture isn't running") != std::string::npos);
    return g_failures;
}

// One end of the relay end-to-end test (tests/relay_e2e.ps1 runs two of these against a local
// relay). Joins as `me` with `token`, talks with a `myMic` Hz test tone, binds the speaker
// the relay announces as `peer` (as the game would), and must hear the `peerMic` Hz tone from it.
static int RunRelay(HMODULE m, const std::string& logDir, const char* me, const char* peer, const char* tok,
                    int myMic, int peerMic) {
    auto setUser = Get<int (*)(const char*)>(m, "GMESDK_SetUserID");
    auto setRoom = Get<int (*)(const char*)>(m, "GMESDK_SetRoomID");
    auto setAuth = Get<int (*)(const char*, int)>(m, "GMESDK_SetAuthKey");
    auto poll = Get<int (*)(int*, int*, int*, char*, int)>(m, "GMESDK_GetMessage");
    auto reg = Get<int (*)(IFakeDelegate*)>(m, "GMESDK_RegisterAudioDelegate");
    auto pump = Get<int (*)(int)>(m, "GMESDK_Resume");
    auto bind = Get<int (*)(unsigned long long, const char*)>(m, "GMESDK_ReceivePlugin_SetReceiveOpenIDWithGameObjectID");
    auto ptt = Get<int (*)(int)>(m, "GMESDK_RefEnableSendStream");
    auto recvLevel = Get<int (*)(const char*)>(m, "GMESDK_GetAudioRecvStreamLevel");
    if (!setUser || !setRoom || !setAuth || !poll || !reg || !pump || !bind || !ptt || !recvLevel) return g_failures;

    // The Director's buffer is the hex token followed by NULs.
    char buf[1024] = {0};
    strncpy_s(buf, tok, _TRUNCATE);
    setAuth(buf, 1024);
    setUser(me);
    setRoom("bgtest_0_Survival_1");
    ptt(1);  // push-to-talk held

    // relay=auto: stand in for the game's TCP connection to the battlegroup RabbitMQ, which is
    // how the proxy finds the server (and so the relay) when no address is configured.
    char rmqPort[16] = "";
    SOCKET rmq = INVALID_SOCKET;
    if (GetEnvironmentVariableA("SMOKE_RMQ_PORT", rmqPort, sizeof rmqPort)) {
        WSADATA wsa;
        WSAStartup(MAKEWORD(2, 2), &wsa);
        rmq = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        sockaddr_in sa = {};
        sa.sin_family = AF_INET;
        sa.sin_port = htons((u_short)atoi(rmqPort));
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        CHECK(connect(rmq, (sockaddr*)&sa, sizeof sa) == 0);
    }

    SendObj send;
    send.toneHz = myMic;
    SpeakerRecvObj other;
    other.goid = 4242;
    other.matchHz = peerMic;
    CHECK(reg(&send) == 1);
    CHECK(reg(&other) == 1);

    int stamp, cat, pair[2];
    char msg[1024];
    bool bound = false, leftSeen = false, tokenCleared = false;
    int maxLevel = 0;
    ULONGLONG start = GetTickCount64();
    while (GetTickCount64() - start < 12000) {
        if (!tokenCleared && GetTickCount64() - start > 4000) {
            // The game also calls SetAuthKey with an empty buffer (seen while quitting): it must
            // not log us out of the relay.
            char empty[1024] = {0};
            setAuth(empty, 1024);
            tokenCleared = true;
        }
        stamp = cat = pair[0] = pair[1] = 0;
        msg[0] = 0;
        poll(&stamp, &cat, pair, msg, 1024);
        if (cat == 102 && !strcmp(msg, peer) && !bound) {
            bind(4242, peer);
            bound = true;
        }
        if (cat == 103 && !strcmp(msg, peer)) leftSeen = true;
        pump(1);
        int lv = recvLevel(peer);
        if (lv > maxLevel) maxLevel = lv;
        Sleep(20);
    }
    printf("%s: bound=%d matched frames=%d of %d, max level=%d\n", me, bound, other.matches, other.speakerCalls,
           maxLevel);
    CHECK(bound);
    CHECK(other.matches >= 25);
    CHECK(maxLevel > 0);
    CHECK(!leftSeen);
    CHECK(strcmp(other.speakerId, peer) == 0);
    {
        std::string earlyLog = ReadLogs(logDir);
        CHECK(earlyLog.find("[relay] ignored an empty or short voice token (0 hex digits)") != std::string::npos);
        CHECK(earlyLog.find("[relay] rejected") == std::string::npos);
    }
    std::string log = ReadLogs(logDir);
    CHECK(log.find("[relay] self-test ok") != std::string::npos);
    CHECK(log.find(std::string("[relay] joined as voice ID ") + me) != std::string::npos);
    CHECK(log.find("[relay] 1 speaker(s) in range") != std::string::npos);
    CHECK(log.find(tok) == std::string::npos);  // the token never reaches the log
    char codec[8] = "1";
    GetEnvironmentVariableA("SMOKE_RELAY_CODEC", codec, sizeof codec);
    if (codec[0] == '1') CHECK(log.find("[relay] opus ready (libopus 1.5.2") != std::string::npos);
    CHECK(log.find("[relay] relay answering at") != std::string::npos);
    if (rmq != INVALID_SOCKET) {
        CHECK(log.find("[relay] auto: game server 127.0.0.1 (RabbitMQ port " + std::string(rmqPort) + ")") !=
              std::string::npos);
        closesocket(rmq);
    }
    return g_failures;
}

static int RunSpeakers(HMODULE m, const std::string& logDir) {
    auto setUser = Get<int (*)(const char*)>(m, "GMESDK_SetUserID");
    auto setRoom = Get<int (*)(const char*)>(m, "GMESDK_SetRoomID");
    auto poll = Get<int (*)(int*, int*, int*, char*, int)>(m, "GMESDK_GetMessage");
    auto reg = Get<int (*)(IFakeDelegate*)>(m, "GMESDK_RegisterAudioDelegate");
    auto pump = Get<int (*)(int)>(m, "GMESDK_Resume");
    auto bind = Get<int (*)(unsigned long long, const char*)>(
        m, "GMESDK_ReceivePlugin_SetReceiveOpenIDWithGameObjectID");
    if (!setUser || !setRoom || !poll || !reg || !pump || !bind) return g_failures;

    SpeakerRecvObj probe;
    CHECK((char*)&probe.goid - (char*)&probe == 0x38);

    setUser("10005");
    setRoom("room-1");
    int stamp = 0, cat = 0, pair[2] = {0, 0};
    char msg[1024] = {0};
    auto Poll = [&]() {
        stamp = cat = pair[0] = pair[1] = 0;
        msg[0] = 0;
        return poll(&stamp, &cat, pair, msg, 1024);
    };
    CHECK(Poll() == 0 && pair[0] == 1);  // injected entering
    CHECK(Poll() == 0 && pair[0] == 2);  // injected entered
    // The real exit is neutralized and the idle slot announces the other speaker. 10005 is
    // our own id (SetUserID) and is skipped.
    CHECK(Poll() == 0 && cat == 102 && pair[0] == 1 && pair[1] == 102 && stamp != 0);
    CHECK(strcmp(msg, "10006") == 0);
    // speaker_talk: the next idle poll carries the 103 for the same id.
    CHECK(Poll() == 0 && cat == 103 && pair[0] == 1 && pair[1] == 103 && strcmp(msg, "10006") == 0);
    CHECK(Poll() == 1 && cat == 0);  // within the 50 ms gap: nothing
    Sleep(80);
    CHECK(Poll() == 0 && cat == 102 && strcmp(msg, "10006") == 0);
    CHECK(Poll() == 0 && cat == 103 && strcmp(msg, "10006") == 0);

    SendObj send;
    SpeakerRecvObj other, idle;
    other.goid = 4242;
    idle.goid = 1001;
    CHECK(reg(&send) == 1);
    CHECK(reg(&idle) == 1);
    CHECK(reg(&other) == 1);
    CHECK(bind(4242, "10006") == 0);
    // Push-to-talk: the game's send source turns the send stream on while V is held.
    auto sendStream = Get<int (*)(int)>(m, "GMESDK_RefEnableSendStream");
    CHECK(sendStream != NULL);
    if (sendStream) sendStream(1);
    auto sendLevel = Get<int (*)()>(m, "GMESDK_GetAudioSendStreamLevel");
    CHECK(sendLevel != NULL);
    // Frame 1 is 100 rms (-50 dBFS), below the -36 dBFS gate: reported as silence.
    CHECK(pump(1) == 1);
    CHECK(sendLevel && sendLevel() == 0);
    CHECK(pump(59) == 59);
    // Only the bound object hears the speaker, every frame, with our mic 50 frames late.
    CHECK(other.speakerCalls == 60 && idle.speakerCalls == 0);
    CHECK(strcmp(other.speakerId, "10006") == 0);
    CHECK(other.firstSample == 550);  // 1100 at loopback_gain_pct=50
    CHECK(other.mixCalls == 60 && idle.mixCalls == 60);
    // The last mic frame is 6000 (-14.7 dBFS): the level the talk indicator reads is 75.
    CHECK(sendLevel && sendLevel() == 75);
    // The fake speaker's receive level is that of the frame it is fed (1100 rms, level 50);
    // our own id and unknown ids get the real SDK's answer.
    auto recvLevel = Get<int (*)(const char*)>(m, "GMESDK_GetAudioRecvStreamLevel");
    CHECK(recvLevel && recvLevel("10006") == 40);  // level of 550 rms
    CHECK(recvLevel && recvLevel("10005") == 0);
    CHECK(recvLevel && recvLevel("99999") == 0);
    CHECK(bind(4242, "") == 0);  // unbind
    CHECK(pump(5) == 5);
    CHECK(other.speakerCalls == 60);
    // Peak hold: frame 65 is 6500 (level 76); silence then falls 3 per frame, to 0.
    CHECK(sendLevel && sendLevel() == 76);
    send.mute = true;
    CHECK(pump(1) == 1);
    CHECK(sendLevel && sendLevel() == 73);
    CHECK(pump(30) == 30);
    CHECK(sendLevel && sendLevel() == 0);
    // Recv gate: a steady hiss (150 rms, under twice the noise floor it sets) is fed as
    // silence and reported as level 0, so no always-on talking icon or static.
    CHECK(bind(4242, "10006") == 0);
    send.mute = false;
    send.noise = 150;
    int callsBefore = other.speakerCalls;
    CHECK(pump(80) == 80);
    CHECK(other.speakerCalls == callsBefore + 80);
    CHECK(other.firstSample == 0);
    CHECK(recvLevel && recvLevel("10006") == 0);
    // Speech after the hiss opens the gate again, 50 frames later on the receive side.
    send.noise = 0;
    CHECK(pump(60) == 60);
    CHECK(other.firstSample != 0);
    CHECK(recvLevel && recvLevel("10006") > 0);
    // V released: the mic is still captured, but nothing counts as speech, so nothing loops
    // back once the frames already in the 1 s delay have played out.
    if (sendStream) sendStream(0);
    // 50 delayed + 10 hangover frames still play, then the held level (~85) falls 3 per frame.
    CHECK(pump(120) == 120);
    CHECK(other.firstSample == 0);
    CHECK(recvLevel && recvLevel("10006") == 0);
    CHECK(sendLevel && sendLevel() == 0);

    std::string log = ReadLogs(logDir);
    CHECK(log.find("fake_speakers 10005..10006 (2 ids) every 100 ms, code=1 talk=1 recv_gate=1 loopback_gain_pct=50 agc=0 target=4000 max_gain=16") != std::string::npos);
    CHECK(log.find("GetMessage announced speaker 10006 (category 102, code 1)") != std::string::npos);
    CHECK(CountOf(log, "GetMessage announced speaker 10006") == 1);  // once a minute
    CHECK(log.find("announced speaker 10005") == std::string::npos);
    CHECK(log.find("push-to-talk on (send refs 1)") != std::string::npos);
    CHECK(log.find("push-to-talk off (send refs 0)") != std::string::npos);
    CHECK(CountOf(log, "GetMessage talk 10006 (category 103, code 1)") == 1);
    CHECK(log.find("speaker bound goid=4242 openid=10006 (1 bound)") != std::string::npos);
    CHECK(log.find("speaker unbound goid=4242 openid=- (0 bound)") != std::string::npos);
    CHECK(log.find("goid=4242 openid=10006 ret=1 loopback rms=") != std::string::npos);
    CHECK(log.find("recv slot4 injected") == std::string::npos);
    return g_failures;
}

// Peak and zero crossings of channel 0 of a 960-frame stereo buffer; checks both channels match.
static void CheckTone(const short* s) {
    int peak = 0, crossings = 0;
    for (int i = 0; i < 960; i++) {
        int v = s[2 * i];
        if (v < 0) v = -v;
        if (v > peak) peak = v;
        if (i && ((s[2 * i] < 0) != (s[2 * i - 2] < 0))) crossings++;
        CHECK(s[2 * i] == s[2 * i + 1]);
    }
    CHECK(peak > 3000 && peak <= 3277);       // -20 dBFS
    CHECK(crossings >= 15 && crossings <= 20);  // 440 Hz over 20 ms is 17.6
}

static int RunOverride(HMODULE m, const std::string& logDir, const std::string& mode) {
    bool loopback = mode == "loopback", speaker = mode == "speaker";
    auto setApp = Get<int (*)(const char*)>(m, "GMESDK_SetAppID");
    auto setUser = Get<int (*)(const char*)>(m, "GMESDK_SetUserID");
    auto setRoom = Get<int (*)(const char*)>(m, "GMESDK_SetRoomID");
    auto poll = Get<int (*)(int*, int*, int*, char*, int)>(m, "GMESDK_GetMessage");
    auto roomState = Get<int (*)()>(m, "GMESDK_GetRoomState");
    auto reg = Get<int (*)(IFakeDelegate*)>(m, "GMESDK_RegisterAudioDelegate");
    auto pump = Get<int (*)(int)>(m, "GMESDK_Resume");
    if (!setApp || !setUser || !setRoom || !poll || !roomState || !reg || !pump) return g_failures;

    // Fake join: the first two polls after SetRoomID deliver our "entering" and "entered";
    // every real room/error message is neutralized. Like the game, zero the fields first.
    setApp("1400353383");
    setUser("10005");
    setRoom("room-1");
    int stamp = 0, cat = 0, pair[2] = {0, 0};
    char msg[1024] = {0};
    auto Poll = [&]() {
        stamp = cat = pair[0] = pair[1] = 0;
        msg[0] = 0;
        return poll(&stamp, &cat, pair, msg, 1024);
    };
    CHECK(Poll() == 0 && cat == 101 && pair[0] == 1 && pair[1] == 101 && stamp != 0);
    CHECK(strcmp(msg, "room entering: appid=1400353383,openid=10005,roomID=room-1") == 0);
    CHECK(Poll() == 0 && cat == 101 && pair[0] == 2 && pair[1] == 101);
    CHECK(strcmp(msg, "room entered: appid=1400353383,openid=10005,roomID=room-1") == 0);
    CHECK(Poll() == 1 && cat == 0 && pair[0] == 0 && pair[1] == 0 && msg[0] == 0);  // real exit
    CHECK(Poll() == 1 && cat == 0 && pair[1] == 0);  // nothing queued
    CHECK(roomState() == 2);
    // A retry for the same room re-injects (the game resends SetRoomID after its own reset).
    setRoom("room-1");
    CHECK(Poll() == 0 && pair[0] == 1);
    CHECK(Poll() == 0 && pair[0] == 2);
    CHECK(Poll() == 1 && pair[1] == 0);

    SendObj send;
    RecvObj recv;
    CHECK(reg(&send) == 1);
    CHECK(reg(&recv) == 1);
    // Loopback needs more than its 50-frame delay. The tone is on for the first 50 frames.
    int frames = loopback ? 60 : 10;
    CHECK(pump(frames) == frames);

    if (loopback) {
        // Frame f plays what was captured 50 frames earlier: (f - 48) * 100 from f = 49.
        CHECK(recv.history[48] == 0);
        CHECK(recv.history[49] == 100);
        CHECK(recv.history[59] == 1100);
    } else if (speaker) {
        // Every frame arrives through slot3 as the fake speaker; slot4's buffer is untouched.
        CHECK(recv.speakerCalls == frames);
        CHECK(strcmp(recv.speakerId, "99999") == 0);
        CHECK(recv.speakerBytes == 3840 && recv.speakerRate == 48000);
        CheckTone(recv.speakerLast);
        CHECK(recv.history[0] == 0 && recv.history[9] == 0);
        // The target lookup now answers the fake speaker for any game object.
        auto lookup = Get<int (*)(unsigned long long, char*, int)>(
            m, "GMESDK_ReceivePlugin_GetReceiveOpenIDWithGameObjectID");
        char target[128] = "unset";
        if (lookup) {
            lookup(1001, target, (int)sizeof target);
            CHECK(strcmp(target, "99999") == 0);
        }
    } else {
        CHECK(recv.speakerCalls == 0);
        CheckTone(recv.last);
    }

    std::string log = ReadLogs(logDir);
    const char* header = loopback ? "fake_join=1 tone=0 loopback=1 speaker_tone=0"
                         : speaker ? "fake_join=1 tone=0 loopback=0 speaker_tone=1 fake_openid=99999"
                                   : "fake_join=1 tone=1 loopback=0 speaker_tone=0";
    CHECK(log.find(header) != std::string::npos);
    CHECK(log.find("neutralized real code=1 category=101, injected entering") != std::string::npos);
    CHECK(log.find("neutralized real code=10013 category=1, injected entered") != std::string::npos);
    CHECK(log.find("GetMessage neutralized real code=0 category=101\r\n") != std::string::npos);
    CHECK(log.find("role=send") != std::string::npos);
    CHECK(log.find("role=recv") != std::string::npos);
    if (speaker)
        CHECK(log.find("speaker slot3 openid=99999 ret=1 tone rms=") != std::string::npos);
    else
        CHECK(log.find("recv slot4: injected buffer kept after the call") != std::string::npos);
    CHECK(log.find("send slot6 rms before=0 after=") != std::string::npos);
    return g_failures;
}

static int RunReal(const std::string& logDir) {
    std::string log = ReadLogs(logDir);
    CHECK(log.find("real=loaded") != std::string::npos);
    CHECK(log.find("resolved 105/105") != std::string::npos);
    return g_failures;
}

int main(int argc, char** argv) {
    if (argc != 3 && !(argc == 9 && !strcmp(argv[1], "relay"))) {
        printf("usage: smoke.exe fake|real|tone|loopback|speaker|speakers|agc|replay|mic|relaynomix|relayprobe <dir>\n"
               "       smoke.exe logdefault|logunknown|logwarn|loginfo|logdebug|logtrace <dir>\n"
               "       smoke.exe relay <dir> <host:port> <me> <peer> <token> <myMic> <peerMic>\n");
        return 2;
    }
    std::string mode = argv[1], dir = argv[2], logDir = dir + "\\logs";
    CreateDirectoryA(logDir.c_str(), NULL);
    SetEnvironmentVariableA("GMEPROXY_LOGDIR", logDir.c_str());
    std::string ini = dir + "\\gmeshim.ini";
    DeleteFileA(ini.c_str());
    // The other tests read the whole trace, unless SMOKE_LOG_LEVEL says otherwise (their log checks
    // then fail, their behavior checks don't). The level tests leave the level to gmeshim.ini.
    bool levelTest = mode.rfind("log", 0) == 0;
    char smokeLevel[16] = "trace";
    GetEnvironmentVariableA("SMOKE_LOG_LEVEL", smokeLevel, sizeof smokeLevel);
    SetEnvironmentVariableA("GMEPROXY_LOG_LEVEL", levelTest ? NULL : smokeLevel);
    if (levelTest) {
        WritePrivateProfileStringA("overrides", "fake_join", "1", ini.c_str());
        WritePrivateProfileStringA("overrides", "relay", "127.0.0.1:9", ini.c_str());
        WritePrivateProfileStringA("overrides", "mic_capture", "0", ini.c_str());
        if (mode != "logdefault")
            WritePrivateProfileStringA("overrides", "log_level", mode.c_str() + 3, ini.c_str());
    }
    if (mode == "tone" || mode == "loopback" || mode == "speaker") {
        WritePrivateProfileStringA("overrides", "fake_join", "1", ini.c_str());
        WritePrivateProfileStringA("overrides", mode == "speaker" ? "speaker_tone" : mode.c_str(), "1",
                                   ini.c_str());
    }
    if (mode == "speakers") {
        WritePrivateProfileStringA("overrides", "fake_join", "1", ini.c_str());
        WritePrivateProfileStringA("overrides", "loopback", "1", ini.c_str());
        WritePrivateProfileStringA("overrides", "fake_speakers", "10005-10006", ini.c_str());
        WritePrivateProfileStringA("overrides", "speaker_interval_ms", "100", ini.c_str());
        WritePrivateProfileStringA("overrides", "speaker_talk", "1", ini.c_str());
        WritePrivateProfileStringA("overrides", "agc", "0", ini.c_str());  // exact sample values below
    }
    if (mode == "replay" || mode == "mic") {
        WritePrivateProfileStringA("overrides", "fake_join", "1", ini.c_str());
        WritePrivateProfileStringA("overrides", mode == "replay" ? "replay" : "loopback", "1", ini.c_str());
        WritePrivateProfileStringA("overrides", "fake_speakers", "10006", ini.c_str());
        WritePrivateProfileStringA("overrides", "agc", "0", ini.c_str());
        if (mode == "replay") WritePrivateProfileStringA("overrides", "mic_capture", "0", ini.c_str());
    }
    if (mode == "agc") {
        WritePrivateProfileStringA("overrides", "fake_join", "1", ini.c_str());
        WritePrivateProfileStringA("overrides", "loopback", "1", ini.c_str());
        WritePrivateProfileStringA("overrides", "fake_speakers", "10006", ini.c_str());
        WritePrivateProfileStringA("overrides", "speaker_interval_ms", "100", ini.c_str());
    }
    if (mode == "relay") {
        WritePrivateProfileStringA("overrides", "fake_join", "1", ini.c_str());
        WritePrivateProfileStringA("overrides", "relay", argv[3], ini.c_str());
        char rmqPortIni[16] = "";
        if (GetEnvironmentVariableA("SMOKE_RMQ_PORT", rmqPortIni, sizeof rmqPortIni))
            WritePrivateProfileStringA("overrides", "relay_auto_port", rmqPortIni, ini.c_str());
        WritePrivateProfileStringA("overrides", "recv_gate", "0", ini.c_str());  // constant test tone
        WritePrivateProfileStringA("overrides", "mic_capture", "0", ini.c_str());
        WritePrivateProfileStringA("overrides", "relay_test_mix", "1", ini.c_str());  // the fake "mic"
        char codec[8] = "1";
        GetEnvironmentVariableA("SMOKE_RELAY_CODEC", codec, sizeof codec);
        WritePrivateProfileStringA("overrides", "relay_codec", codec, ini.c_str());
    }
    if (mode == "relayprobe") {
        WritePrivateProfileStringA("overrides", "fake_join", "1", ini.c_str());
        WritePrivateProfileStringA("overrides", "relay", "127.0.0.1:9", ini.c_str());
    }
    if (mode == "relaynomix") {
        // Without relay_test_mix and with no mic capture, nothing may be sent: in the game the
        // send frames are the Wwise mix. Nothing listens on port 9; the guard runs before any send.
        WritePrivateProfileStringA("overrides", "fake_join", "1", ini.c_str());
        WritePrivateProfileStringA("overrides", "relay", "127.0.0.1:9", ini.c_str());
        WritePrivateProfileStringA("overrides", "recv_gate", "0", ini.c_str());
        WritePrivateProfileStringA("overrides", "mic_capture", "0", ini.c_str());
    }
    HMODULE m = LoadLibraryA((dir + "\\gmesdk.dll").c_str());
    if (!m) {
        printf("FAIL: could not load proxy (%lu)\n", GetLastError());
        return 1;
    }
    int rc;
    if (mode == "fake") {
        rc = RunFake(m, logDir);
    } else if (levelTest) {
        rc = RunLevel(m, logDir, mode);
    } else if (mode == "tone" || mode == "loopback" || mode == "speaker") {
        rc = RunOverride(m, logDir, mode);
    } else if (mode == "speakers") {
        rc = RunSpeakers(m, logDir);
    } else if (mode == "agc") {
        rc = RunAgc(m, logDir);
    } else if (mode == "replay") {
        rc = RunReplay(m, logDir);
    } else if (mode == "mic") {
        rc = RunMic(m, logDir);
    } else if (mode == "relay") {
        rc = RunRelay(m, logDir, argv[4], argv[5], argv[6], atoi(argv[7]), atoi(argv[8]));
    } else if (mode == "relaynomix") {
        rc = RunRelayNoMix(m, logDir);
    } else if (mode == "relayprobe") {
        rc = RunRelayProbe(m, logDir);
    } else {
        // Run the proxy's lazy init (load + resolve) without forwarding any call.
        auto init = Get<void (*)()>(m, "GmeProxy_SelfTest");
        if (init) init();
        rc = RunReal(logDir);
    }
    printf(rc ? "FAILED (%d)\n" : "PASS\n", rc);
    return rc ? 1 : 0;
}
