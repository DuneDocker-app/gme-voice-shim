// Stand-in for gmesdk_real.dll with known signatures, used to prove the proxy forwards
// integer, pointer, float, stack and variadic arguments and return values unchanged, that
// out-params are captured, that wrapped delegates reach the original object, and that the
// Phase 2a overrides behave. The signatures are invented for the test, except where they
// mirror what Phase 1b observed (GetMessage's out-params, the delegate frame slots).
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include "fake_delegate.h"

#define EXPORT extern "C" __declspec(dllexport)

static IFakeDelegate* g_delegates[8];
static int g_delegateCount;

struct Event {
    int code, category;
    char text[160];
};
static Event g_events[8];
static int g_eventHead, g_eventTail;
static char g_appid[32] = "0", g_user[32] = "0";

static void Queue(int code, int category, const char* fmt, const char* room) {
    if (g_eventTail >= 8) return;
    Event& e = g_events[g_eventTail++];
    e.code = code;
    e.category = category;
    _snprintf_s(e.text, sizeof e.text, _TRUNCATE, fmt, g_appid, g_user, room);
}

EXPORT int GMESDK_SetSelfPosition(int* pos, float* fwd, float* right, float* up) {
    return pos[0] + pos[1] + pos[2] + (int)(fwd[0] + right[1] + up[2]);
}

EXPORT long long GMESDK_SetServerAudioRoute(int a, const char* b, int c, int d, const char* e,
                                            long long f, double g, int h, int i, int j, int k,
                                            int l, int m) {
    return a + c * 2LL + d * 3LL + f * 5 + (long long)g * 7 + h * 11LL + i * 13LL + j * 17LL +
           k * 19LL + l * 23LL + m * 29LL + (long long)strlen(b) * 31 + (long long)strlen(e) * 37;
}

EXPORT float GMESDK_SetAudioCaptureDeviceGain(float a, double b, float c, int d) {
    return (float)(a * b) + c + (float)d;
}

EXPORT const char* GMESDK_GetSDKVersion() { return "fake-1.0"; }

EXPORT int GMESDK_SetAuthKey(const char* buf, int len) { return buf ? len : -1; }

EXPORT int GMESDK_WriteLog(int level, const char* fmt, ...) {
    char out[256];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(out, sizeof out, fmt, ap);
    va_end(ap);
    return level * 1000 + n;
}

EXPORT int GMESDK_RegisterAudioDelegate(IFakeDelegate* d) {
    if (g_delegateCount < 8) g_delegates[g_delegateCount++] = d;
    return 1;
}

EXPORT int GMESDK_UnregisterAudioDelegate(IFakeDelegate* d) {
    for (int i = 0; i < g_delegateCount; i++)
        if (g_delegates[i] == d) {
            g_delegates[i] = g_delegates[--g_delegateCount];
            return 1;
        }
    return 0;
}

// Calls the first registered delegate's test slots.
EXPORT int GMESDK_PTT_GetPTTState() {
    if (!g_delegateCount) return -1;
    IFakeDelegate* d = g_delegates[0];
    return d->OnA(5) + d->OnB("pcm", 3) + d->OnC(1, 2, 3, 4, 5, 6);
}

// Audio pump: per 20 ms frame, every delegate's Send (slot6) then Recv (slot4), the way
// gmesdk's audio thread calls TencentGME's send and receive objects.
EXPORT int GMESDK_Resume(int frames) {
    static short sendBuf[1920], recvBuf[1920];
    FakeFrameInfo info = {3840, 1920};
    FakeFormat fmt = {48000, 2, 16};
    for (int f = 0; f < frames; f++) {
        memset(sendBuf, 0, sizeof sendBuf);
        for (int i = 0; i < g_delegateCount; i++) g_delegates[i]->Send(sendBuf, &info, &fmt);
        memset(recvBuf, 0, sizeof recvBuf);
        for (int i = 0; i < g_delegateCount; i++) g_delegates[i]->Recv(recvBuf, 3840, 48000, 2);
    }
    return frames;
}

EXPORT int GMESDK_SetAppID(const char* s) {
    strncpy_s(g_appid, s, _TRUNCATE);
    return 0;
}

EXPORT int GMESDK_SetUserID(const char* s) {
    strncpy_s(g_user, s, _TRUNCATE);
    return 0;
}

// Setting the room starts a join that Tencent rejects: entering, failed, exited.
EXPORT int GMESDK_SetRoomID(const char* room) {
    Queue(1, 101, "room entering: appid=%s,openid=%s,roomID=%s", room);
    Queue(10013, 1, "enter GME room failed errCode=10013 info=fake rejection %s%s%s", "");
    Queue(0, 101, "room exited: appid=%s,openid=%s,roomID=%s", room);
    return 0;
}

// Like the real one in our runs: no receive source is bound to a speaker.
EXPORT int GMESDK_ReceivePlugin_GetReceiveOpenIDWithGameObjectID(unsigned long long, char* buf, int len) {
    if (buf && len > 0) buf[0] = 0;
    return 0;
}

// Outside a real room the SDK reports silence.
EXPORT int GMESDK_GetAudioSendStreamLevel() { return 0; }
EXPORT int GMESDK_GetAudioRecvStreamLevel(const char*) { return 0; }
EXPORT int GMESDK_RefEnableSendStream(int) { return 0; }
EXPORT int GMESDK_SelectMicDeviceByDevId(const char*) { return 0; }

EXPORT int GMESDK_ReceivePlugin_SetReceiveOpenIDWithGameObjectID(unsigned long long, const char*) {
    return 0;
}

EXPORT int GMESDK_GetRoomState() { return g_eventHead < g_eventTail ? 1 : 0; }

// Observed shape: returns 0 and fills the timestamp, category, {code, category} and text
// when an event is queued; returns 1 and leaves the buffers alone otherwise.
EXPORT int GMESDK_GetMessage(int* stamp, int* category, int* pair, char* msg, int len) {
    if (g_eventHead >= g_eventTail) return 1;
    const Event& e = g_events[g_eventHead++];
    *stamp = 0x6b078e3d;
    *category = e.category;
    pair[0] = e.code;
    pair[1] = e.category;
    strncpy_s(msg, (size_t)len, e.text, _TRUNCATE);
    return 0;
}
