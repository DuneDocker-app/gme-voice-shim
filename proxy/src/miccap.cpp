// Microphone capture for the shim. Outside a real GME room Funcom's SDK captures nothing, and
// the send delegate's frames are a Wwise mix that includes game audio, so the shim records the
// mic itself: the endpoint the game picked (SelectMicDeviceByDevId passes its MMDevice ID).

#include "gmecall.h"

#include <audioclient.h>
#include <mmdeviceapi.h>
#include <stdio.h>
#include <string.h>

static const int kQueueFrames = 25;  // 500 ms; the oldest frame is dropped when full

static SRWLOCK g_micLock = SRWLOCK_INIT;
static short g_queue[kQueueFrames][kMicFrameSamples];
static int g_qHead, g_qCount;
static volatile LONG g_state = kMicOff;
static wchar_t g_deviceId[256];
static HANDLE g_thread;

static void Push(const short* frame) {
    AcquireSRWLockExclusive(&g_micLock);
    int slot = (g_qHead + g_qCount) % kQueueFrames;
    memcpy(g_queue[slot], frame, sizeof g_queue[slot]);
    if (g_qCount < kQueueFrames) g_qCount++;
    else g_qHead = (g_qHead + 1) % kQueueFrames;
    ReleaseSRWLockExclusive(&g_micLock);
}

bool Mic_Pop(short* frame) {
    AcquireSRWLockExclusive(&g_micLock);
    bool ok = g_qCount > 0;
    if (ok) {
        memcpy(frame, g_queue[g_qHead], sizeof g_queue[g_qHead]);
        g_qHead = (g_qHead + 1) % kQueueFrames;
        g_qCount--;
    }
    ReleaseSRWLockExclusive(&g_micLock);
    return ok;
}

MicState Mic_GetState() { return (MicState)g_state; }

static void Fail(const char* what, HRESULT hr) {
    GmeProxy_Logf(kLogWarn, "# [mic] %s failed (hr=0x%08lx); falling back to the send delegate's frames\r\n", what,
                  (unsigned long)hr);
    InterlockedExchange(&g_state, kMicFailed);
}

static DWORD WINAPI CaptureThread(void*) {
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    bool comInit = SUCCEEDED(hr);
    IMMDeviceEnumerator* en = NULL;
    IMMDevice* dev = NULL;
    IAudioClient* client = NULL;
    IAudioCaptureClient* cap = NULL;
    HANDLE ev = NULL;
    short acc[kMicFrameSamples];
    int accN = 0;

    hr = CoCreateInstance(__uuidof(MMDeviceEnumerator), NULL, CLSCTX_ALL, __uuidof(IMMDeviceEnumerator),
                          (void**)&en);
    if (FAILED(hr)) { Fail("MMDeviceEnumerator", hr); goto done; }
    hr = g_deviceId[0] ? en->GetDevice(g_deviceId, &dev) : E_INVALIDARG;
    if (FAILED(hr)) {
        // No device chosen yet is normal; a chosen one that is gone isn't.
        GmeProxy_Logf(g_deviceId[0] ? kLogWarn : kLogInfo,
                      "# [mic] %s not found (hr=0x%08lx); using the default communications mic\r\n",
                      g_deviceId[0] ? "the chosen device was" : "a chosen device was", (unsigned long)hr);
        GmeProxy_Logf(kLogDebug, "# [mic] device %ls\r\n", g_deviceId[0] ? g_deviceId : L"(none)");
        hr = en->GetDefaultAudioEndpoint(eCapture, eCommunications, &dev);
        if (FAILED(hr)) { Fail("default capture endpoint", hr); goto done; }
    }
    hr = dev->Activate(__uuidof(IAudioClient), CLSCTX_ALL, NULL, (void**)&client);
    if (FAILED(hr)) { Fail("IAudioClient", hr); goto done; }
    {
        WAVEFORMATEX wf = {};
        wf.wFormatTag = WAVE_FORMAT_PCM;
        wf.nChannels = 1;
        wf.nSamplesPerSec = 48000;
        wf.wBitsPerSample = 16;
        wf.nBlockAlign = 2;
        wf.nAvgBytesPerSec = 96000;
        // AUTOCONVERTPCM lets the shared-mode engine resample and downmix to this format.
        hr = client->Initialize(AUDCLNT_SHAREMODE_SHARED,
                                AUDCLNT_STREAMFLAGS_EVENTCALLBACK | AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM |
                                    AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY,
                                2000000 /* 200 ms */, 0, &wf, NULL);
    }
    if (FAILED(hr)) { Fail("IAudioClient::Initialize", hr); goto done; }
    ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    if (!ev || FAILED(hr = client->SetEventHandle(ev))) { Fail("SetEventHandle", hr); goto done; }
    hr = client->GetService(__uuidof(IAudioCaptureClient), (void**)&cap);
    if (FAILED(hr)) { Fail("IAudioCaptureClient", hr); goto done; }
    hr = client->Start();
    if (FAILED(hr)) { Fail("IAudioClient::Start", hr); goto done; }
    {
        LPWSTR id = NULL;
        dev->GetId(&id);
        GmeProxy_Logf(kLogInfo, "# [mic] capturing at 48000 Hz mono\r\n");
        GmeProxy_Logf(kLogDebug, "# [mic] capture device %ls\r\n", id ? id : L"?");
        if (id) CoTaskMemFree(id);
    }
    InterlockedExchange(&g_state, kMicRunning);

    for (;;) {
        WaitForSingleObject(ev, 200);
        UINT32 packet = 0;
        while (SUCCEEDED(cap->GetNextPacketSize(&packet)) && packet > 0) {
            BYTE* data = NULL;
            UINT32 frames = 0;
            DWORD flags = 0;
            if (FAILED(cap->GetBuffer(&data, &frames, &flags, NULL, NULL))) break;
            const short* s = (const short*)data;
            for (UINT32 i = 0; i < frames; i++) {
                acc[accN++] = (flags & AUDCLNT_BUFFERFLAGS_SILENT) ? 0 : s[i];
                if (accN == kMicFrameSamples) {
                    Push(acc);
                    accN = 0;
                }
            }
            cap->ReleaseBuffer(frames);
        }
    }

done:
    if (cap) cap->Release();
    if (client) client->Release();
    if (dev) dev->Release();
    if (en) en->Release();
    if (ev) CloseHandle(ev);
    if (comInit) CoUninitialize();
    return 0;
}

void Mic_Start(const char* deviceIdUtf8) {
    // Once per process: the game re-sends the same mic on every rejoin.
    if (InterlockedCompareExchange(&g_state, kMicStarting, kMicOff) != kMicOff) return;
    g_deviceId[0] = 0;
    if (deviceIdUtf8 && deviceIdUtf8[0])
        MultiByteToWideChar(CP_UTF8, 0, deviceIdUtf8, -1, g_deviceId, (int)(sizeof g_deviceId / sizeof g_deviceId[0]));
    g_thread = CreateThread(NULL, 0, CaptureThread, NULL, 0, NULL);
    if (!g_thread) Fail("CreateThread", HRESULT_FROM_WIN32(GetLastError()));
}
