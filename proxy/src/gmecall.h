// Shared between proxy.cpp and overrides.cpp.
#pragma once
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>

struct GmeCall {  // layout must match GmeProxy_CommonThunk in thunks.asm
    uint64_t idx;
    uint64_t gpr[4];       // rcx, rdx, r8, r9 (restored from here before the forwarded call)
    uint8_t xmm[4][16];    // xmm0-3
    uint64_t* stackArgs;   // caller's 5th+ arguments
    uint64_t retRax;       // returned to the caller from here after GmeProxy_After
    uint8_t retXmm0[16];
    uint64_t seq;          // nonzero while a pending log entry exists for this call
};

// Forwarding targets: real exports, then the original methods of wrapped delegates
// (GMEPROXY_COUNT + wrap * GMEPROXY_DELEGATE_SLOTS + slot).
extern "C" void* g_gmeproxy_real[];

// What the log keeps: log_level= in gmeshim.ini, kLogInfo by default. Each level includes the ones before it.
// kLogTrace logs the game's calls, with arguments and short memory dumps: research only.
enum LogLevel { kLogWarn, kLogInfo, kLogDebug, kLogTrace };
bool GmeProxy_LogOn(LogLevel level);
void GmeProxy_Logf(LogLevel level, const char* fmt, ...);
bool GmeProxy_Writable(uint64_t addr, size_t len);
bool GmeProxy_ReadableRange(uint64_t addr, size_t len);

// Microphone capture (miccap.cpp): WASAPI, 48 kHz mono 16-bit, 20 ms frames of 960 samples.
static const int kMicFrameSamples = 960;
enum MicState { kMicOff, kMicStarting, kMicRunning, kMicFailed };
void Mic_Start(const char* deviceIdUtf8);  // empty or unknown id: default communications mic
bool Mic_Pop(short* frame);                // next queued frame; false if none is ready
MicState Mic_GetState();

// Overrides (overrides.cpp). All are no-ops unless gmeshim.ini enables them.
void Ov_Init(const wchar_t* dllDir);
void Ov_DelegateWrapped(int wrapIndex, void** origVtbl, const char* vtblDesc);
void Ov_Before(GmeCall* c);
void Ov_After(GmeCall* c);
