// gmesdk.dll logging pass-through proxy (Phase 1b).
//
// Every export is an assembly stub (gen/thunks.asm) that records the raw x64 argument
// registers, calls GmeProxy_Before, forwards the call unchanged to gmesdk_real.dll, then
// calls GmeProxy_After with the return value. We don't know the GMESDK_* prototypes, so
// arguments are logged by shape: small integers, strings, module-relative code/object
// pointers, or a short hex dump. Pointer contents are never read for the exports in
// kGmeRedact, which carry the voice auth token or key.
//
// The calls are logged only at log_level=trace; below it they are forwarded and hooked just the
// same, without describing their arguments.
//
// Logging: the first kFirstCalls calls of each function, then only calls whose argument
// registers, return value or out-params changed, plus one sample every kSampleEvery calls.
// Delegate objects passed to RegisterAudioDelegate are replaced by a wrapper whose virtual
// slots log each call and forward it to the original object.

#include "gmecall.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

#include "names.h"
#include "version.h"

extern "C" {
void* g_gmeproxy_real[GMEPROXY_TOTAL];
extern void* g_gmeproxy_method_thunks[GMEPROXY_DELEGATE_MAX * GMEPROXY_DELEGATE_SLOTS];
intptr_t GmeProxy_Missing() { return 0; }
void GmeProxy_Before(GmeCall* c);
void GmeProxy_After(GmeCall* c);
}

static const LONG kFirstCalls = 20;
static const LONG kSampleEvery = 5000;
static const ULONGLONG kChangeMinMs = 50;   // throttle for argument/return changes
static const int kStackArgsLogged = 4;
static const int kArgs = 4 + kStackArgsLogged;
static const ULONGLONG kSummaryMs = 60000;
static const int kDepth = 6;

static INIT_ONCE g_once = INIT_ONCE_STATIC_INIT;
static SRWLOCK g_lock = SRWLOCK_INIT;
static HANDLE g_log = INVALID_HANDLE_VALUE;
static HMODULE g_self, g_real;
static volatile LONG g_counts[GMEPROXY_TOTAL];
static volatile LONG64 g_seq;
static uint64_t g_lastSig[GMEPROXY_TOTAL];
static ULONGLONG g_lastLogMs[GMEPROXY_TOTAL];
static ULONGLONG g_startMs, g_lastSummaryMs;
static int g_idxRegister = -1, g_idxUnregister = -1, g_idxWriteLog = -1;
static bool g_wrapDelegates = true;
static LogLevel g_level = kLogInfo;  // set once, before the first line

// Delegate wrappers. A wrapper object is laid out like the original: a vtable pointer
// first. Its vtable copies the original's RTTI slot (index -1) and points each slot at a
// logging stub.
struct DelegateWrap {
    void** vtbl;
    void* orig;
};
static DelegateWrap g_wraps[GMEPROXY_DELEGATE_MAX];
static void* g_wrapVtbl[GMEPROXY_DELEGATE_MAX][GMEPROXY_DELEGATE_SLOTS + 1];
static char g_wrapClass[GMEPROXY_DELEGATE_MAX][96];
static int g_wrapCount;

struct Pending {
    uint64_t seq;
    int idx;
    bool hadPtr[kArgs];
    uint64_t argVal[kArgs];
    char argDesc[kArgs][200];
    char line[2600];
};
static __declspec(thread) Pending t_pending[kDepth];
static __declspec(thread) int t_depth;

static void WriteRaw(const char* s, size_t n) {
    if (g_log == INVALID_HANDLE_VALUE) return;
    DWORD w;
    AcquireSRWLockExclusive(&g_lock);
    WriteFile(g_log, s, (DWORD)n, &w, NULL);
    ReleaseSRWLockExclusive(&g_lock);
}

bool GmeProxy_LogOn(LogLevel level) { return level <= g_level; }

void GmeProxy_Logf(LogLevel level, const char* fmt, ...) {
    if (!GmeProxy_LogOn(level)) return;
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    int n = _vsnprintf_s(buf, sizeof buf, _TRUNCATE, fmt, ap);
    va_end(ap);
    if (n < 0) n = (int)strlen(buf);
    WriteRaw(buf, (size_t)n);
}

static void Append(char* dst, size_t n, const char* fmt, ...) {
    size_t k = strlen(dst);
    if (k + 1 >= n) return;
    va_list ap;
    va_start(ap, fmt);
    _vsnprintf_s(dst + k, n - k, _TRUNCATE, fmt, ap);
    va_end(ap);
}

static uint64_t Fnv(uint64_t h, const char* s) {
    for (; *s; s++) h = (h ^ (unsigned char)*s) * 1099511628211ULL;
    return h;
}

static const char* NameOf(int idx, char* buf, size_t n) {
    if (idx < GMEPROXY_COUNT) return kGmeNames[idx];
    int m = idx - GMEPROXY_COUNT;
    _snprintf_s(buf, n, _TRUNCATE, "Delegate%d.slot%d", m / GMEPROXY_DELEGATE_SLOTS,
                m % GMEPROXY_DELEGATE_SLOTS);
    return buf;
}

static void OpenLog() {
    wchar_t dir[MAX_PATH];
    DWORD n = GetEnvironmentVariableW(L"GMEPROXY_LOGDIR", dir, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) {
        n = GetEnvironmentVariableW(L"LOCALAPPDATA", dir, MAX_PATH);
        if (n == 0 || n >= MAX_PATH - 16) return;
        wcscat_s(dir, L"\\GmeProxy");
    }
    CreateDirectoryW(dir, NULL);
    SYSTEMTIME t;
    GetLocalTime(&t);
    wchar_t path[MAX_PATH];
    swprintf_s(path, L"%s\\gmeproxy-%04u%02u%02u-%02u%02u%02u-%lu.log", dir, t.wYear, t.wMonth,
               t.wDay, t.wHour, t.wMinute, t.wSecond, GetCurrentProcessId());
    g_log = CreateFileW(path, FILE_APPEND_DATA, FILE_SHARE_READ, NULL, CREATE_ALWAYS,
                        FILE_ATTRIBUTE_NORMAL, NULL);
}

static const wchar_t* const kLevelNames[] = {L"warn", L"info", L"debug", L"trace"};

// GMEPROXY_LOG_LEVEL, else log_level= in gmeshim.ini. Missing or unknown: info.
static LogLevel ReadLevel(const wchar_t* ini) {
    wchar_t v[16] = L"";
    DWORD n = GetEnvironmentVariableW(L"GMEPROXY_LOG_LEVEL", v, 16);
    if (n >= 16) v[0] = 0;
    if (!v[0] && ini[0]) GetPrivateProfileStringW(L"overrides", L"log_level", L"", v, 16, ini);
    for (int i = kLogWarn; i <= kLogTrace; i++)
        if (!_wcsicmp(v, kLevelNames[i])) return (LogLevel)i;
    return kLogInfo;
}

static BOOL CALLBACK InitOnce(PINIT_ONCE, PVOID, PVOID*) {
    g_startMs = g_lastSummaryMs = GetTickCount64();
    OpenLog();
    wchar_t env[8];
    if (GetEnvironmentVariableW(L"GMEPROXY_WRAP_DELEGATES", env, 8) && env[0] == L'0')
        g_wrapDelegates = false;
    wchar_t path[MAX_PATH];
    DWORD n = GetModuleFileNameW(g_self, path, MAX_PATH);
    wchar_t* slash = n ? wcsrchr(path, L'\\') : NULL;
    wchar_t ini[MAX_PATH] = L"";
    if (slash && (size_t)(slash - path) + 20 < MAX_PATH) {
        if (swprintf_s(ini, L"%.*s\\gmeshim.ini", (int)(slash - path), path) < 0) ini[0] = 0;
        wcscpy_s(slash + 1, MAX_PATH - (slash + 1 - path), L"gmesdk_real.dll");
        g_real = LoadLibraryExW(path, NULL, LOAD_WITH_ALTERED_SEARCH_PATH);
    }
    DWORD err = g_real ? 0 : GetLastError();
    g_level = ReadLevel(ini);
    // The first line is kept at every level: it names the release.
    GmeProxy_Logf(kLogWarn, "# gme-voice-shim " GMESHIM_VERSION " (" GMESHIM_COMMIT ") pid=%lu exports=%d real=%s err=%lu wrap_delegates=%d log_level=%ls\r\n",
         GetCurrentProcessId(), GMEPROXY_COUNT, g_real ? "loaded" : "MISSING", err, g_wrapDelegates ? 1 : 0,
         kLevelNames[g_level]);
    int missing = 0;
    for (int i = 0; i < GMEPROXY_COUNT; i++) {
        void* p = g_real ? (void*)GetProcAddress(g_real, kGmeNames[i]) : NULL;
        if (!p) {
            p = (void*)&GmeProxy_Missing;
            missing++;
            GmeProxy_Logf(kLogWarn, "# missing in real dll: %s\r\n", kGmeNames[i]);
        }
        g_gmeproxy_real[i] = p;
        if (!strcmp(kGmeNames[i], "GMESDK_RegisterAudioDelegate")) g_idxRegister = i;
        if (!strcmp(kGmeNames[i], "GMESDK_UnregisterAudioDelegate")) g_idxUnregister = i;
        if (!strcmp(kGmeNames[i], "GMESDK_WriteLog")) g_idxWriteLog = i;
    }
    for (int i = GMEPROXY_COUNT; i < GMEPROXY_TOTAL; i++) g_gmeproxy_real[i] = (void*)&GmeProxy_Missing;
    GmeProxy_Logf(kLogInfo, "# resolved %d/%d\r\n", GMEPROXY_COUNT - missing, GMEPROXY_COUNT);
    if (slash) {
        *slash = 0;  // path now holds the proxy's directory
        Ov_Init(path);
    }
    return TRUE;
}

static bool Readable(uint64_t addr, size_t len) {
    MEMORY_BASIC_INFORMATION mbi;
    if (addr < 0x10000 || !VirtualQuery((void*)addr, &mbi, sizeof mbi)) return false;
    if (mbi.State != MEM_COMMIT || (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD))) return false;
    return addr + len <= (uint64_t)mbi.BaseAddress + mbi.RegionSize;
}

bool GmeProxy_ReadableRange(uint64_t addr, size_t len) { return Readable(addr, len); }

bool GmeProxy_Writable(uint64_t addr, size_t len) {
    MEMORY_BASIC_INFORMATION mbi;
    if (addr < 0x10000 || !VirtualQuery((void*)addr, &mbi, sizeof mbi)) return false;
    if (mbi.State != MEM_COMMIT || (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS))) return false;
    if (!(mbi.Protect & (PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE |
                         PAGE_EXECUTE_WRITECOPY)))
        return false;
    return addr + len <= (uint64_t)mbi.BaseAddress + mbi.RegionSize;
}

static bool IsCode(uint64_t addr) {
    MEMORY_BASIC_INFORMATION mbi;
    if (addr < 0x10000 || !VirtualQuery((void*)addr, &mbi, sizeof mbi)) return false;
    return mbi.State == MEM_COMMIT &&
           (mbi.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE));
}

static HMODULE ModuleHandleOf(uint64_t addr) {
    HMODULE m = NULL;
    GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                           GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                       (LPCWSTR)addr, &m);
    return m;
}

static bool ModuleOf(uint64_t addr, char* out, size_t n) {
    HMODULE m = ModuleHandleOf(addr);
    if (!m) return false;
    wchar_t path[MAX_PATH];
    if (!GetModuleFileNameW(m, path, MAX_PATH)) return false;
    const wchar_t* base = wcsrchr(path, L'\\');
    _snprintf_s(out, n, _TRUNCATE, "%ls+0x%llx", base ? base + 1 : path,
                (unsigned long long)(addr - (uint64_t)m));
    return true;
}

// Length of a printable NUL-terminated string at p (max 160), or 0.
static size_t PrintableLen(uint64_t v) {
    MEMORY_BASIC_INFORMATION mbi;
    if (!Readable(v, 1) || !VirtualQuery((void*)v, &mbi, sizeof mbi)) return 0;
    size_t avail = (size_t)((uint64_t)mbi.BaseAddress + mbi.RegionSize - v);
    if (avail > 161) avail = 161;
    const unsigned char* p = (const unsigned char*)v;
    size_t len = 0;
    while (len < avail && p[len] >= 0x20 && p[len] < 0x7f) len++;
    return (len >= 1 && len < avail && p[len] == 0) ? len : 0;
}

static void RedactSecrets(char* msg, size_t cap);

// A printable string from the game, with anything credential-like cut off.
static const char* SafeStr(const char* src, size_t len, char* tmp, size_t cap) {
    if (len >= cap) len = cap - 1;
    memcpy(tmp, src, len);
    tmp[len] = 0;
    RedactSecrets(tmp, cap);
    return tmp;
}

// Describe a 64-bit value that may be an integer or a pointer. When redact is set, data
// pointers are never dereferenced; integers and code pointers are still shown.
static void Describe(uint64_t v, bool redact, char* out, size_t n, bool* isPtr) {
    char tmp[200];
    if (isPtr) *isPtr = false;
    if (v < 0x10000) {
        _snprintf_s(out, n, _TRUNCATE, "%llu", (unsigned long long)v);
        return;
    }
    char mod[MAX_PATH + 32];
    bool inModule = ModuleOf(v, mod, sizeof mod);
    if (inModule && IsCode(v)) {
        _snprintf_s(out, n, _TRUNCATE, "code(%s)", mod);
        return;
    }
    if (!Readable(v, 1)) {
        _snprintf_s(out, n, _TRUNCATE, "0x%llx", (unsigned long long)v);
        return;
    }
    if (redact) {
        _snprintf_s(out, n, _TRUNCATE, "ptr<redacted>");
        return;
    }
    if (isPtr) *isPtr = true;
    size_t slen = PrintableLen(v);
    if (slen) {
        _snprintf_s(out, n, _TRUNCATE, "str\"%s\"", SafeStr((const char*)v, slen, tmp, sizeof tmp));
        return;
    }
    MEMORY_BASIC_INFORMATION mbi;
    VirtualQuery((void*)v, &mbi, sizeof mbi);
    size_t avail = (size_t)((uint64_t)mbi.BaseAddress + mbi.RegionSize - v);
    char vt[MAX_PATH + 32];
    uint64_t vtbl = ((v & 7) == 0 && avail >= 8) ? *(const uint64_t*)v : 0;
    if (vtbl && Readable(vtbl, 8) && IsCode(*(const uint64_t*)vtbl) &&
        ModuleOf(vtbl, vt, sizeof vt)) {
        _snprintf_s(out, n, _TRUNCATE, "obj(vtbl=%s)%s%s", vt, inModule ? " in " : "",
                    inModule ? mod : "");
        return;
    }
    const unsigned char* p = (const unsigned char*)v;
    size_t shown = avail < 48 ? avail : 48;
    char hex[100] = "";
    for (size_t i = 0; i < shown; i++) Append(hex, sizeof hex, "%02x", p[i]);
    _snprintf_s(out, n, _TRUNCATE, "ptr[%s]%s%s", hex, inModule ? " in " : "", inModule ? mod : "");
    // Follow pointer-sized fields that point at strings (event JSON, names).
    for (size_t off = 0; off + 8 <= shown && off <= 40; off += 8) {
        uint64_t q;
        memcpy(&q, p + off, 8);
        size_t ql = q >= 0x10000 ? PrintableLen(q) : 0;
        if (ql) Append(out, n, " +%u->str\"%s\"", (unsigned)off, SafeStr((const char*)q, ql, tmp, sizeof tmp));
    }
}

static void DescribeSafe(uint64_t v, bool redact, char* out, size_t n, bool* isPtr) {
    __try {
        Describe(v, redact, out, n, isPtr);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        _snprintf_s(out, n, _TRUNCATE, "0x%llx(fault)", (unsigned long long)v);
        if (isPtr) *isPtr = false;
    }
}

static void AppendXmm(char* line, size_t n, const char* name, const uint8_t* x) {
    float f[4];
    memcpy(f, x, sizeof f);
    if (f[0] == 0 && f[1] == 0 && f[2] == 0 && f[3] == 0) return;
    Append(line, n, " %s=[%g %g %g %g]", name, f[0], f[1], f[2], f[3]);
}

static void MaybeSummary(ULONGLONG now) {
    if (!GmeProxy_LogOn(kLogDebug) || now - g_lastSummaryMs < kSummaryMs) return;
    AcquireSRWLockExclusive(&g_lock);
    bool due = now - g_lastSummaryMs >= kSummaryMs;
    if (due) g_lastSummaryMs = now;
    ReleaseSRWLockExclusive(&g_lock);
    if (!due) return;
    char line[256], nb[48];
    GmeProxy_Logf(kLogDebug, "# summary t=%llums\r\n", now - g_startMs);
    for (int i = 0; i < GMEPROXY_TOTAL; i++) {
        LONG c = g_counts[i];
        if (!c) continue;
        _snprintf_s(line, sizeof line, _TRUNCATE, "#   %s %ld\r\n", NameOf(i, nb, sizeof nb), c);
        WriteRaw(line, strlen(line));
    }
}

// Replace a delegate object with its logging wrapper, creating one on first sight.
static void* WrapDelegate(void* obj, bool create) {
    if (!g_wrapDelegates || !obj || !Readable((uint64_t)obj, 8)) return obj;
    void** vt = *(void***)obj;
    if (!Readable((uint64_t)vt - 8, 8 * (GMEPROXY_DELEGATE_SLOTS + 1)) || !IsCode((uint64_t)vt[0]))
        return obj;
    AcquireSRWLockExclusive(&g_lock);
    void* result = obj;
    int found = -1;
    for (int k = 0; k < g_wrapCount; k++)
        if (g_wraps[k].orig == obj) found = k;
    if (found < 0 && create && g_wrapCount < GMEPROXY_DELEGATE_MAX) {
        int k = found = g_wrapCount++;
        g_wrapVtbl[k][0] = vt[-1];  // RTTI complete-object locator slot
        for (int s = 0; s < GMEPROXY_DELEGATE_SLOTS; s++) {
            g_gmeproxy_real[GMEPROXY_COUNT + k * GMEPROXY_DELEGATE_SLOTS + s] = vt[s];
            g_wrapVtbl[k][1 + s] = g_gmeproxy_method_thunks[k * GMEPROXY_DELEGATE_SLOTS + s];
        }
        g_wraps[k].vtbl = &g_wrapVtbl[k][1];
        g_wraps[k].orig = obj;
        ModuleOf((uint64_t)vt, g_wrapClass[k], sizeof g_wrapClass[k]);
    }
    if (found >= 0) result = &g_wraps[found];
    ReleaseSRWLockExclusive(&g_lock);
    if (found >= 0 && create) {
        if (GmeProxy_LogOn(kLogDebug)) {
            char targets[600] = "";
            for (int s = 0; s < GMEPROXY_DELEGATE_SLOTS; s++) {
                char m[MAX_PATH + 32] = "?";
                ModuleOf((uint64_t)vt[s], m, sizeof m);
                Append(targets, sizeof targets, " slot%d=%s", s, m);
            }
            GmeProxy_Logf(kLogDebug, "# Delegate%d wraps object vtbl=%s:%s\r\n", found, g_wrapClass[found], targets);
        }
        Ov_DelegateWrapped(found, vt, g_wrapClass[found]);
    }
    return result;
}

extern "C" void GmeProxy_Before(GmeCall* c) {
    InitOnceExecuteOnce(&g_once, InitOnce, NULL, NULL);
    int i = (int)c->idx;
    LONG count = InterlockedIncrement(&g_counts[i]);
    MaybeSummary(GetTickCount64());
    bool redact = i < GMEPROXY_COUNT && kGmeRedact[i];

    Pending* p = GmeProxy_LogOn(kLogTrace) && t_depth < kDepth ? &t_pending[t_depth] : NULL;
    if (p) {
        t_depth++;
        p->seq = (uint64_t)InterlockedIncrement64(&g_seq);
        p->idx = i;
        c->seq = p->seq;
        char nb[48];
        _snprintf_s(p->line, sizeof p->line, _TRUNCATE, "tid=%lu > %s #%ld", GetCurrentThreadId(),
                    NameOf(i, nb, sizeof nb), count);
        static const char* const regs[4] = {"rcx", "rdx", "r8", "r9"};
        for (int a = 0; a < kArgs; a++) {
            uint64_t v = a < 4 ? c->gpr[a] : c->stackArgs[a - 4];
            p->argVal[a] = v;
            DescribeSafe(v, redact, p->argDesc[a], sizeof p->argDesc[a], &p->hadPtr[a]);
            if (a < 4) Append(p->line, sizeof p->line, " %s=%s", regs[a], p->argDesc[a]);
            else Append(p->line, sizeof p->line, " s%d=%s", a + 1, p->argDesc[a]);
        }
        static const char* const xn[4] = {"xmm0", "xmm1", "xmm2", "xmm3"};
        for (int x = 0; x < 4; x++) AppendXmm(p->line, sizeof p->line, xn[x], c->xmm[x]);
    } else {
        c->seq = 0;
    }

    // Delegate plumbing: method calls go to the original object; register/unregister
    // hand gmesdk our wrapper instead of TencentGME's object.
    if (i >= GMEPROXY_COUNT) {
        int k = (i - GMEPROXY_COUNT) / GMEPROXY_DELEGATE_SLOTS;
        c->gpr[0] = (uint64_t)g_wraps[k].orig;
    } else if (i == g_idxRegister) {
        c->gpr[0] = (uint64_t)WrapDelegate((void*)c->gpr[0], true);
    } else if (i == g_idxUnregister) {
        c->gpr[0] = (uint64_t)WrapDelegate((void*)c->gpr[0], false);
    }
    Ov_Before(c);
}

// TencentGME's own log messages: WriteLog(level, tag, file, line, func, message, ...), where
// the 6th argument is the already-formatted text. Every message is kept as a "# [plugin]"
// line, except that a message repeating with only its numbers changed logs at most once a
// second, with a count of the ones skipped. Anything that looks like a credential is
// redacted: the plugin logs "Session Set parameter(authKey) = <token>".
struct PluginKey {
    uint64_t hash;
    ULONGLONG lastMs;
    LONG skipped;
};
static PluginKey g_pluginKeys[128];
static SRWLOCK g_pluginLock = SRWLOCK_INIT;

// Copy a NUL-terminated string of any length (truncated to n-1). Caller wraps in __try.
static bool CopyStr(uint64_t p, char* out, size_t n) {
    out[0] = 0;
    if (!Readable(p, 1)) return false;
    const char* s = (const char*)p;
    size_t i = 0;
    for (; i + 1 < n && s[i]; i++) out[i] = s[i];
    out[i] = 0;
    return i > 0;
}

// Cut everything after the first '=' or ':' following a credential-like word.
static void RedactSecrets(char* msg, size_t cap) {
    static const char* const keys[] = {"authkey", "authbuf", "auth_buf", "token", "privmap", "appkey"};
    char lower[512];
    size_t n = strlen(msg);
    if (n >= sizeof lower) n = sizeof lower - 1;
    for (size_t i = 0; i < n; i++) lower[i] = (char)tolower((unsigned char)msg[i]);
    lower[n] = 0;
    for (const char* k : keys) {
        const char* hit = strstr(lower, k);
        if (!hit) continue;
        char* tail = msg + (hit - lower);
        char* eq = strpbrk(tail, "=:");
        char* cut = eq ? eq + 1 : tail;
        _snprintf_s(cut, cap - (size_t)(cut - msg), _TRUNCATE, "%s", eq ? " <redacted>" : "<redacted>");
        return;
    }
}

static void PluginLog(GmeCall* c) {
    char tag[48], func[96], msg[512];
    __try {
        if (!CopyStr(c->gpr[1], tag, sizeof tag) || !CopyStr(c->stackArgs[0], func, sizeof func) ||
            !CopyStr(c->stackArgs[1], msg, sizeof msg))
            return;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return;
    }
    RedactSecrets(msg, sizeof msg);
    uint64_t h = 1469598103934665603ULL;  // key: the text with digits removed
    for (const char* s = msg; *s; s++)
        if (*s < '0' || *s > '9') h = (h ^ (unsigned char)*s) * 1099511628211ULL;
    ULONGLONG now = GetTickCount64();
    LONG skipped = 0;
    bool write = true;
    AcquireSRWLockExclusive(&g_pluginLock);
    PluginKey* k = &g_pluginKeys[h % 128];
    if (k->hash == h && now - k->lastMs < 1000) {
        k->skipped++;
        write = false;
    } else {
        skipped = k->hash == h ? k->skipped : 0;
        k->hash = h;
        k->lastMs = now;
        k->skipped = 0;
    }
    ReleaseSRWLockExclusive(&g_pluginLock);
    if (!write) return;
    char suffix[64] = "";
    if (skipped) _snprintf_s(suffix, sizeof suffix, _TRUNCATE, " (+%ld similar since)", skipped);
    char line[800];
    _snprintf_s(line, sizeof line, _TRUNCATE, "# [plugin] t=%llu lvl=%d %s %s: %s%s\r\n",
                now - g_startMs, (int)(c->gpr[0] & 0xff), tag, func, msg, suffix);
    WriteRaw(line, strlen(line));
}

extern "C" void GmeProxy_After(GmeCall* c) {
    Ov_After(c);  // may rewrite out-params or the return value; the log shows the result
    if ((int)c->idx == g_idxWriteLog && GmeProxy_LogOn(kLogDebug)) PluginLog(c);
    if (!c->seq || t_depth <= 0) return;
    Pending* p = &t_pending[t_depth - 1];
    if (p->seq != c->seq) return;  // unbalanced (should not happen); drop silently
    t_depth--;
    int i = p->idx;
    bool redact = i < GMEPROXY_COUNT && kGmeRedact[i];
    LONG count = g_counts[i];

    char after[2600], ret[220], outs[2400] = "";
    DescribeSafe(c->retRax, redact, ret, sizeof ret, NULL);
    _snprintf_s(after, sizeof after, _TRUNCATE, "rax=%s (0x%llx)", ret,
                (unsigned long long)c->retRax);
    AppendXmm(after, sizeof after, "xmm0", c->retXmm0);
    bool outChanged = false;
    static const char* const an[kArgs] = {"rcx", "rdx", "r8", "r9", "s5", "s6", "s7", "s8"};
    for (int a = 0; a < kArgs && !redact; a++) {
        if (!p->hadPtr[a]) continue;
        char now[200];
        DescribeSafe(p->argVal[a], false, now, sizeof now, NULL);
        if (strcmp(now, p->argDesc[a])) {
            Append(outs, sizeof outs, " out.%s=%s", an[a], now);
            outChanged = true;
        }
    }
    Append(after, sizeof after, "%s", outs);

    // Change signature: non-pointer register arguments, the return value and what the
    // out-params became. Pre-call pointer dumps, stack slots and xmm registers often hold
    // leftovers (stack bytes, earlier values), so they don't count as a change.
    // Exports log out-param changes at once and other changes at most every kChangeMinMs.
    // Delegate methods carry audio frames that change on every call, so they log at most
    // once a second.
    uint64_t sig = 1469598103934665603ULL;
    for (int a = 0; a < 4; a++)
        if (!p->hadPtr[a]) sig = Fnv(sig, p->argDesc[a]);
    sig = Fnv(sig, ret);
    sig = Fnv(sig, outs);
    ULONGLONG nowMs = GetTickCount64();
    bool changed = sig != g_lastSig[i];
    bool method = i >= GMEPROXY_COUNT;
    ULONGLONG since = nowMs - g_lastLogMs[i];
    bool log = count <= kFirstCalls || count % kSampleEvery == 0 ||
               (changed && (method ? since >= 1000
                                   : (outChanged || since >= kChangeMinMs)));
    if (!log) return;
    g_lastSig[i] = sig;
    g_lastLogMs[i] = nowMs;

    char line[5400], nb[48];
    _snprintf_s(line, sizeof line, _TRUNCATE, "%llu %llu %s\r\n%llu %llu tid=%lu < %s %s\r\n",
                nowMs - g_startMs, p->seq, p->line, nowMs - g_startMs, p->seq,
                GetCurrentThreadId(), NameOf(i, nb, sizeof nb), after);
    WriteRaw(line, strlen(line));
}

// Test hook (not a gmesdk export): load and resolve the real DLL without calling into it.
extern "C" void GmeProxy_SelfTest() { InitOnceExecuteOnce(&g_once, InitOnce, NULL, NULL); }

BOOL WINAPI DllMain(HINSTANCE inst, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        g_self = inst;
        DisableThreadLibraryCalls(inst);
    }
    return TRUE;
}
