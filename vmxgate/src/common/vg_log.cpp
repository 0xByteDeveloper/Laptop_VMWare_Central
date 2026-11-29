// ============================================================================
//  vmxgate — common/vg_log.cpp
// ============================================================================
#include "vg_log.hpp"

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdarg.h>

static int          g_level    = VG_LOG_INFO;
static int          g_useColor = 1;
static CRITICAL_SECTION g_cs;
static int          g_csInit   = 0;
static HANDLE       g_mirror   = INVALID_HANDLE_VALUE; // dosyaya yansıtma (opsiyonel)

static void csInit(void) {
    if (!g_csInit) { InitializeCriticalSection(&g_cs); g_csInit = 1; }
}

void vgLogSetLevel(int level) { if (level >= 0 && level <= VG_LOG_TRACE) g_level = level; }
int  vgLogGetLevel(void)      { return g_level; }
void vgLogSetUseColor(int e)  { g_useColor = e; }
void vgLogSetFile(void* h)    { g_mirror = (HANDLE)h; }

static const char* levelName(int lv) {
    switch (lv) {
        case VG_LOG_ERROR: return "ERR ";
        case VG_LOG_WARN:  return "WRN ";
        case VG_LOG_INFO:  return "INF ";
        case VG_LOG_DEBUG: return "DBG ";
        case VG_LOG_TRACE: return "TRC ";
    }
    return "??? ";
}

static WORD levelColor(int lv) {
    switch (lv) {
        case VG_LOG_ERROR: return FOREGROUND_RED | FOREGROUND_INTENSITY;
        case VG_LOG_WARN:  return FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_INTENSITY;
        case VG_LOG_INFO:  return FOREGROUND_GREEN | FOREGROUND_INTENSITY;
        case VG_LOG_DEBUG: return FOREGROUND_BLUE | FOREGROUND_GREEN | FOREGROUND_INTENSITY;
        case VG_LOG_TRACE: return FOREGROUND_BLUE | FOREGROUND_INTENSITY;
    }
    return FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_BLUE;
}

static const char* levelAnsi(int lv) {
    switch (lv) {
        case VG_LOG_ERROR: return "\x1b[91m";
        case VG_LOG_WARN:  return "\x1b[93m";
        case VG_LOG_INFO:  return "\x1b[92m";
        case VG_LOG_DEBUG: return "\x1b[96m";
        case VG_LOG_TRACE: return "\x1b[94m";
    }
    return "";
}

void vgLogRaw(int level, const char* tag, const char* fmt, ...)
{
    if (level > g_level) return;
    csInit();

    char body[2048];
    va_list ap;
    va_start(ap, fmt);
    _vsnprintf_s(body, sizeof(body), _TRUNCATE, fmt, ap);
    va_end(ap);

    SYSTEMTIME st;
    GetLocalTime(&st);

    char line[2300];
    _snprintf_s(line, sizeof(line), _TRUNCATE, "%02u:%02u:%02u.%03u %s[%-8s] %s\r\n",
                st.wHour, st.wMinute, st.wSecond, st.wMilliseconds,
                levelName(level), tag ? tag : "-", body);

    EnterCriticalSection(&g_cs);
    // Konsola yaz (renkli)
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    if (hOut != INVALID_HANDLE_VALUE) {
        DWORD mode = 0;
        int hasVt = 0;
        if (g_useColor && GetConsoleMode(hOut, &mode)) {
            if (mode & ENABLE_VIRTUAL_TERMINAL_PROCESSING) hasVt = 1;
            else if (SetConsoleMode(hOut, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING)) hasVt = 1;
        }
        if (g_useColor && hasVt) {
            fprintf(stdout, "%s%s\x1b[0m", levelAnsi(level), line);
            fflush(stdout);
        } else if (g_useColor && GetConsoleMode(hOut, &mode)) { // klasik Win konsol
            CONSOLE_SCREEN_BUFFER_INFO bi;
            GetConsoleScreenBufferInfo(hOut, &bi);
            SetConsoleTextAttribute(hOut, levelColor(level));
            fprintf(stdout, "%s", line);
            fflush(stdout);
            SetConsoleTextAttribute(hOut, bi.wAttributes);
        } else {
            fprintf(stdout, "%s", line);
            fflush(stdout);
        }
    }
    // Opsiyonel dosya yansıması
    if (g_mirror != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(g_mirror, line, (DWORD)strlen(line), &wr, NULL);
    }
    LeaveCriticalSection(&g_cs);
}
