// ============================================================================
//  vmxgate — common/vg_log.hpp
//  Renkli, zaman damgalı, seviyeli konsol debug logger.
//  İstek gereği her adım konsola ayrıntılı basılır:
//    ERROR=0  WARN=1  INFO=2  DEBUG=3  TRACE=4
// ============================================================================
#pragma once

#include <stdint.h>

enum VgLogLevel {
    VG_LOG_ERROR = 0,
    VG_LOG_WARN  = 1,
    VG_LOG_INFO  = 2,
    VG_LOG_DEBUG = 3,
    VG_LOG_TRACE = 4
};

void vgLogSetLevel(int level);
int  vgLogGetLevel(void);
void vgLogSetUseColor(int enable);
void vgLogSetFile(void* hFile);          // HANDLE (FILE*) — opsiyonel yansıma

void vgLogRaw(int level, const char* tag, const char* fmt, ...);

#define VGERR(tag, ...)  vgLogRaw(VG_LOG_ERROR, tag, __VA_ARGS__)
#define VGWRN(tag, ...)  vgLogRaw(VG_LOG_WARN,  tag, __VA_ARGS__)
#define VGINF(tag, ...)  vgLogRaw(VG_LOG_INFO,  tag, __VA_ARGS__)
#define VGDBG(tag, ...)  vgLogRaw(VG_LOG_DEBUG, tag, __VA_ARGS__)
#define VGTRC(tag, ...)  vgLogRaw(VG_LOG_TRACE, tag, __VA_ARGS__)
