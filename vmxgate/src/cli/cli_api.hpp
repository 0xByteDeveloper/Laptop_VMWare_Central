// ============================================================================
//  vmxgate — cli/cli_api.hpp
//  CLI kaynak dosyaları arasında paylaşılan DLL arayüz tablosu.
//  (main.cpp tanımlar, calluser.cpp kullanır.)
// ============================================================================
#pragma once
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include "../common/vg_types.hpp"

typedef int32_t  (*PFN_vgInit)(const VGConfig*);
typedef void     (*PFN_vgShutdown)(void);
typedef uint32_t (*PFN_vgApiVersion)(void);
typedef int32_t  (*PFN_vgSetLogLevel)(int32_t);
typedef int32_t  (*PFN_vgSetLogFile)(const wchar_t*);
typedef int32_t  (*PFN_vgGetInfo)(VGInfo*);
typedef int32_t  (*PFN_vgReadPhys)(uint64_t, void*, uint32_t);
typedef int32_t  (*PFN_vgWritePhys)(uint64_t, const void*, uint32_t);
typedef int32_t  (*PFN_vgVirt2Phys)(uint64_t, uint64_t, uint64_t*);
typedef int32_t  (*PFN_vgReadVirt)(uint64_t, uint64_t, void*, uint32_t);
typedef int32_t  (*PFN_vgWriteVirt)(uint64_t, uint64_t, const void*, uint32_t);
typedef int32_t  (*PFN_vgScanProcesses)(VgProcess*, uint32_t, uint32_t*);
typedef uint64_t (*PFN_vgGetSystemDtb)(void);
typedef int32_t  (*PFN_vgScanVirt)(uint64_t, const void*, uint32_t, uint32_t, uint64_t*, uint32_t*);
typedef int32_t  (*PFN_vgScanPhys)(const void*, uint32_t, uint32_t, uint64_t*, uint32_t*);
typedef int32_t  (*PFN_vgDumpHandles)(uint64_t, VgHandleEntry*, uint32_t, uint32_t*);
typedef int32_t  (*PFN_vgDiagnose)(void);

struct ApiTable {
    HMODULE h;
    PFN_vgInit          init;
    PFN_vgShutdown      shutdown;
    PFN_vgApiVersion    apiVersion;
    PFN_vgSetLogLevel   setLogLevel;
    PFN_vgSetLogFile    setLogFile;
    PFN_vgGetInfo       getInfo;
    PFN_vgReadPhys      readPhys;
    PFN_vgWritePhys     writePhys;
    PFN_vgVirt2Phys     virt2phys;
    PFN_vgReadVirt      readVirt;
    PFN_vgWriteVirt     writeVirt;
    PFN_vgScanProcesses scanProcs;
    PFN_vgGetSystemDtb  sysDtb;
    PFN_vgScanVirt      scanVirt;
    PFN_vgScanPhys      scanPhys;
    PFN_vgDumpHandles   dumpHandles;
    PFN_vgDiagnose      diagnose;
};

extern ApiTable A;
