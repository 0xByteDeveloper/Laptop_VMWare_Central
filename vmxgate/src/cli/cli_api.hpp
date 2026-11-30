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
// v1.5
typedef int32_t  (*PFN_vgScanThreads)(VgThreadInfo*, uint32_t, uint32_t*);
typedef int32_t  (*PFN_vgDumpHandles2)(const VgProcess*, VgHandleInfo*, uint32_t, uint32_t*, uint32_t);
typedef int32_t  (*PFN_vgEnumRegions)(uint64_t, VgRegionInfo*, uint32_t, uint32_t*);
typedef int32_t  (*PFN_vgSearchVirtEx)(uint64_t, const uint8_t*, const uint8_t*, uint32_t, uint32_t, uint64_t*, uint32_t*, uint32_t);
typedef int32_t  (*PFN_vgInitKernel)(VgKernelInfo*);
typedef int32_t  (*PFN_vgGetKernelInfo)(VgKernelInfo*);
typedef int32_t  (*PFN_vgGuardInstall)(const VgGuardConfig*, VgGuardState*);
typedef int32_t  (*PFN_vgGuardRemove)(uint64_t*);
typedef int32_t  (*PFN_vgGuardStats)(VgGuardStats*);
typedef int32_t  (*PFN_vgGuardSetMode)(uint32_t);
typedef int32_t  (*PFN_vgGuardSetPrefix)(const char*);
typedef int32_t  (*PFN_vgGuardReadTelem)(uint64_t, VgGuardStats*);
typedef int32_t  (*PFN_vgGuardSetMode2)(uint64_t, uint32_t);
typedef int32_t  (*PFN_vgGuardSetPrefix2)(uint64_t, const char*);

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
    // v1.5
    PFN_vgScanThreads   scanThreads;
    PFN_vgDumpHandles2  dumpHandles2;
    PFN_vgEnumRegions   enumRegions;
    PFN_vgSearchVirtEx  searchVirtEx;
    PFN_vgInitKernel    initKernel;
    PFN_vgGetKernelInfo getKernelInfo;
    PFN_vgGuardInstall  guardInstall;
    PFN_vgGuardRemove   guardRemove;
    PFN_vgGuardStats    guardStats;
    PFN_vgGuardSetMode  guardSetMode;
    PFN_vgGuardSetPrefix guardSetPrefix;
    PFN_vgGuardReadTelem guardReadTelem;   // v6: capraz surec (state dosyasi telemVa)
    PFN_vgGuardSetMode2  guardSetMode2;
    PFN_vgGuardSetPrefix2 guardSetPrefix2;
};

extern ApiTable A;
