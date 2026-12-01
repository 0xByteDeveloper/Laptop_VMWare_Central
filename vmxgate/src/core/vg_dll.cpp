// ============================================================================
//  vmxgate — core/vg_dll.cpp
//  DLL giriş noktası ve C ABI export'ları. vmxgate.exe bu arayüzü
//  LoadLibrary + GetProcAddress ile dinamik kullanır (exe + dll dağıtımı).
//
//  Video'daki mimariye birebir paralel: Cheat Engine (ön uç) + vmm.dll
//  (çekirdek). Burada: vmxgate.exe (CLI ön uç) + vmxgate.dll (çekirdek).
// ============================================================================
#include "vg_internal.hpp"
#include <string.h>

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID lpReserved)
{
    (void)lpReserved;
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hModule);
        VGINF("DLL", "vmxgate.dll yuklendi (surum: vmxgate " VG_VERSION_STR ")");
    }
    return TRUE;
}

// ---------------------------------------------------------------------------
// yardımcılar
// ---------------------------------------------------------------------------
static int requireInit(void)
{
    if (!g_vg.initialized) {
        VGERR("API", "vgInit cagrilmamis — once vgInit() gerekli");
        return g_vg.lastError = VG_ERR_NOT_INIT;
    }
    return VG_OK;
}

// ---------------------------------------------------------------------------
// API
// ---------------------------------------------------------------------------
VG_EXPORT uint32_t vgApiVersion(void)
{
    return VG_API_VERSION;
}

VG_EXPORT int32_t vgInit(const VGConfig* cfg)
{
    if (g_vg.initialized) return VG_ERR_ALREADY_INIT;
    return VgInitialize(cfg);
}

VG_EXPORT void vgShutdown(void)
{
    VgShutdown();
}

VG_EXPORT void vgSetLogLevel(int32_t level)
{
    vgLogSetLevel((int)level);
}

VG_EXPORT int32_t vgSetLogFile(const wchar_t* path)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ,
                           NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        VGERR("API", "Log dosyasi acilamadi: %ls (gle=%lu)", path ? path : L"?", GetLastError());
        return VG_ERR_INVALID_PARAM;
    }
    vgLogSetFile((void*)h);
    VGINF("API", "Log yansimasi acildi: %ls", path);
    return VG_OK;
}

VG_EXPORT int32_t vgGetInfo(VGInfo* out)
{
    if (!out) return VG_ERR_INVALID_PARAM;
    if (int rc = requireInit()) return rc;

    out->structSize     = sizeof(VGInfo);
    out->apiVersion     = VG_API_VERSION;
    out->vmxPid         = g_vg.vmxPid;
    out->isReadOnly     = g_vg.readOnly ? 1u : 0u;
    out->vmxProcessHandle = (uint64_t)g_vg.hVmx;
    wcscpy_s(out->vmxImagePath, VG_PATH_LEN, g_vg.vmxImagePath);
    wcscpy_s(out->vmemFilePath, VG_PATH_LEN, g_vg.vmemFilePath);
    out->gpaRangeCount  = g_vg.rangeCount;
    for (uint32_t i = 0; i < g_vg.rangeCount && i < VG_MAX_GPA_RANGES; i++)
        out->gpaRanges[i] = g_vg.ranges[i];
    out->guestRamSize   = g_vg.guestRamSize;
    out->pciHoleStart   = 0xC0000000ull;
    out->pciHoleEnd     = 0x100000000ull;
    out->offsDtb        = g_vg.offsDtb;
    out->offsLinks      = g_vg.offsLinks;
    out->offsPid        = g_vg.offsPid;
    out->offsName       = g_vg.offsName;
    out->offsPpid       = g_vg.offsPpid;
    strncpy_s(out->offsetSetName, sizeof(out->offsetSetName), g_vg.offsetSetName, _TRUNCATE);
    out->systemDtb      = g_vg.systemDtb;
    out->processCount   = g_vg.processCount;
    return VG_OK;
}

VG_EXPORT int32_t vgReadPhys(uint64_t gpa, void* buffer, uint32_t length)
{
    if (int rc = requireInit()) return rc;
    return VgReadPhys(gpa, buffer, length);
}

VG_EXPORT int32_t vgWritePhys(uint64_t gpa, const void* buffer, uint32_t length)
{
    if (int rc = requireInit()) return rc;
    return VgWritePhys(gpa, buffer, length);
}

VG_EXPORT int32_t vgVirt2Phys(uint64_t dtb, uint64_t va, uint64_t* gpaOut)
{
    if (int rc = requireInit()) return rc;
    if (!gpaOut) return VG_ERR_INVALID_PARAM;
    if (!VgVirtToPhys(dtb, va, gpaOut, NULL)) return g_vg.lastError = VG_ERR_TRANSLATION;
    return VG_OK;
}

VG_EXPORT int32_t vgReadVirt(uint64_t dtb, uint64_t va, void* buffer, uint32_t length)
{
    if (int rc = requireInit()) return rc;
    return VgReadVirt(dtb, va, buffer, length);
}

VG_EXPORT int32_t vgWriteVirt(uint64_t dtb, uint64_t va, const void* buffer, uint32_t length)
{
    if (int rc = requireInit()) return rc;
    return VgWriteVirt(dtb, va, buffer, length);
}

VG_EXPORT int32_t vgScanProcesses(VgProcess* procs, uint32_t maxCount, uint32_t* actualCount)
{
    if (int rc = requireInit()) return rc;
    if (!actualCount) return VG_ERR_INVALID_PARAM;
    if (!procs || maxCount == 0) return VG_ERR_INVALID_PARAM;
    return VgScanProcesses(procs, maxCount, actualCount);
}

VG_EXPORT int32_t vgDiagnose(void)
{
    if (int rc = requireInit()) return rc;
    return VgDiagnose();
}

VG_EXPORT uint64_t vgGetSystemDtb(void)
{
    return g_vg.systemDtb;
}

VG_EXPORT int32_t vgScanVirt(uint64_t dtb, const void* pattern, uint32_t patternLen,
                             uint32_t maxResults, uint64_t* results, uint32_t* found)
{
    if (int rc = requireInit()) return rc;
    return VgScanVirt(dtb, pattern, patternLen, maxResults, results, found);
}

VG_EXPORT int32_t vgScanPhys(const void* pattern, uint32_t patternLen,
                             uint32_t maxResults, uint64_t* results, uint32_t* found)
{
    if (int rc = requireInit()) return rc;
    return VgScanPhys(pattern, patternLen, maxResults, results, found);
}

VG_EXPORT int32_t vgDumpHandles(uint64_t eprocessPhys,
                                VgHandleEntry* entries, uint32_t maxCount, uint32_t* actualCount)
{
    if (int rc = requireInit()) return rc;
    if (!entries || !actualCount || maxCount == 0) return VG_ERR_INVALID_PARAM;
    if (!g_vg.systemDtb) {
        // System DTB henüz bilinmiyor: once bir surec taramasi yap
        VgProcess tmp[8]; uint32_t n = 0;
        int32_t rc = VgScanProcesses(tmp, 8, &n);
        if (rc != VG_OK || !g_vg.systemDtb) {
            VGERR("API", "Handle cozumlemesi icin once surec taramasi gerekiyor");
            return VG_ERR_NOT_INIT;
        }
    }
    return VgDumpHandles(eprocessPhys, g_vg.systemDtb, entries, maxCount, actualCount);
}

// ---------------------------------------------------------------------------
// v1.5 API — derin introspection
// ---------------------------------------------------------------------------
VG_EXPORT int32_t vgScanThreads(VgThreadInfo* out, uint32_t maxCount, uint32_t* actualCount)
{
    if (int rc = requireInit()) return rc;
    if (!out || !actualCount || maxCount == 0) return VG_ERR_INVALID_PARAM;
    return VgScanThreads(NULL, 0, out, maxCount, actualCount);
}

// v1.6: ÇAĞIRANIN süreç listesiyle thread taraması.
// Kök neden (v1.5'te x4 boş görünüyordu): vgScanThreads kendi iç taramasını
// yapıyordu; o taramanın yürüyüş haritası o anki duruma göre eksik kalırsa
// (ya da başka taramayla yarışırsa) linksVa'lar boş/yanlış oluyor ve
// thread->pid eşlemesi HİÇBİR thread için tutmuyordu (751 thread, hepsi pid=0).
// UI artık kendi taze g_procs listesini verir → eşleme garanti.
VG_EXPORT int32_t vgScanThreads2(const VgProcess* procs, uint32_t nProcs,
                                 VgThreadInfo* out, uint32_t maxCount, uint32_t* actualCount)
{
    if (int rc = requireInit()) return rc;
    if (!out || !actualCount || maxCount == 0) return VG_ERR_INVALID_PARAM;
    if (!procs || !nProcs) return vgScanThreads(out, maxCount, actualCount);
    return VgScanThreads(procs, nProcs, out, maxCount, actualCount);
}

VG_EXPORT int32_t vgDumpHandles2(const VgProcess* target, VgHandleInfo* out,
                                 uint32_t maxCount, uint32_t* actualCount, uint32_t rawMode)
{
    if (int rc = requireInit()) return rc;
    if (!target || !out || !actualCount || maxCount == 0) return VG_ERR_INVALID_PARAM;
    return VgDumpHandles2(NULL, 0, target, out, maxCount, actualCount, rawMode);
}

VG_EXPORT int32_t vgEnumRegions(uint64_t dtb, VgRegionInfo* out,
                                uint32_t maxCount, uint32_t* actualCount)
{
    if (int rc = requireInit()) return rc;
    if (!out || !actualCount || maxCount == 0) return VG_ERR_INVALID_PARAM;
    return VgEnumRegions(dtb, out, maxCount, actualCount);
}

VG_EXPORT int32_t vgSearchVirtEx(uint64_t dtb, const uint8_t* pat, const uint8_t* mask,
                                 uint32_t patLen, uint32_t maxResults,
                                 uint64_t* results, uint32_t* found, uint32_t flags)
{
    if (int rc = requireInit()) return rc;
    return VgSearchVirtEx(dtb, pat, mask, patLen, maxResults, results, found, flags);
}

VG_EXPORT int32_t vgInitKernel(VgKernelInfo* out)
{
    if (int rc = requireInit()) return rc;
    return VgInitKernel(NULL, 0, out);
}

VG_EXPORT int32_t vgGetKernelInfo(VgKernelInfo* out)
{
    if (int rc = requireInit()) return rc;
    return VgGetKernelInfo(out);
}

VG_EXPORT int32_t vgGuardInstall(const VgGuardConfig* cfg, VgGuardState* out)
{
    if (int rc = requireInit()) return rc;
    if (!cfg) return VG_ERR_INVALID_PARAM;
    if (cfg->structSize != sizeof(VgGuardConfig)) {
        VGERR("API", "VgGuardConfig boyutu uyusmuyor (ABI)");
        return VG_ERR_INVALID_PARAM;
    }
    return VgGuardInstall(cfg, out);
}

VG_EXPORT int32_t vgGuardRemove(uint64_t* blockedOut)
{
    if (int rc = requireInit()) return rc;
    return VgGuardRemove(blockedOut);
}

VG_EXPORT int32_t vgGuardStats(VgGuardStats* out)
{
    if (int rc = requireInit()) return rc;
    if (!out) return VG_ERR_INVALID_PARAM;
    return VgGuardGetStats(out);
}

VG_EXPORT int32_t vgGuardSetMode(uint32_t mode)
{
    if (int rc = requireInit()) return rc;
    return VgGuardSetMode(mode);
}

VG_EXPORT int32_t vgGuardSetPrefix(const char* prefix)
{
    if (int rc = requireInit()) return rc;
    return VgGuardSetPrefix(prefix);
}

VG_EXPORT int32_t vgGuardReadTelem(uint64_t telemVa, VgGuardStats* out)
{
    if (int rc = requireInit()) return rc;
    return VgGuardReadTelem(telemVa, out);
}

VG_EXPORT int32_t vgGuardSetMode2(uint64_t telemVa, uint32_t mode)
{
    if (int rc = requireInit()) return rc;
    return VgGuardSetMode2(telemVa, mode);
}

VG_EXPORT int32_t vgGuardSetPrefix2(uint64_t telemVa, const char* prefix)
{
    if (int rc = requireInit()) return rc;
    return VgGuardSetPrefix2(telemVa, prefix);
}
