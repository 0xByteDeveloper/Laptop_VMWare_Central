// ============================================================================
//  vmxgate — core/vg_internal.hpp (yalnızca DLL içi kullanım)
// ============================================================================
#pragma once

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <psapi.h>

#include "../common/vg_types.hpp"
#include "../common/vg_log.hpp"

// ---------------------------------------------------------------------------
// Durum: tek bir vmware-vmx hedefine bağlantı
// ---------------------------------------------------------------------------
struct VgState {
    bool          initialized;
    HANDLE        hVmx;                 // vmware-vmx.exe process handle
    HANDLE        hVmem;                // .vmem dosya modu (askıdaki VM) — NULL değilse dosyadan çalış
    DWORD         vmxPid;
    bool          readOnly;
    wchar_t       vmxImagePath[VG_PATH_LEN];
    wchar_t       vmemFilePath[VG_PATH_LEN];

    // GPA -> host VA doğrusal eşleme
    VgGpaRange    ranges[VG_MAX_GPA_RANGES];
    uint32_t      rangeCount;
    uint64_t      guestRamSize;

    // kalibre edilmiş konuk ofsetleri
    uint32_t      offsDtb;      // KPROCESS+DirectoryTableBase (sabit 0x28)
    uint32_t      offsLinks;    // EPROCESS+ActiveProcessLinks
    uint32_t      offsPid;      // EPROCESS+UniqueProcessId  (= links-8)
    uint32_t      offsName;     // EPROCESS+ImageFileName
    uint32_t      offsPpid;     // EPROCESS+InheritedFromUniqueProcessId
    char          offsetSetName[64];
    bool          offsetsCalibrated;
    bool          forcedOffsets;        // kullanıcı --offs ile zorladı

    uint64_t      systemDtb;    // System (PID 4) DTB'si — kernel VA çevirileri için
    uint32_t      processCount; // son taramadaki süreç sayısı
    int32_t       lastError;

    // v1.5 — kernel keşfi önbelleği (vg_kernel.cpp)
    bool          kernelInit;
    VgKernelInfo  kernel;
    // guard durumu
    VgGuardState  guard;
};

extern VgState g_vg;

// vg_core.cpp — init/shutdown
int  VgInitialize(const VGConfig* cfg);
void VgShutdown(void);

// vg_eprocess.cpp — elle zorlanmış ofsetleri uygular (kalibrasyon atlanır)
void VgForceOffsets(uint32_t links, uint32_t name, uint32_t ppid);

// ---------------------------------------------------------------------------
// vg_vmx.cpp — adım 1-3: yetki + süreç keşfi + açma
// ---------------------------------------------------------------------------
bool VgEnableDebugPrivilege(void);                       // SeDebugPrivilege
int  VgFindVmxProcesses(DWORD* pids, wchar_t (*paths)[VG_PATH_LEN],
                        uint32_t max, uint32_t* found);  // Toolhelp32 taraması
int  VgOpenVmx(DWORD pid, bool readOnly);                // OpenProcess zinciri

// ---------------------------------------------------------------------------
// vg_vmem.cpp — adım 4-5: .vmem bölgesi keşfi + GPA eşlemesi
// ---------------------------------------------------------------------------
int  VgLocateGuestRam(bool relaxed);                     // VirtualQueryEx yürüyüşü
bool VgGpaToHostVa(uint64_t gpa, uint64_t* vaOut);       // deliği de işler

// ---------------------------------------------------------------------------
// vg_phys.cpp — adım 6: konuk fiziksel okuma/yazma
// ---------------------------------------------------------------------------
int  VgReadPhys(uint64_t gpa, void* buffer, uint32_t length);
int  VgWritePhys(uint64_t gpa, const void* buffer, uint32_t length);
bool VgReadPhys64(uint64_t gpa, uint64_t* valueOut);
bool VgReadPhys32(uint64_t gpa, uint32_t* valueOut);

// ---------------------------------------------------------------------------
// vg_pagewalk.cpp — adım 7a: x64 4-düzey sayfa tablosu yürüyüşü
// ---------------------------------------------------------------------------
bool VgVirtToPhys(uint64_t dtb, uint64_t va, uint64_t* gpaOut, uint64_t* pageSizeOut);
int  VgReadVirt(uint64_t dtb, uint64_t va, void* buffer, uint32_t length);
int  VgWriteVirt(uint64_t dtb, uint64_t va, const void* buffer, uint32_t length);

// Sayfa tablosunu gezen callback tabanlı yürüyüş (tarama için)
//   callback(dtb, vaStart, gpaStart, pageSizeBytes, user) -> devam ederse true
bool VgWalkUserPages(uint64_t dtb, bool (*cb)(uint64_t dtb, uint64_t va,
                     uint64_t gpa, uint64_t size, void* user), void* user);

// ---------------------------------------------------------------------------
// vg_eprocess.cpp — adım 7b: süreç keşfi
// ---------------------------------------------------------------------------
int  VgCalibrateOffsets(void);                           // ofset seti seçimi
int  VgScanProcesses(VgProcess* out, uint32_t max, uint32_t* actual);
int  VgDumpHandles(uint64_t eprocessPhys, uint64_t systemDtb,
                   VgHandleEntry* entries, uint32_t max, uint32_t* actual);
int  VgDiagnose(void);                                   // canlı teşhis (PML4/KDBG/tag oylaması)

// ---------------------------------------------------------------------------
// v1.5 — vg_threads.cpp: ETHREAD taraması + alan oylaması
// ---------------------------------------------------------------------------
int  VgScanThreads(const VgProcess* procs, uint32_t nProcs,
                   VgThreadInfo* out, uint32_t max, uint32_t* actual);

// ---------------------------------------------------------------------------
// v1.5 — vg_handles.cpp: kalibre edilmiş handle çözücü (v2)
// ---------------------------------------------------------------------------
int  VgDumpHandles2(const VgProcess* procs, uint32_t nProcs,
                    const VgProcess* target, VgHandleInfo* out, uint32_t max,
                    uint32_t* actual, uint32_t rawMode);

// ---------------------------------------------------------------------------
// v1.5 — vg_regions.cpp: süreç VA uzayı bölge haritası
// ---------------------------------------------------------------------------
int  VgEnumRegions(uint64_t dtb, VgRegionInfo* out, uint32_t max, uint32_t* actual);

// ---------------------------------------------------------------------------
// v1.5 — vg_kernel.cpp: konuk kernel keşfi + CE-GUARD
// ---------------------------------------------------------------------------
int  VgInitKernel(const VgProcess* procs, uint32_t nProcs, VgKernelInfo* out);
int  VgGetKernelInfo(VgKernelInfo* out);
int  VgGuardInstall(const VgGuardConfig* cfg, VgGuardState* out);
int  VgGuardRemove(uint64_t* blockedOut);
int  VgGuardGetStats(VgGuardStats* out);
int  VgGuardSetMode(uint32_t mode);      // v6: 0=izleme, 1=enforce (anında, yeniden kurulum yok)
int  VgGuardSetPrefix(const char* prefix); // v6: engellenecek önek (anında)
// v6 ÇAPRAZ SÜREÇ API — state dosyasındaki telemVa ile (kurmayan süreçten de):
int  VgGuardReadTelem(uint64_t telemVa, VgGuardStats* out);
int  VgGuardSetMode2(uint64_t telemVa, uint32_t mode);
int  VgGuardSetPrefix2(uint64_t telemVa, const char* prefix);

// ---------------------------------------------------------------------------
// vg_scan.cpp — desen tarama
// ---------------------------------------------------------------------------
int  VgScanVirt(uint64_t dtb, const void* pattern, uint32_t patternLen,
                uint32_t maxResults, uint64_t* results, uint32_t* found);
int  VgScanPhys(const void* pattern, uint32_t patternLen,
                uint32_t maxResults, uint64_t* results, uint32_t* found);
// v1.5: maskeli desen (mask[i]=0 -> joker) + transition sayfalar dahil
int  VgSearchVirtEx(uint64_t dtb, const uint8_t* pat, const uint8_t* mask,
                    uint32_t patLen, uint32_t maxResults, uint64_t* results,
                    uint32_t* found, uint32_t includeTransition);
