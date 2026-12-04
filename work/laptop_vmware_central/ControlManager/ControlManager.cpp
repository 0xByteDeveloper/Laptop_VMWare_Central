// ============================================================================
//  ControlManager v2.0 — TAM YETENEK PAKETİ (konsol kontrol aracı)
//  vmxgate3.dll (v6) üzerine inşa — VMware konuğuna SÜRÜCÜSÜZ + HYPERVISOR'SIZ
//  host usermode erişimi. Kaynak + belge:
//  https://github.com/0xByteDeveloper/Laptop_VMWare_Central
//
//  YETENEKLER (her biri bellek yürüyüşüyle — konuğa HİÇBİR şey kurulmaz):
//   [SÜREÇ]
//    pslist              süreç listesi (psscan imza taraması + pslist EPROCESS
//                        ActiveProcessLinks yürüyüşü birleşik; aktif/gizli ayrımı)
//    rename <pid> <ad>   süreç adı değiştirme — EPROCESS ImageFileName (+0x450,
//                        PDB doğrulmalı) + PEB ImagePathName/CommandLine →
//                        taskmgr/ps/explorer her yerde anında görünür
//    psinfo <pid>        süreç detayı: EPROCESS GPA, DTB, PEB, modül listesi
//   [BELLEK]
//    read <pid> <va> [n] süreç belleği OKU (hedefin DTB'siyle 4 düzey sayfa
//                        yürüyüşü; trimlenmiş/standby sayfalar dahil)
//    write <pid> <va> <hex>  süreç belleği YAZ (skor 9999 vb.)
//    scan <pid> <hexpat> süreç belleğinde DESEN TARA
//   [MASAÜSTÜ]  (ekran görüntüsü YOK — RAM'den)
//    windows [pid]       masaüstü görünür pencere listesi: konukta EnumWindows
//                        trap-frame hijack'iyle tetiklenir (hwnd/pid/ad/başlık)
//   [YÜRÜTME]   (calluser paketi — alt yetenekler dahil)
//    call <pid> ...      konuk usermodunda fonksiyon çağır (dll!func + rcx..r9,
//                        string arglar, MessageBoxW dahil) — thread AÇMAZ
//    move <pid> --rva X  MovePlayer ORKESTRASYONU (tek komut, alt adımlar loglu:
//                        PEB→modül→base→fonksiyon VA→mağara→shellcode→hijack)
//    mods <pid>          hedefin modül listesi (PEB → Ldr)
//    frames <pid>        hedefin syscall-park trap frame'leri (probe)
//   [KERNEL]
//    ob                  ObRegisterCallbacks ENVANTERİ (Process/Thread
//                        OBJECT_TYPE->CallbackList yürüyüşü; PsLoadedModuleList
//                        eşleşmesi; ofsetler konuğun KENDİ PDB'sinden)
//    kinfo               kernel keşfi (ntBase, SSDT, PsProcessType, mağaralar)
//   [CE KORUMA]  (v6 guard — eski [1]-[8] menüsü korunur)
//    on|off|prefix|status|watch|install|remove
//
//  NOTLAR:
//   - vmxgate3.dll bu exe'nin yanında olmalıdır.
//   - VM askıda olmalıdır (windows/call/move için): `zbx vm suspend 0` ya da
//     --vmx <vmx-yolu> verildiyse araca vmrun suspend/start kendisi yapar.
//   - PATCHGUARD: SSDT girdi yaması (guard install) saatler içinde 0x109 BSOD
//     tetikleyebilir — VM yeniden başlarsa menüden tekrar kur (~15 sn).
// ============================================================================
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

// ============================================================================
// 1. DLL ABI (vg_types.hpp ile birebir)
// ============================================================================
#pragma pack(push, 8)
struct VGConfig {
    uint32_t structSize, logLevel, vmxPid, readOnly, relaxedScan;
    uint32_t offsLinks, offsName, offsPpid, vmemMode;
    const wchar_t* vmemPath;
};
struct VgGpaRange { uint64_t gpaStart, gpaEnd, hostVa, regionSize; };
struct VgProcess {
    uint64_t eprocessPhys, dtb, linksVa;
    int32_t  pid, ppid, active, reserved;
    char     name[16];
};
struct VGInfo {
    uint32_t structSize, apiVersion, vmxPid, isReadOnly;
    uint64_t vmxProcessHandle;
    wchar_t  vmxImagePath[512], vmemFilePath[512];
    uint32_t gpaRangeCount;
    VgGpaRange gpaRanges[8];
    uint64_t guestRamSize, pciHoleStart, pciHoleEnd;
    uint32_t offsLinks, offsPid, offsName, offsPpid, offsDtb;
    char     offsetSetName[64];
    uint64_t systemDtb;
    uint32_t processCount;
};
struct VgKernelInfo {
    uint32_t structSize;
    uint64_t kpcrVa, idleThreadVa, ntBase, ntEnd, ssdtDescVa, ssdtArrayVa;
    uint32_t ssdtLimit, ssdtEntrySize, ntBuild;
    uint64_t ntOpenProcessVa, zwOpenProcessVa;
    uint32_t openProcessIndex;
    uint64_t ssdtOpenProcessVa;
    uint32_t kthreadProcOff, eprocNameOff;
    uint64_t psProcessTypeVa, obTypeIndexTableVa;
    uint32_t obTypeCount;
    uint8_t  obHeaderCookie, cookieSolved;
    uint64_t kernelCaveVa, dataSlackVa;
    uint32_t kernelCaveLen;
};
struct VgGuardConfig { uint32_t structSize; char namePrefix[8]; uint32_t blockAll, reserved; };
struct VgGuardState {
    uint64_t stubVa, dataVa, ssdtEntryVa, originalEntry;
    uint32_t index, entrySize, installed;
};
struct VgGuardStats {
    uint64_t seenCount, blockedCount;
    uint32_t prefixDword, mode;
    uint64_t lastCallerEprocess, lastDesiredAccess;
};
#pragma pack(pop)

typedef int32_t  (*PFN_vgInit)(const VGConfig*);
typedef void     (*PFN_vgShutdown)(void);
typedef int32_t  (*PFN_vgGetInfo)(VGInfo*);
typedef int32_t  (*PFN_vgReadPhys)(uint64_t, void*, uint32_t);
typedef int32_t  (*PFN_vgWritePhys)(uint64_t, const void*, uint32_t);
typedef int32_t  (*PFN_vgVirt2Phys)(uint64_t, uint64_t, uint64_t*);
typedef int32_t  (*PFN_vgReadVirt)(uint64_t, uint64_t, void*, uint32_t);
typedef int32_t  (*PFN_vgWriteVirt)(uint64_t, uint64_t, const void*, uint32_t);
typedef int32_t  (*PFN_vgScanProcesses)(VgProcess*, uint32_t, uint32_t*);
typedef uint64_t (*PFN_vgGetSystemDtb)(void);
typedef int32_t  (*PFN_vgScanVirt)(uint64_t, const void*, uint32_t, uint32_t, uint64_t*, uint32_t*);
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

static PFN_vgInit            vgInit;
static PFN_vgShutdown        vgShutdown;
static PFN_vgGetInfo         vgGetInfo;
static PFN_vgReadPhys        vgReadPhys;
static PFN_vgWritePhys       vgWritePhys;
static PFN_vgVirt2Phys       vgVirt2Phys;
static PFN_vgReadVirt        vgReadVirt;
static PFN_vgWriteVirt       vgWriteVirt;
static PFN_vgScanProcesses   vgScanProcs;
static PFN_vgGetSystemDtb    vgGetSystemDtb;
static PFN_vgScanVirt        vgScanVirt;
static PFN_vgInitKernel      vgInitKernel;
static PFN_vgGetKernelInfo   vgGetKernelInfo;
static PFN_vgGuardInstall    vgGuardInstall;
static PFN_vgGuardRemove     vgGuardRemove;
static PFN_vgGuardStats      vgGuardStats;
static PFN_vgGuardSetMode    vgGuardSetMode;
static PFN_vgGuardSetPrefix vgGuardSetPrefix;
static PFN_vgGuardReadTelem  vgGuardReadTelem;
static PFN_vgGuardSetMode2  vgGuardSetMode2;
static PFN_vgGuardSetPrefix2 vgGuardSetPrefix2;

// ============================================================================
// 2. küçük sarmalayıcılar
// ============================================================================
static bool rdV(uint64_t dtb, uint64_t va, void* buf, uint32_t len)
{ return vgReadVirt  && vgReadVirt(dtb, va, buf, len) == 0; }
static bool wrV(uint64_t dtb, uint64_t va, const void* buf, uint32_t len)
{ return vgWriteVirt && vgWriteVirt(dtb, va, buf, len) == 0; }
static bool rdP(uint64_t gpa, void* buf, uint32_t len)
{ return vgReadPhys  && vgReadPhys(gpa, buf, len) == 0; }
static bool wrP(uint64_t gpa, const void* buf, uint32_t len)
{ return vgWritePhys && vgWritePhys(gpa, buf, len) == 0; }
static bool v2pOK(uint64_t dtb, uint64_t va)
{ uint64_t g; return vgVirt2Phys && vgVirt2Phys(dtb, va, &g) == 0; }

static bool isUserPtr(uint64_t v)
{ return v >= 0x10000 && v < 0x00007FFFFFFFFFFFull; }
static bool isKernPtr(uint64_t v)
{ return v >= 0xFFFF800000000000ull && v < 0xFFFFFFFFFFFFFFF0ull; }

static void cmHexdump(uint64_t base, const uint8_t* buf, uint32_t len)
{
    for (uint32_t i = 0; i < len; i += 16) {
        printf("  %016llX  ", (unsigned long long)(base + i));
        for (uint32_t j = 0; j < 16; j++) {
            if (i + j < len) printf("%02X ", buf[i + j]);
            else printf("   ");
            if (j == 7) printf(" ");
        }
        printf(" |");
        for (uint32_t j = 0; j < 16 && i + j < len; j++)
            printf("%c", (buf[i + j] >= 0x20 && buf[i + j] < 0x7F) ? buf[i + j] : '.');
        printf("|\n");
    }
}

// "48 8B 0D .." / "488B0D" → baytlar; kaç bayt çözüldüyse *outN'a
static int parseHexBytes(const wchar_t* s, uint8_t* out, int maxOut)
{
    int n = 0; int hi = -1;
    for (const wchar_t* p = s; *p && n < maxOut; p++) {
        int v;
        if (*p >= L'0' && *p <= L'9') v = *p - L'0';
        else if (*p >= L'a' && *p <= L'f') v = *p - L'a' + 10;
        else if (*p >= L'A' && *p <= L'F') v = *p - L'A' + 10;
        else if (*p == L' ' || *p == L',' || *p == L':') { continue; }
        else return -1;
        if (hi < 0) hi = v;
        else { out[n++] = (uint8_t)((hi << 4) | v); hi = -1; }
    }
    if (hi >= 0) { out[n++] = (uint8_t)(hi << 4); }   // yarım bayt → düşük
    return n;
}

static void wideToNarrow(const wchar_t* w, char* out, int cap)
{
    int i = 0;
    for (; w[i] && i < cap - 1; i++) {
        wchar_t c = w[i];
        if (c >= L'A' && c <= L'Z') c += 32;
        out[i] = (c >= 0x20 && c < 0x80) ? (char)c : '?';
    }
    out[i] = 0;
}
static void u16ToNarrow(const uint16_t* w, int wlen, char* out, int cap)
{
    int i = 0;
    for (; i < wlen && i < cap - 1; i++) {
        uint16_t c = w[i];
        out[i] = (c >= 0x20 && c < 0x80) ? (char)c : '?';
    }
    out[i] = 0;
}

// ---- guard durum dosyası (vmxgate4 ile AYNI format + ad → birlikte çalışır) ----
typedef struct _GUARDFILE {
    uint64_t stubVa, dataVa, ssdtEntryVa, originalEntry, ntBase, ssdtArrayVa;
    uint32_t index, entrySize, installed;
    char     prefix[8];
} GUARDFILE;

static void statePath(wchar_t* out, size_t cap)
{
    wchar_t self[MAX_PATH]; GetModuleFileNameW(NULL, self, MAX_PATH);
    wchar_t* s = wcsrchr(self, L'\\'); if (s) *s = 0;
    _snwprintf(out, cap, L"%s\\vmxgate_guard.state", self);
}
static bool stateLoad(GUARDFILE* g)
{
    wchar_t p[MAX_PATH]; statePath(p, MAX_PATH);
    FILE* f = _wfopen(p, L"rb");
    if (!f) return false;
    bool ok = fread(g, sizeof(*g), 1, f) == 1;
    fclose(f);
    return ok && g->installed;
}
static void stateSave(const GUARDFILE* g)
{
    wchar_t p[MAX_PATH]; statePath(p, MAX_PATH);
    FILE* f = _wfopen(p, L"wb");
    if (f) { fwrite(g, sizeof(*g), 1, f); fclose(f); }
}

static void printPrefix4(uint32_t p, char* out5)
{
    out5[0] = (char)(p & 0xFF); out5[1] = (char)((p >> 8) & 0xFF);
    out5[2] = (char)((p >> 16) & 0xFF); out5[3] = (char)((p >> 24) & 0xFF);
    out5[4] = 0;
}

// DTB yalnız süreç taramasından doluyor (eski ders)
static void ensureDtb(void)
{
    if (!vgGetSystemDtb || vgGetSystemDtb()) return;
    static VgProcess tmp[16]; uint32_t n = 0;
    if (vgScanProcs && vgScanProcs(tmp, 16, &n) == 0 && n)
        printf("[i] System DTB hazirlandi (0x%llX, %u surec)\n",
               (unsigned long long)vgGetSystemDtb(), n);
}

// ---- vmrun ile VM askıya al/devam ettir (--vmx verilmişse) ----
static wchar_t g_vmxPath[MAX_PATH];      // --vmx <vmx yolu>
static wchar_t g_vmemPath[512];          // --vmem <.vmem yolu> (dosya modu: askidaki VM)
static bool vmrunWait(const wchar_t* args)
{
    wchar_t vmrun[MAX_PATH] = L"";
    const wchar_t* cands[] = {
        L"C:\\Program Files (x86)\\VMware\\VMware Workstation\\vmrun.exe",
        L"C:\\Program Files (x86)\\VMware\\VMware VIX\\vmrun.exe",
        L"vmrun.exe", NULL };
    for (int i = 0; cands[i] && !vmrun[0]; i++) {
        DWORD a = GetFileAttributesW(cands[i]);
        if (i < 2 ? (a != INVALID_FILE_ATTRIBUTES) : true) wcscpy(vmrun, cands[i]);
    }
    wchar_t cmd[2048];
    _snwprintf(cmd, 2048, L"\"%s\" -T ws %s", vmrun, args);
    STARTUPINFOW si; SECURITY_ATTRIBUTES sa;
    ZeroMemory(&si, sizeof(si)); si.cb = sizeof(si);
    ZeroMemory(&sa, sizeof(sa)); sa.bInheritHandle = FALSE;
    PROCESS_INFORMATION pi; ZeroMemory(&pi, sizeof(pi));
    if (!CreateProcessW(NULL, cmd, NULL, NULL, FALSE,
                        CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) return false;
    WaitForSingleObject(pi.hProcess, 60000);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    return true;
}
static bool vmSuspend(void)
{
    printf("[VM] vmrun suspend: %ls\n", g_vmxPath);
    wchar_t a[MAX_PATH + 32];
    _snwprintf(a, MAX_PATH + 32, L"suspend \"%s\"", g_vmxPath);
    return vmrunWait(a);
}
static bool vmResume(void)
{
    printf("[VM] vmrun start (resume): %ls\n", g_vmxPath);
    wchar_t a[MAX_PATH + 32];
    _snwprintf(a, MAX_PATH + 32, L"start \"%s\"", g_vmxPath);
    return vmrunWait(a);
}

// ============================================================================
// 3. SÜREÇ MOTORU — pslist/psscan + seçim
// ============================================================================
#define CM_MAX_PROCS 1024
static VgProcess g_procs[CM_MAX_PROCS];
static uint32_t g_nProcs = 0;

static bool cmEnsureProcesses(void)
{
    if (g_nProcs) return true;
    uint32_t n = 0;
    if (vgScanProcs(g_procs, CM_MAX_PROCS, &n) != 0 || !n) {
        printf("[HATA] surec taramasi basarisiz (EPROCESS imza + pslist)\n");
        return false;
    }
    g_nProcs = n;
    return true;
}
static bool cmPickProcess(const wchar_t* sel, VgProcess* out)
{
    if (!cmEnsureProcesses()) return false;
    if (sel[0] == L'*') {
        char name[64]; wideToNarrow(sel + 1, name, sizeof(name));
        for (uint32_t i = 0; i < g_nProcs; i++)
            if (_stricmp(g_procs[i].name, name) == 0) { *out = g_procs[i]; return true; }
        for (uint32_t i = 0; i < g_nProcs; i++)
            if (strstr(g_procs[i].name, name)) { *out = g_procs[i]; return true; }
        printf("[HATA] '%s' adli surec bulunamadi\n", name);
        return false;
    }
    uint32_t pid = (uint32_t)wcstoul(sel, NULL, 10);
    for (uint32_t i = 0; i < g_nProcs; i++)
        if ((uint32_t)g_procs[i].pid == pid) { *out = g_procs[i]; return true; }
    printf("[HATA] PID %u konukta bulunamadi\n", pid);
    return false;
}
static const char* cmPidToName(uint32_t pid)
{
    for (uint32_t i = 0; i < g_nProcs; i++)
        if ((uint32_t)g_procs[i].pid == pid) return g_procs[i].name;
    return "?";
}

int cmdPsList(void)
{
    if (!cmEnsureProcesses()) return 1;
    uint32_t act = 0;
    for (uint32_t i = 0; i < g_nProcs; i++) if (g_procs[i].active) act++;
    printf("\nKONUK SURECLERI — %u surec (%u aktif pslist + %u yalnizca psscan)\n",
           g_nProcs, act, g_nProcs - act);
    printf("  %6s %6s %-18s %-6s %-18s %s\n",
           "PID", "PPID", "EPROCESS(GPA)", "AKTIF", "DTB", "AD");
    printf("  ------------------------------------------------------------------\n");
    for (uint32_t i = 0; i < g_nProcs; i++) {
        VgProcess* p = &g_procs[i];
        printf("  %6d %6d 0x%016llX %-6s 0x%016llX %s%s\n",
               p->pid, p->ppid, (unsigned long long)p->eprocessPhys,
               p->active ? "EVET" : "gizli",
               (unsigned long long)p->dtb, p->name,
               p->active ? "" : "   (ActiveProcessLinks'te YOK — sonlanan/gizli)");
    }
    printf("\n[i] Yontem: (a) psscan = 2GB fiziksel RAM'de EPROCESS imzasi "
           "(Type=3+DTB+isim);\n    (b) pslist = System(PID 4) EPROCESS -> "
           "ActiveProcessLinks(+0x2F0) cift baglantili liste yuruyusu.\n"
           "    Iki liste birlesti. TEB/PEB kullanilmadi (yalniz modul "
           "listesi icin PEB okunur).\n");
    return 0;
}

// ============================================================================
// 4. PEB/MODÜL/EXPORT/MAĞARA MOTORU (calluser'dan taşındı + genişletildi)
// ============================================================================
struct CuModule { char name[40]; uint64_t base; uint32_t size; };

// PEB ofseti keşfi: aday taraması + Ldr doğrulaması (PEB+0x3F8 PDB'den bilinir)
static bool cuFindPebAndModules(uint64_t eprocGpa, uint64_t dtb,
                                CuModule* mods, int maxMods, int* nMods,
                                uint64_t* pebOut, uint32_t* pebOffOut)
{
    static const uint32_t tryOffs[] = { 0x3F8, 0x338, 0x360, 0 }; // 1909 PDB + bilinen adaylar
    for (int t = 0; tryOffs[t] || t == 0; t++) {
        uint32_t offBeg = tryOffs[t], offEnd = tryOffs[t];
        if (t > 0 && tryOffs[t] == 0) break;
        for (uint32_t off = offBeg; off < (offEnd + 0x600); off += 8) {
            uint64_t peb = 0;
            if (!rdP(eprocGpa + off, &peb, 8)) continue;
            if (!isUserPtr(peb)) continue;
            uint64_t ldr = 0;
            if (!rdV(dtb, peb + 0x18, &ldr, 8)) continue;
            if (!isUserPtr(ldr)) continue;
            uint64_t head = ldr + 0x10;               // &InLoadOrderModuleList
            uint64_t cur = 0;
            if (!rdV(dtb, head, &cur, 8)) continue;
            CuModule tmp[96]; int n = 0, valid = 0;
            for (int k = 0; k < 96 && isUserPtr(cur) && cur != head; k++) {
                uint64_t dllBase = 0; uint32_t sizeOfImage = 0;
                uint16_t blen = 0; uint64_t bbuf = 0;
                if (!rdV(dtb, cur + 0x30, &dllBase, 8)) break;
                if (!rdV(dtb, cur + 0x40, &sizeOfImage, 4)) break;
                if (!rdV(dtb, cur + 0x58, &blen, 2)) break;
                if (!rdV(dtb, cur + 0x60, &bbuf, 8)) break;
                uint16_t mz = 0;
                if (isUserPtr(dllBase) && rdV(dtb, dllBase, &mz, 2) && mz == 0x5A4D) {
                    CuModule& m = tmp[n];
                    memset(&m, 0, sizeof(m));
                    m.base = dllBase; m.size = sizeOfImage;
                    if (blen > 0 && blen < 78 && isUserPtr(bbuf)) {
                        wchar_t wname[40] = {0};
                        uint32_t rl = blen < 76 ? blen : 76;
                        rdV(dtb, bbuf, wname, rl);
                        wname[rl / 2] = 0;
                        for (int i = 0; i < 39 && wname[i]; i++) {
                            wchar_t c = wname[i];
                            if (c >= L'A' && c <= L'Z') c += 32;
                            m.name[i] = (c >= 0x20 && c < 0x80) ? (char)c : '?';
                        }
                    }
                    n++; valid++;
                }
                uint64_t next = 0;
                if (!rdV(dtb, cur, &next, 8)) break;
                if (next == cur) break;
                cur = next;
            }
            if (valid >= 3) {
                int cp = n < maxMods ? n : maxMods;
                memcpy(mods, tmp, cp * sizeof(CuModule));
                *nMods = cp; *pebOut = peb; *pebOffOut = off;
                return true;
            }
        }
    }
    return false;
}

static int moduleTier2Preference(const char* name)
{
    static const char* prefs[] = { "vmtoolsd.exe", "dwm.exe", "csrss.exe", "sihost.exe",
                                   "taskhostw.exe", "winlogon.exe", "services.exe",
                                   "svchost.exe", "explorer.exe", "ctfmon.exe", NULL };
    for (int i = 0; prefs[i]; i++)
        if (_stricmp(name, prefs[i]) == 0) return i;
    return 100;
}
static bool cuGetModules(const VgProcess* list, uint32_t count, const VgProcess* target,
                         CuModule* mods, int maxMods, int* nMods,
                         char resolvedFrom[40], uint64_t* pebOut)
{
    uint32_t pebOff = 0;
    if (cuFindPebAndModules(target->eprocessPhys, target->dtb, mods, maxMods, nMods, pebOut, &pebOff)) {
        if (resolvedFrom) { strncpy(resolvedFrom, target->name, 39); resolvedFrom[39] = 0; }
        return true;
    }
    const VgProcess* best = NULL; int bestRank = 1 << 30;
    for (uint32_t i = 0; i < count; i++) {
        const VgProcess* p = &list[i];
        if (!p->active || !p->name[0] || p->pid == target->pid) continue;
        int r = moduleTier2Preference(p->name);
        if (r < bestRank) { bestRank = r; best = p; }
    }
    if (best && cuFindPebAndModules(best->eprocessPhys, best->dtb, mods, maxMods, nMods, pebOut, &pebOff)) {
        if (resolvedFrom) { strncpy(resolvedFrom, best->name, 39); resolvedFrom[39] = 0; }
        return true;
    }
    for (uint32_t i = 0; i < count; i++) {
        const VgProcess* p = &list[i];
        if (!p->active || !p->name[0] || p->pid == target->pid) continue;
        if (cuFindPebAndModules(p->eprocessPhys, p->dtb, mods, maxMods, nMods, pebOut, &pebOff)) {
            if (resolvedFrom) { strncpy(resolvedFrom, p->name, 39); resolvedFrom[39] = 0; }
            return true;
        }
    }
    return false;
}

// ---- PE çözümleme (hem konuk usermode hem KERNEL VA uzayı için — dtb geç) ----
static bool cuReadNtHeaders(uint64_t dtb, uint64_t base, int32_t* lfanewOut)
{
    uint16_t mz = 0;
    if (!rdV(dtb, base, &mz, 2) || mz != 0x5A4D) return false;
    int32_t e = 0;
    if (!rdV(dtb, base + 0x3C, &e, 4)) return false;
    if (e <= 0 || e > 0x400) return false;
    uint32_t sig = 0;
    if (!rdV(dtb, base + e, &sig, 4) || sig != 0x00004550) return false;
    uint16_t magic = 0;
    if (!rdV(dtb, base + e + 0x18, &magic, 2) || magic != 0x20B) return false;
    *lfanewOut = e;
    return true;
}

// ---- ntdll/win32u export adina göre RIP coz (syscall ismi — tier-0 secim) ----
static bool cuResolveNtName(uint64_t dtb, uint64_t ntdllBase, uint64_t rip,
                            char* out, size_t outLen)
{
    int32_t e = 0;
    if (!cuReadNtHeaders(dtb, ntdllBase, &e)) return false;
    uint64_t dataDir = ntdllBase + e + 0x18 + 0x70;
    uint32_t expRva = 0, expSize = 0;
    if (!rdV(dtb, dataDir, &expRva, 4) || !rdV(dtb, dataDir + 4, &expSize, 4)) return false;
    if (!expRva) return false;
    uint64_t exp = ntdllBase + expRva;
    uint32_t nFuncs = 0, nNames = 0, aFuncs = 0, aNames = 0, aOrds = 0;
    if (!rdV(dtb, exp + 0x14, &nFuncs, 4)) return false;
    if (!rdV(dtb, exp + 0x18, &nNames, 4)) return false;
    if (!rdV(dtb, exp + 0x1C, &aFuncs, 4)) return false;
    if (!rdV(dtb, exp + 0x20, &aNames, 4)) return false;
    if (!rdV(dtb, exp + 0x24, &aOrds, 4)) return false;
    if (!nFuncs || nFuncs > 32768 || !nNames || nNames > 32768) return false;
    uint32_t* funcs = (uint32_t*)HeapAlloc(GetProcessHeap(), 0, (SIZE_T)nFuncs * 4 + 16);
    uint32_t* names = (uint32_t*)HeapAlloc(GetProcessHeap(), 0, (SIZE_T)nNames * 4 + 16);
    uint16_t* ords  = (uint16_t*)HeapAlloc(GetProcessHeap(), 0, (SIZE_T)nNames * 2 + 16);
    bool ok = false;
    if (funcs && names && ords
        && rdV(dtb, ntdllBase + aFuncs, funcs, nFuncs * 4)
        && rdV(dtb, ntdllBase + aNames, names, nNames * 4)
        && rdV(dtb, ntdllBase + aOrds, ords, nNames * 2)) {
        uint32_t ripRva = (uint32_t)(rip - ntdllBase);
        int best = -1;
        for (uint32_t i = 0; i < nFuncs; i++) {
            if (funcs[i] == 0 || funcs[i] > ripRva) continue;
            if (ripRva - funcs[i] < 0x40 && (best < 0 || funcs[i] > funcs[best])) best = (int)i;
        }
        if (best >= 0) {
            for (uint32_t j = 0; j < nNames; j++) {
                if ((uint32_t)ords[j] != (uint32_t)best) continue;
                char nm[80] = {0};
                if (rdV(dtb, ntdllBase + names[j], nm, 64)) {
                    nm[63] = 0;
                    strncpy(out, nm, outLen - 1);
                    ok = true;
                }
                break;
            }
        }
    }
    if (funcs) HeapFree(GetProcessHeap(), 0, funcs);
    if (names) HeapFree(GetProcessHeap(), 0, names);
    if (ords)  HeapFree(GetProcessHeap(), 0, ords);
    return ok;
}

// export çözümleme — dtb=user DTB → süreç modülü; dtb=systemDtb → ntoskrnl!
static bool cuFindExport(uint64_t dtb, uint64_t base, const char* func,
                         uint64_t* vaOut, uint32_t* rvaOut)
{
    int32_t e = 0;
    if (!cuReadNtHeaders(dtb, base, &e)) return false;
    uint64_t dataDir = base + e + 0x18 + 0x70;
    uint32_t expRva = 0, expSize = 0;
    if (!rdV(dtb, dataDir, &expRva, 4) || !rdV(dtb, dataDir + 4, &expSize, 4)) return false;
    if (!expRva || !expSize) return false;
    uint64_t exp = base + expRva;
    uint32_t nNames = 0, aFuncs = 0, aNames = 0, aOrds = 0;
    if (!rdV(dtb, exp + 0x18, &nNames, 4)) return false;
    if (!rdV(dtb, exp + 0x1C, &aFuncs, 4)) return false;
    if (!rdV(dtb, exp + 0x20, &aNames, 4)) return false;
    if (!rdV(dtb, exp + 0x24, &aOrds, 4)) return false;
    if (!nNames || nNames > 32768) return false;
    for (uint32_t i = 0; i < nNames; i++) {
        uint32_t nameRva = 0;
        if (!rdV(dtb, base + aNames + 4ull * i, &nameRva, 4)) return false;
        char nm[80] = {0};
        if (!rdV(dtb, base + nameRva, nm, 64)) continue;
        nm[63] = 0;
        if (strcmp(nm, func) != 0) continue;
        uint16_t ord = 0;
        if (!rdV(dtb, base + aOrds + 2ull * i, &ord, 2)) return false;
        uint32_t funcRva = 0;
        if (!rdV(dtb, base + aFuncs + 4ull * ord, &funcRva, 4)) return false;
        if (funcRva >= expRva && funcRva < expRva + expSize) return false; // forwarded
        *rvaOut = funcRva; *vaOut = base + funcRva;
        return true;
    }
    return false;
}

// ---- mağara bulucular ----
static bool cuIsDeadFill(const uint8_t* b, uint32_t n)
{
    for (uint32_t i = 0; i < n; i++)
        if (b[i] != 0x00 && b[i] != 0xCC) return false;
    return true;
}
static bool cuIsOurShellcode(const uint8_t* b)
{
    return b[0]==0x48 && b[1]==0xB9  &&  b[10]==0x48 && b[11]==0xBA;
}

// exec mağarası: exec bölüm sonu sıfır-dolgu boşluğu (shellcode buraya)
static bool cuFindCave(uint64_t dtb, const CuModule* mods, int nMods, const char* prefer,
                       uint64_t* caveOut, uint32_t* caveLenOut, char* ownerOut,
                       uint64_t caveForce = 0)
{
    if (caveForce) {
        uint8_t chk[64] = {0};
        if (!rdV(dtb, caveForce, chk, 64)) return false;
        if (!cuIsDeadFill(chk, 64) && !cuIsOurShellcode(chk)) return false;
        *caveOut = caveForce;
        *caveLenOut = 0x260;
        if (ownerOut) strcpy(ownerOut, "--cave (elle)");
        return true;
    }
    for (int pass = 0; pass < 2; pass++) {
        for (int m = 0; m < nMods; m++) {
            const CuModule& mod = mods[m];
            bool isPref = (prefer && _stricmp(mod.name, prefer) == 0);
            if ((pass == 0) != isPref) continue;
            if (!mod.size || mod.size > 0x10000000ull) continue;
            int32_t e = 0;
            if (!cuReadNtHeaders(dtb, mod.base, &e)) continue;
            uint16_t nSec = 0, szOpt = 0;
            if (!rdV(dtb, mod.base + e + 6, &nSec, 2)) continue;
            if (!rdV(dtb, mod.base + e + 0x14, &szOpt, 2)) continue;
            if (!nSec || nSec > 16) continue;
            uint64_t secTab = mod.base + e + 0x18 + szOpt;
            for (uint16_t s = 0; s < nSec; s++) {
                uint8_t sec[40];
                if (!rdV(dtb, secTab + 40ull * s, sec, 40)) continue;
                uint32_t vsize, vaddr, chars;
                memcpy(&vsize, sec + 8, 4);
                memcpy(&vaddr, sec + 12, 4);
                memcpy(&chars, sec + 36, 4);
                if (!(chars & 0x20000000)) continue;
                if (vaddr + vsize > mod.size) continue;
                uint32_t slack = (0x1000 - (vsize & 0xFFF)) & 0xFFF;
                if (slack < 0x260) continue;
                uint64_t slackVa = mod.base + vaddr + vsize;
                uint64_t cave = (slackVa + 15) & ~15ull;
                if (cave + 0x250 > slackVa + slack) continue;
                uint8_t* chk = (uint8_t*)HeapAlloc(GetProcessHeap(), 0, slack);
                if (!chk) continue;
                bool dead = rdV(dtb, slackVa, chk, slack);
                if (dead && !cuIsDeadFill(chk, slack)) {
                    uint32_t off = (uint32_t)(cave - slackVa);
                    dead = (off + 52 <= slack) && cuIsOurShellcode(chk + off);
                }
                HeapFree(GetProcessHeap(), 0, chk);
                if (!dead) continue;
                *caveOut = cave;
                *caveLenOut = (uint32_t)(slackVa + slack - cave);
                if (ownerOut) { strncpy(ownerOut, mod.name, 39); ownerOut[39] = 0; }
                return true;
            }
        }
    }
    return false;
}

// VERİ mağarası: YAZILABİLİR (exec OLMAYAN) bölüm sonu ölü-dolgu — runtime
// tamponu için (EnumWindows sonucu vb.). Sayfa RW olmalı (kodu değil veriyi tutar).
static bool cuFindDataCave(uint64_t dtb, const CuModule* mods, int nMods,
                           uint32_t need, uint64_t* caveOut, uint32_t* caveLenOut,
                           char* ownerOut)
{
    for (int m = 0; m < nMods; m++) {
        const CuModule& mod = mods[m];
        if (!mod.size || mod.size > 0x10000000ull) continue;
        int32_t e = 0;
        if (!cuReadNtHeaders(dtb, mod.base, &e)) continue;
        uint16_t nSec = 0, szOpt = 0;
        if (!rdV(dtb, mod.base + e + 6, &nSec, 2)) continue;
        if (!rdV(dtb, mod.base + e + 0x14, &szOpt, 2)) continue;
        if (!nSec || nSec > 16) continue;
        uint64_t secTab = mod.base + e + 0x18 + szOpt;
        for (uint16_t s = 0; s < nSec; s++) {
            uint8_t sec[40];
            if (!rdV(dtb, secTab + 40ull * s, sec, 40)) continue;
            uint32_t vsize, vaddr, chars;
            memcpy(&vsize, sec + 8, 4);
            memcpy(&vaddr, sec + 12, 4);
            memcpy(&chars, sec + 36, 4);
            bool isW = (chars & 0x80000000) != 0;   // IMAGE_SCN_MEM_WRITE
            bool isX = (chars & 0x20000000) != 0;    // IMAGE_SCN_MEM_EXECUTE
            if (!isW || isX) continue;
            if (vaddr + vsize > mod.size) continue;
            uint32_t slack = (0x1000 - (vsize & 0xFFF)) & 0xFFF;
            if (slack < need) continue;
            uint64_t slackVa = mod.base + vaddr + vsize;
            uint64_t cave = (slackVa + 15) & ~15ull;
            if (cave + need > slackVa + slack) continue;
            uint8_t* chk = (uint8_t*)HeapAlloc(GetProcessHeap(), 0, need);
            if (!chk) continue;
            bool dead = rdV(dtb, cave, chk, need) && cuIsDeadFill(chk, need);
            HeapFree(GetProcessHeap(), 0, chk);
            if (!dead) continue;
            *caveOut = cave;
            *caveLenOut = need;
            if (ownerOut) { strncpy(ownerOut, mod.name, 39); ownerOut[39] = 0; }
            return true;
        }
    }
    return false;
}

// ============================================================================
// 5. TRAP FRAME MOTORU — hedef thread'lerinin syscall-park anları (RAM taraması)
// ============================================================================
struct CuFrame {
    uint64_t ripSlotGpa, rspSlotGpa;
    uint64_t rip, rsp, eflags;
    bool ripInNtdll, ripInWin32u, syscallVerified;
    char ntName[80];
};

static int cuScanFrames(const VgProcess* p, const CuModule* mods, int nMods,
                        CuFrame* out, int maxOut)
{
    VGInfo info;
    if (vgGetInfo(&info) != 0) return -1;
    uint64_t ntdllBase = 0, ntdllEnd = 0, win32uBase = 0, win32uEnd = 0;
    for (int i = 0; i < nMods; i++) {
        if (!_stricmp(mods[i].name, "ntdll.dll")) {
            ntdllBase = mods[i].base;
            ntdllEnd  = mods[i].base + (mods[i].size ? mods[i].size : 0x200000);
        }
        if (!_stricmp(mods[i].name, "win32u.dll")) {
            win32uBase = mods[i].base;
            win32uEnd  = mods[i].base + (mods[i].size ? mods[i].size : 0x100000);
        }
    }
    const uint32_t CHUNK = 1u << 20;
    uint8_t* buf = (uint8_t*)HeapAlloc(GetProcessHeap(), 0, CHUNK + 64);
    if (!buf) return -1;
    int n = 0; uint64_t total = 0;
    printf("[5] Konuk RAM'i KTRAP_FRAME imzasiyla taraniyor ([RIP][CS=33][FL][RSP][SS=2B])...\n");
    for (uint32_t r = 0; r < info.gpaRangeCount && n < maxOut; r++) {
        const VgGpaRange& rg = info.gpaRanges[r];
        uint64_t size = rg.gpaEnd - rg.gpaStart;
        for (uint64_t off = 0; off < size && n < maxOut; off += CHUNK) {
            uint64_t want = size - off < (uint64_t)CHUNK + 64 ? size - off : CHUNK + 64;
            if (!rdP(rg.gpaStart + off, buf, (uint32_t)want)) continue;
            uint64_t lim = (want > CHUNK ? CHUNK : want);
            total += lim;
            if (lim < 40) continue;
            lim -= 40;
            for (uint64_t i = 0; i <= lim && n < maxOut; i += 8) {
                uint64_t rip, cs, efl, rsp, ss;
                memcpy(&rip, buf + i,      8);
                memcpy(&cs,  buf + i + 8,  8);
                memcpy(&efl, buf + i + 16, 8);
                memcpy(&rsp, buf + i + 24, 8);
                memcpy(&ss,  buf + i + 32, 8);
                if (cs != 0x33 || ss != 0x2B) continue;
                if (!isUserPtr(rip) || !isUserPtr(rsp)) continue;
                if (efl == 0 || !(efl & 2) || (efl >> 24) != 0) continue;
                if (!v2pOK(p->dtb, rsp)) continue;   // yığın bu sürece ait mi?
                if (!v2pOK(p->dtb, rip)) continue;
                CuFrame& f = out[n];
                f.rip = rip; f.rsp = rsp; f.eflags = efl;
                f.ripSlotGpa = rg.gpaStart + off + i;
                f.rspSlotGpa = f.ripSlotGpa + 24;
                f.ripInNtdll  = ntdllBase  && rip >= ntdllBase  && rip < ntdllEnd;
                f.ripInWin32u = win32uBase && rip >= win32uBase && rip < win32uEnd;
                f.ntName[0] = 0;
                uint8_t sb[2] = {0, 0};
                f.syscallVerified = rdV(p->dtb, rip - 2, sb, 2) && sb[0] == 0x0F && sb[1] == 0x05;
                n++;
            }
        }
    }
    HeapFree(GetProcessHeap(), 0, buf);
    printf("[5] Tarama: %llu MB, %d aday cerceve (hedef DTB filtresiyle)\n",
           (unsigned long long)(total >> 20), n);
    return n;
}

// ============================================================================
// 6. HIJACK MOTORU — adım 6-9 (call/windows/move ortak omurgası)
// ============================================================================
struct HjArgs {
    uint64_t fnVa;              // çağrılacak fonksiyon (call/move)
    uint64_t rcxV, rdxV, r8V, r9V;
    bool     useCallSeq;        // true: sub rsp/call/add rsp/ret; false: jmp rax
    const uint8_t* extraCode;   // windows: ek kod (callback) — cave'a eklenir
    uint32_t extraLen;
    const uint8_t* payload;     // yazılacak ek veri (metin vb.)
    uint64_t    payloadVa;
    uint32_t    payloadLen;
    const uint8_t* custom;      // TAM ÖZEL kod (emit atlanır — windows paketi)
    uint32_t    customLen;
    CuFrame*    presetFrame;    // doluysa frame taraması atlanır (windows paketi)
    bool     dry;
    bool     yes;
};

static bool hjEmitShellcode(uint8_t* sc, uint32_t* snOut, const HjArgs* H)
{
    uint32_t sn = 0;
    if (H->useCallSeq) {
        // mov rcx,imm64; [mov rdx..r9]; sub rsp,0x28; call fnVa; add rsp,0x28; ret
        sc[sn++] = 0x48; sc[sn++] = 0xB9; memcpy(sc + sn, &H->rcxV, 8); sn += 8;
        sc[sn++] = 0x48; sc[sn++] = 0x83; sc[sn++] = 0xEC; sc[sn++] = 0x28;
        sc[sn++] = 0x48; sc[sn++] = 0xB8; memcpy(sc + sn, &H->fnVa, 8); sn += 8;
        sc[sn++] = 0xFF; sc[sn++] = 0xD0;
        sc[sn++] = 0x48; sc[sn++] = 0x83; sc[sn++] = 0xC4; sc[sn++] = 0x28;
        sc[sn++] = 0xC3;
    } else {
        // mov rcx,imm64; mov rdx,imm64; mov r8,imm64; mov r9,imm64; mov rax,imm64; jmp rax
        sc[sn++] = 0x48; sc[sn++] = 0xB9; memcpy(sc + sn, &H->rcxV, 8); sn += 8;
        sc[sn++] = 0x48; sc[sn++] = 0xBA; memcpy(sc + sn, &H->rdxV, 8); sn += 8;
        sc[sn++] = 0x49; sc[sn++] = 0xB8; memcpy(sc + sn, &H->r8V, 8);  sn += 8;
        sc[sn++] = 0x49; sc[sn++] = 0xB9; memcpy(sc + sn, &H->r9V, 8);  sn += 8;
        sc[sn++] = 0x48; sc[sn++] = 0xB8; memcpy(sc + sn, &H->fnVa, 8); sn += 8;
        sc[sn++] = 0xFF; sc[sn++] = 0xE0;
    }
    *snOut = sn;
    return true;
}

// tam hijack akışı: (donukluk →) frame seç → mağara → yazma → yama
// Dönen: 0=başarılı, 1=hata, 2=dry (yazılmadı)
static int hjRun(const VgProcess* p, CuModule* mods, int nMods, const char* preferDll,
                HjArgs* H, uint64_t dataNeed, uint64_t* dataCaveOut,
                uint64_t caveForce, uint64_t checkSlot)
{
    // donukluk denetimi
    uint64_t t1 = 0, t2 = 0;
    rdV(p->dtb, 0x7FFE0014, &t1, 8);
    Sleep(600);
    rdV(p->dtb, 0x7FFE0014, &t2, 8);
    if (t1 != t2) {
        printf("[2] HATA: konuk SystemTime ilerliyor — VM CALISIYOR.\n");
        printf("    Once askiya alin:  zbx vm suspend 0   (veya araca --vmx <yolu> verin)\n");
        return 1;
    }
    printf("[2] Konuk donmus (SystemTime @0x7FFE0014 sabit) — guvenli\n");

    // eski yama slotu kontrolü (varsa)
    if (checkSlot) {
        uint64_t ripNow = 0, rspNow = 0;
        rdP(checkSlot, &ripNow, 8);
        rdP(checkSlot + 24, &rspNow, 8);
        printf("[P] eski yama slotu GPA 0x%llX: RIP=%llX RSP=%llX %s\n",
               (unsigned long long)checkSlot,
               (unsigned long long)ripNow, (unsigned long long)rspNow,
               (isUserPtr(ripNow) && ripNow) ? "(yama duruyor — frame henuz turulmedi?)"
                                             : "(degismis — frame turuldu)");
    }

    // frame taraması + seçim
    CuFrame Fstor; ZeroMemory(&Fstor, sizeof(Fstor));
    if (H->presetFrame) {
        Fstor = *H->presetFrame;
        printf("[5] ONCEDEN SECILMIS cerceve kullaniliyor (ripSlot GPA 0x%llX)\n",
               (unsigned long long)Fstor.ripSlotGpa);
    } else {
    CuFrame frames[64];
    int nf = cuScanFrames(p, mods, nMods, frames, 64);
    if (nf <= 0) { printf("[HATA] hedefe ait trap frame bulunamadi\n"); return 1; }
    uint64_t ntdllBase = 0, win32uBase = 0;
    for (int i = 0; i < nMods; i++) {
        if (!_stricmp(mods[i].name, "ntdll.dll"))  ntdllBase  = mods[i].base;
        if (!_stricmp(mods[i].name, "win32u.dll")) win32uBase = mods[i].base;
    }
    // seçim: tier0 = ntdll/win32u içinde syscall-doğrulanmış; tier1 = herhangi doğrulanmış
    // tier-0: kendinden tamamlayan syscall parklari (Sleep/MsgWait-zamanli/Peek) —
    //         isim cozumlemesiyle; tier-1: ntdll/win32u; tier-2: herhangi dogrulanmis
    static const char* fastWake[] = { "DelayExecution", "MsgWait", "PeekMessage",
                                      "QueryPerformanceCounter", "GetMessage", NULL };
    int pick = -1;
    for (int tier = 0; tier < 3 && pick < 0; tier++) {
        for (int i = 0; i < nf && pick < 0; i++) {
            if (!frames[i].syscallVerified) continue;
            uint64_t modBase = frames[i].ripInNtdll ? ntdllBase :
                               frames[i].ripInWin32u ? win32uBase : 0;
            if (tier < 2 && !modBase) continue;
            if (tier == 0) {
                if (!frames[i].ntName[0] && modBase)
                    cuResolveNtName(p->dtb, modBase, frames[i].rip, frames[i].ntName, 79);
                bool hit = false;
                for (int k = 0; fastWake[k]; k++)
                    if (strstr(frames[i].ntName, fastWake[k])) { hit = true; break; }
                if (!hit) continue;
            }
            pick = i;
        }
    }
    if (pick < 0) { printf("[HATA] syscall-stub dogrulamali cerceve yok\n"); return 1; }
    if (frames[pick].ntName[0])
        printf("    (park yeri: %s — resume'da kendiliginden uyanir)\n", frames[pick].ntName);
    Fstor = frames[pick];
    }
    CuFrame& F = Fstor;
    printf("[5] SECILEN CERCEVE: ripSlot GPA 0x%llX\n",
           (unsigned long long)F.ripSlotGpa);
    printf("    userRIP=0x%llX userRSP=0x%llX EFLAGS=0x%llX syscall-dogrulama=%s (RIP-2=0F05)\n",
           (unsigned long long)F.rip, (unsigned long long)F.rsp,
           (unsigned long long)F.eflags, F.syscallVerified ? "OK" : "yok");

    // exec mağarası
    uint64_t cave = 0; uint32_t caveLen = 0; char caveOwner[40] = {0};
    if (!cuFindCave(p->dtb, mods, nMods, preferDll, &cave, &caveLen, caveOwner, caveForce)) {
        printf("[6] HATA: exec bolum sonunda 0x260+ bayt olum dolgu bulunamadi\n");
        return 1;
    }
    printf("[6] CODE CAVE: 0x%llX (%u bayt, sahibi: %s exec-sonu olum dolgu)\n",
           (unsigned long long)cave, caveLen, caveOwner);

    // veri mağarası (istendiyse)
    uint64_t dataCave = 0;
    if (dataNeed) {
        char dOwner[40] = {0}; uint32_t dLen = 0;
        if (!cuFindDataCave(p->dtb, mods, nMods, (uint32_t)dataNeed, &dataCave, &dLen, dOwner)) {
            printf("[6] HATA: RW bolum sonu %u bayt veri magarasi bulunamadi\n", (uint32_t)dataNeed);
            return 1;
        }
        printf("[6] VERI CAVE: 0x%llX (%u bayt, sahibi: %s .data-sonu)\n",
               (unsigned long long)dataCave, dLen, dOwner);
        if (dataCaveOut) *dataCaveOut = dataCave;
    }

    // shellcode + ek kod
    uint8_t sc[512]; uint32_t sn = 0;
    if (H->custom && H->customLen) {
        memcpy(sc, H->custom, H->customLen);
        sn = H->customLen;
    } else {
        hjEmitShellcode(sc, &sn, H);
        if (H->extraCode && H->extraLen) memcpy(sc + sn, H->extraCode, H->extraLen);
        sn += (H->extraLen ? H->extraLen : 0);
    }
    if (H->extraCode && H->extraLen) memcpy(sc + sn, H->extraCode, H->extraLen);
    uint32_t totalCode = sn + (H->extraLen ? H->extraLen : 0);
    printf("[7] SHELLCODE (%u bayt):\n    ", totalCode);
    for (uint32_t i = 0; i < totalCode; i++) printf("%02X ", sc[i]);
    printf("\n");
    if (H->dry) { printf("[7] --dry: yazma atlaniyor\n"); return 2; }
    if (!wrV(p->dtb, cave, sc, totalCode)) { printf("[7] HATA: magaraya yazma basarisiz\n"); return 1; }
    if (H->payload && H->payloadLen) {
        if (!wrV(p->dtb, H->payloadVa, H->payload, H->payloadLen)) {
            printf("[7] HATA: ek payload yazilamadi\n"); return 1;
        }
    }
    uint8_t chk[16] = {0};
    if (!rdV(p->dtb, cave, chk, 8) || memcmp(chk, sc, 8) != 0) {
        printf("[7] HATA: shellcode geri okunamadi\n"); return 1;
    }
    printf("[7] yazildi + geri okundu (dogrulandi)\n");

    // yığın paritesi
    uint64_t frameRsp; uint64_t thunkVa = cave + 0x38;
    bool needThunk = false;
    if ((F.rsp & 0xF) == 8) frameRsp = F.rsp;
    else { frameRsp = F.rsp - 8; needThunk = true; }
    printf("[8] userRSP 0x%llX paritesi: %s\n", (unsigned long long)F.rsp,
           needThunk ? "0 (thunk ile duzeltiliyor)" : "8 (temiz)");
    if (needThunk) {
        uint8_t thunk = 0xC3;
        if (!wrV(p->dtb, thunkVa, &thunk, 1) ||
            !wrV(p->dtb, F.rsp - 8, &thunkVa, 8)) {
            printf("[8] HATA: thunk yazilamadi\n"); return 1;
        }
        printf("    [rsp-8] <- thunk 0x%llX (ret duzeltici)\n", (unsigned long long)thunkVa);
    }

    // trap frame yaması
    if (!H->yes) {
        printf("[9] EMIN MISINIZ? Konukta GERCEK bir usermode yurutme tetiklenecek (y/N): ");
        int c = getchar();
        if (c != 'y' && c != 'Y') { printf("    iptal edildi\n"); return 1; }
    }
    uint64_t ripNow = 0, rspNow = 0;
    rdP(F.ripSlotGpa, &ripNow, 8);
    rdP(F.rspSlotGpa, &rspNow, 8);
    if (ripNow != F.rip || rspNow != F.rsp) {
        printf("[9] HATA: slot degerleri degismis — VM gercekten donuk mu?\n"); return 1;
    }
    if (!wrP(F.ripSlotGpa, &cave, 8) || !wrP(F.rspSlotGpa, &frameRsp, 8)) {
        printf("[9] HATA: fiziksel yama yazilamadi\n"); return 1;
    }
    uint64_t ripChk = 0, rspChk = 0;
    rdP(F.ripSlotGpa, &ripChk, 8);
    rdP(F.rspSlotGpa, &rspChk, 8);
    printf("[9] TRAP FRAME YAMASI: RIP 0x%llX -> 0x%llX %s | RSP 0x%llX -> 0x%llX %s\n",
           (unsigned long long)F.rip, (unsigned long long)ripChk,
           ripChk == cave ? "OK" : "!!BOZUK",
           (unsigned long long)F.rsp, (unsigned long long)rspChk,
           rspChk == frameRsp ? "OK" : "!!BOZUK");
    if (ripChk != cave || rspChk != frameRsp) return 1;
    printf("[i] Yama slotu (dogrulama icin): 0x%llX\n", (unsigned long long)F.ripSlotGpa);
    return 0;
}

// ============================================================================
// 7. KOMUTLAR — süreç / bellek / masaüstü / yürütme / kernel
// ============================================================================

// ---- rename: EPROCESS ImageFileName + PEB ImagePathName/CommandLine (her yerde) ----
int cmdRename(const wchar_t* sel, const wchar_t* newname)
{
    if (!cmEnsureProcesses()) return 1;
    VgProcess p;
    if (!cmPickProcess(sel, &p)) return 1;
    char nn[16] = {0};
    wideToNarrow(newname, nn, sizeof(nn));
    size_t nnLen = strlen(nn);
    if (!nnLen || nnLen > 15) { printf("[HATA] yeni ad 1-15 karakter olmali (EPROCESS alani)\n"); return 1; }
    for (size_t i = 0; i < nnLen; i++)
        if (nn[i] == '.' && i != nnLen - 4 && i != 2) { /* serbest */ }

    VGInfo info;
    uint32_t offsName = 0x450;   // bu build'in PDB'sinden (_EPROCESS.ImageFileName)
    if (vgGetInfo(&info) == 0 && info.offsName) offsName = info.offsName;

    printf("HEDEF : %s (PID %d, EPROCESS GPA 0x%llX)\n", p.name, p.pid,
           (unsigned long long)p.eprocessPhys);
    printf("YENI AD: %s\n\n[A] EPROCESS ImageFileName (+0x%X) yaziliyor... ", offsName);
    char eName[16]; memset(eName, 0, 16);
    memcpy(eName, nn, nnLen);
    if (!wrP(p.eprocessPhys + offsName, eName, 16)) {
        printf("[HATA] EPROCESS yazma basarisiz\n"); return 1;
    }
    char chk[16] = {0};
    rdP(p.eprocessPhys + offsName, chk, 16);
    printf("OK (geri okundu: '%s')\n", chk);

    // [B] PEB → ImagePathName / CommandLine (usermod görünenler)
    printf("[B] PEB cozumlendi — ImagePathName/CommandLine (usermod gorunumu) ");
    uint64_t peb = 0; uint32_t pebOff = 0;
    CuModule mods[96]; int nMods = 0;
    bool pebOK = cuFindPebAndModules(p.eprocessPhys, p.dtb, mods, 96, &nMods, &peb, &pebOff);
    wchar_t wnn[16] = {0};
    for (size_t i = 0; i < nnLen && i < 15; i++) wnn[i] = newname[i];
    if (pebOK) {
        printf("(PEB @0x%llX, +0x%X)\n", (unsigned long long)peb, pebOff);
        uint64_t params = 0;
        if (!rdV(p.dtb, peb + 0x20, &params, 8) || !isUserPtr(params)) {
            printf("    ProcessParameters okunamadi — usermod adlari eski kaliyor (kernel adi degisti)\n");
            return 0;
        }
        struct { const char* tag; uint64_t usOff; } us[] = {
            { "ImagePathName", 0x60 }, { "CommandLine", 0x70 } };
        for (int u = 0; u < 2; u++) {
            uint16_t len = 0, maxlen = 0; uint64_t buf = 0;
            rdV(p.dtb, params + us[u].usOff, &len, 2);
            rdV(p.dtb, params + us[u].usOff + 2, &maxlen, 2);
            rdV(p.dtb, params + us[u].usOff + 8, &buf, 8);
            if (!isUserPtr(buf) || !maxlen) { printf("    %s: cozumlenemedi\n", us[u].tag); continue; }
            wchar_t cur[600] = {0};
            uint32_t rd = (uint32_t)(len < 1100 ? len : 1100);
            if (rd) rdV(p.dtb, buf, cur, rd & ~1);
            cur[599] = 0;
            // son '\\' sonrasını yeni adla değiştir (kapasite içi, klasik in-place)
            int cut = -1;
            for (int i = 0; cur[i]; i++) if (cur[i] == L'\\' || cur[i] == L'/') cut = i + 1;
            wchar_t nw[600] = {0};
            int k = 0;
            if (cut > 0) { for (int i = 0; i < cut && k < 590; i++) nw[k++] = cur[i]; }
            for (size_t i = 0; wnn[i] && k < 590; i++) nw[k++] = wnn[i];
            size_t newBytes = (size_t)k * 2;
            if (newBytes + 2 > maxlen) {
                // sığmıyor: yalnız sığan kadar (adı kesme — uzunsa uyar)
                printf("    %s: tamami sigmadi (max %u) — es geçildi\n", us[u].tag, maxlen);
                continue;
            }
            if (!wrV(p.dtb, buf, nw, (uint32_t)newBytes + 2)) {
                printf("    %s: YAZMA basarisiz\n", us[u].tag); continue;
            }
            uint16_t nlen = (uint16_t)newBytes;
            wrV(p.dtb, params + us[u].usOff, &nlen, 2);
            printf("    %s: '%.*ls' -> '%ls'\n", us[u].tag, 60, cur, nw);
        }
    } else {
        printf("— PEB pagefile'da (cozumlenemedi); kernel adi yine de HER YERDE degisti\n");
    }
    printf("\n[OK] AD DEGISTI: '%s' -> '%s' (Gorev Yoneticisi/ps/explorer aninda gormeli)\n",
           p.name, nn);
    printf("[i] EPROCESS ImageFileName: butun kernel tabanli listeler (taskmgr, ps, WMI Win32_Process ad alani);\n");
    printf("    PEB ImagePathName/CommandLine: surecin kendisini sorgulayan usermod araclara karsi.\n");
    printf("[i] ANTICHEAT NOTU: konuk ici bir anti-cheat EPROCESS adini PEB/imza ile karsilastirirsa uyusmazlik gorur.\n");
    return 0;
}

// ---- psinfo: EPROC/DTB/PEB/modüller ----
int cmdPsInfo(const wchar_t* sel)
{
    if (!cmEnsureProcesses()) return 1;
    VgProcess p;
    if (!cmPickProcess(sel, &p)) return 1;
    VGInfo info;
    uint32_t offsName = 0x450, offsPeb = 0x3F8;
    if (vgGetInfo(&info) == 0 && info.offsName) offsName = info.offsName;
    printf("\nSUREC: %s (PID %d, PPID %d)\n", p.name, p.pid, p.ppid);
    printf("  EPROCESS GPA : 0x%llX | DTB(CR3): 0x%llX | active=%d\n",
           (unsigned long long)p.eprocessPhys, (unsigned long long)p.dtb, p.active);
    CuModule mods[96]; int nMods = 0; uint64_t peb = 0; uint32_t pebOff = 0;
    if (cuFindPebAndModules(p.eprocessPhys, p.dtb, mods, 96, &nMods, &peb, &pebOff)) {
        printf("  PEB VA       : 0x%llX (EPROCESS+0x%X)\n", (unsigned long long)peb, pebOff);
        printf("  MODULLER     : %d (PEB -> Ldr -> InLoadOrderModuleList yuruyusu)\n", nMods);
        printf("  %-4s %-18s %-10s %s\n", "#", "BASE", "SIZE", "MODUL");
        for (int i = 0; i < nMods; i++)
            printf("  %-4d 0x%016llX 0x%-8X %s\n", i,
                   (unsigned long long)mods[i].base, mods[i].size, mods[i].name);
    } else {
        printf("  PEB: cozumlenemedi (pagefile'da / tarama disi)\n");
    }
    return 0;
}

// ---- read/write/scan ----
int cmdRead(const wchar_t* sel, const wchar_t* vaS, const wchar_t* lenS)
{
    if (!cmEnsureProcesses()) return 1;
    VgProcess p;
    if (!cmPickProcess(sel, &p)) return 1;
    uint64_t va = _wcstoui64(vaS, NULL, 16);
    uint32_t len = lenS ? (uint32_t)wcstoul(lenS, NULL, 0) : 64;
    if (len > 4096) len = 4096;
    uint8_t* buf = (uint8_t*)HeapAlloc(GetProcessHeap(), 0, len);
    if (!buf) return 1;
    if (!rdV(p.dtb, va, buf, len)) {
        printf("[HATA] okunamadi (sayfa yok / VA gecersiz?) — VA 0x%llX, DTB 0x%llX\n",
               (unsigned long long)va, (unsigned long long)p.dtb);
        HeapFree(GetProcessHeap(), 0, buf); return 1;
    }
    printf("OKU — %s (PID %d) VA 0x%llX, %u bayt (DTB 0x%llX ile 4 duzey sayfa yuruyusu):\n",
           p.name, p.pid, (unsigned long long)va, len, (unsigned long long)p.dtb);
    cmHexdump(va, buf, len);
    HeapFree(GetProcessHeap(), 0, buf);
    return 0;
}
int cmdWrite(const wchar_t* sel, const wchar_t* vaS, const wchar_t* hexS)
{
    if (!cmEnsureProcesses()) return 1;
    VgProcess p;
    if (!cmPickProcess(sel, &p)) return 1;
    uint64_t va = _wcstoui64(vaS, NULL, 16);
    uint8_t bytes[256];
    int n = parseHexBytes(hexS, bytes, sizeof(bytes));
    if (n <= 0) { printf("[HATA] hex desen cozumlenemedi (orn: 0F 10 27 00)\n"); return 1; }
    uint8_t before[256] = {0};
    rdV(p.dtb, va, before, n);
    if (!wrV(p.dtb, va, bytes, n)) {
        printf("[HATA] yazilamadi (VA 0x%llX)\n", (unsigned long long)va); return 1;
    }
    uint8_t after[256] = {0};
    rdV(p.dtb, va, after, n);
    printf("YAZ — %s (PID %d) VA 0x%llX <- %d bayt:\n", p.name, p.pid,
           (unsigned long long)va, n);
    printf("  ONCEKI: "); for (int i = 0; i < n; i++) printf("%02X ", before[i]); printf("\n");
    printf("  YENI   : "); for (int i = 0; i < n; i++) printf("%02X ", after[i]); printf("\n");
    printf("  DOGRULAMA: %s\n", memcmp(before, after, n) == 0 ? "!! DEGISMEMIS" : "DEGISTI (OK)");
    return 0;
}
int cmdPhysRead(const wchar_t* gpaS, const wchar_t* lenS)
{
    uint64_t gpa = _wcstoui64(gpaS, NULL, 16);
    uint32_t len = lenS ? (uint32_t)wcstoul(lenS, NULL, 0) : 64;
    if (len > 4096) len = 4096;
    uint8_t* buf = (uint8_t*)HeapAlloc(GetProcessHeap(), 0, len);
    if (!buf) return 1;
    if (!rdP(gpa, buf, len)) {
        printf("[HATA] fiziksel okunamadi (GPA 0x%llX)\n", (unsigned long long)gpa);
        HeapFree(GetProcessHeap(), 0, buf); return 1;
    }
    printf("FIZIKSEL OKU — GPA 0x%llX, %u bayt:\n", (unsigned long long)gpa, len);
    cmHexdump(gpa, buf, len);
    HeapFree(GetProcessHeap(), 0, buf);
    return 0;
}
int cmdScan(const wchar_t* sel, const wchar_t* patS)
{
    if (!cmEnsureProcesses()) return 1;
    VgProcess p;
    if (!cmPickProcess(sel, &p)) return 1;
    uint8_t pat[64];
    int n = parseHexBytes(patS, pat, sizeof(pat));
    if (n <= 0) { printf("[HATA] desen bos\n"); return 1; }
    uint64_t results[32]; uint32_t found = 0;
    printf("TARA — %s (PID %d), desen (%d bayt), hedef DTB uzayinda...\n", p.name, p.pid, n);
    if (vgScanVirt(p.dtb, pat, n, 32, results, &found) != 0 || !found) {
        printf("[SONUC] eslesme yok\n"); return 0;
    }
    printf("[SONUC] %u eslesme:\n", found);
    for (uint32_t i = 0; i < found; i++)
        printf("  [%2u] VA 0x%016llX\n", i + 1, (unsigned long long)results[i]);
    return 0;
}

// ---- mods / frames ----
int cmdMods(const wchar_t* sel)
{
    if (!cmEnsureProcesses()) return 1;
    VgProcess p;
    if (!cmPickProcess(sel, &p)) return 1;
    CuModule mods[96]; int nMods = 0; uint64_t peb = 0; uint32_t pebOff = 0;
    if (!cuFindPebAndModules(p.eprocessPhys, p.dtb, mods, 96, &nMods, &peb, &pebOff)) {
        printf("[HATA] PEB/modul listesi cozumlenemedi\n"); return 1;
    }
    printf("%s (PID %d, DTB 0x%llX) — PEB @0x%llX (+0x%X), %d modul:\n\n",
           p.name, p.pid, (unsigned long long)p.dtb,
           (unsigned long long)peb, pebOff, nMods);
    printf("  %-4s %-18s %-10s %s\n", "#", "BASE", "SIZE", "MODUL");
    printf("  ----------------------------------------------------------\n");
    for (int i = 0; i < nMods; i++)
        printf("  %-4d 0x%016llX 0x%-8X %s\n", i,
               (unsigned long long)mods[i].base, mods[i].size, mods[i].name);
    return 0;
}
int cmdFrames(const wchar_t* sel)
{
    if (!cmEnsureProcesses()) return 1;
    VgProcess p;
    if (!cmPickProcess(sel, &p)) return 1;
    CuModule mods[96]; int nMods = 0;
    char from[40] = {0}; uint64_t peb = 0;
    if (!cuGetModules(g_procs, g_nProcs, &p, mods, 96, &nMods, from, &peb)) {
        printf("[HATA] modul listesi hicbir surecten cozumlenemedi\n"); return 1;
    }
    CuFrame frames[64];
    int nf = cuScanFrames(&p, mods, nMods, frames, 64);
    if (nf <= 0) { printf("[SONUC] hedefe ait trap frame yok (thread'ler syscall'da parkta degil)\n"); return 0; }
    printf("%d aday cerceve (syscall-park):\n", nf);
    for (int i = 0; i < nf; i++)
        printf("  [%2d] RIP=0x%016llX RSP=0x%016llX syscall=%s ripSlot=0x%llX\n", i,
               (unsigned long long)frames[i].rip, (unsigned long long)frames[i].rsp,
               frames[i].syscallVerified ? "OK" : "-", (unsigned long long)frames[i].ripSlotGpa);
    return 0;
}

// ============================================================================
// 8. MASAÜSTÜ PENCERE LİSTESİ — EnumWindows hijack (ekran görüntüsü YOK)
//    Mekanizma: konuğa hiçbir şey inmez; GUI bir sürecin park etmiş thread'i
//    trap-frame hijack'iyle EnumWindows(cb,0) çağırır; cb (mağaradaki
//    shellcode) görünür her pencereyi hwnd/pid/başlık olarak RW mağaraya yazar.
// ============================================================================
static const uint32_t WENTRY_STRIDE = 0x50;   // [hwnd u64][pid u32][pad][başlık 64B]
static const uint32_t WENTRY_MAX    = 64;

static bool winBuildShellcode(uint64_t cbVa, uint64_t dataVa, uint64_t retSlot,
                              uint64_t enumVa, uint64_t isVisVa, uint64_t getPidVa,
                              uint64_t getTextVa, uint8_t* sc, uint32_t* nOut)
{
    uint32_t n = 0;
    // ---- ana gövde: EnumWindows(cb, 0); sonucu yaz; ret ----
    sc[n++]=0x48; sc[n++]=0xB9; memcpy(sc+n,&cbVa,8); n+=8;            // mov rcx, cb
    sc[n++]=0x48; sc[n++]=0xBA; {uint64_t z=0; memcpy(sc+n,&z,8);} n+=8; // mov rdx, 0
    sc[n++]=0x48; sc[n++]=0x83; sc[n++]=0xEC; sc[n++]=0x28;            // sub rsp,0x28
    sc[n++]=0x48; sc[n++]=0xB8; memcpy(sc+n,&enumVa,8); n+=8;         // mov rax, EnumWindows
    sc[n++]=0xFF; sc[n++]=0xD0;                                        // call rax
    sc[n++]=0x48; sc[n++]=0x83; sc[n++]=0xC4; sc[n++]=0x28;            // add rsp,0x28
    sc[n++]=0x48; sc[n++]=0xB9; memcpy(sc+n,&retSlot,8); n+=8;         // mov rcx, retSlot
    sc[n++]=0x48; sc[n++]=0x89; sc[n++]=0x01;                          // mov [rcx], rax
    sc[n++]=0xC3;                                                      // ret
    // ---- callback: (rcx=hwnd, rdx=lparam) ----
    sc[n++]=0x53;                                                     // push rbx
    sc[n++]=0x57;                                                     // push rdi
    sc[n++]=0x48; sc[n++]=0x8B; sc[n++]=0xF9;                         // mov rdi, rcx
    sc[n++]=0x48; sc[n++]=0x83; sc[n++]=0xEC; sc[n++]=0x28;           // sub rsp,0x28
    sc[n++]=0x48; sc[n++]=0xB8; memcpy(sc+n,&isVisVa,8); n+=8;        // mov rax, IsWindowVisible
    sc[n++]=0x48; sc[n++]=0x8B; sc[n++]=0xCF;                         // mov rcx, rdi
    sc[n++]=0xFF; sc[n++]=0xD0;                                        // call rax
    sc[n++]=0x85; sc[n++]=0xC0;                                        // test eax, eax
    uint32_t jz1 = n; sc[n++]=0x74; sc[n++]=0x00;                      // jz SKIP
    sc[n++]=0x48; sc[n++]=0xBB; memcpy(sc+n,&dataVa,8); n+=8;         // mov rbx, dataVa
    sc[n++]=0x8B; sc[n++]=0x03;                                        // mov eax, [rbx]
    sc[n++]=0x83; sc[n++]=0xF8; sc[n++]=(uint8_t)(WENTRY_MAX-1);      // cmp eax, max-1
    uint32_t jge1 = n; sc[n++]=0x7D; sc[n++]=0x00;                    // jge SKIP
    sc[n++]=0xFF; sc[n++]=0x03;                                        // inc dword [rbx]
    sc[n++]=0x6B; sc[n++]=0xD0; sc[n++]=(uint8_t)WENTRY_STRIDE;       // imul edx, eax, 0x50
    sc[n++]=0x4C; sc[n++]=0x8D; sc[n++]=0x54; sc[n++]=0x13; sc[n++]=0x08; // lea r10,[rbx+rdx+8]
    sc[n++]=0x49; sc[n++]=0x89; sc[n++]=0x3A;                          // mov [r10], rdi
    sc[n++]=0x48; sc[n++]=0xB8; memcpy(sc+n,&getPidVa,8); n+=8;       // mov rax, GetWindowThreadProcessId
    sc[n++]=0x48; sc[n++]=0x8B; sc[n++]=0xCF;                         // mov rcx, rdi
    sc[n++]=0x49; sc[n++]=0x8D; sc[n++]=0x52; sc[n++]=0x08;           // lea rdx, [r10+8]
    sc[n++]=0xFF; sc[n++]=0xD0;                                        // call rax
    sc[n++]=0x48; sc[n++]=0xB8; memcpy(sc+n,&getTextVa,8); n+=8;      // mov rax, GetWindowTextW
    sc[n++]=0x48; sc[n++]=0x8B; sc[n++]=0xCF;                         // mov rcx, rdi
    sc[n++]=0x49; sc[n++]=0x8D; sc[n++]=0x52; sc[n++]=0x10;           // lea rdx, [r10+0x10]
    sc[n++]=0x41; sc[n++]=0xB8; sc[n++]=0x20; sc[n++]=0x00; sc[n++]=0x00; sc[n++]=0x00; // mov r8d, 32
    sc[n++]=0xFF; sc[n++]=0xD0;                                        // call rax
    uint32_t skip = n;
    sc[n++]=0x48; sc[n++]=0x83; sc[n++]=0xC4; sc[n++]=0x28;           // add rsp,0x28
    sc[n++]=0x5F;                                                     // pop rdi
    sc[n++]=0x5B;                                                     // pop rbx
    sc[n++]=0xB8; sc[n++]=0x01; sc[n++]=0x00; sc[n++]=0x00; sc[n++]=0x00; // mov eax, 1
    sc[n++]=0xC3;                                                     // ret
    sc[jz1+1]  = (uint8_t)(skip - (jz1 + 2));
    sc[jge1+1] = (uint8_t)(skip - (jge1 + 2));
    *nOut = n;
    return n < 0x260;
}

int cmdWindows(const wchar_t* selArg, bool yes, bool dry)
{
    if (!cmEnsureProcesses()) return 1;
    printf("==============================================================\n");
    printf(" MASAUSTU PENCERE LISTESI — RAM uzerinden (ekran goruntusu YOK)\n");
    printf("==============================================================\n");
    // tasiyici aday zinciri: dwm -> explorer -> vmtoolsd (+ istenen).
    // Ilk KENDI DTB'siyle modullerini + user32 exportlarini cozumleyen kazanir —
    // biri pagefile'a dustuyse digeri RAM'de kalir; GUI olmayan elenir.
    const wchar_t* cands[4]; int ncands = 0;
    if (selArg && selArg[0]) cands[ncands++] = selArg;
    // NOT: dwm tasiyicisi riskli (kritik kompozisyon thread'i — DWM watchdog'u
    // dwm'i yeniden baslatabiliyor; gozlem 30.11). Explorer tarihsel olarak dayanikli.
    cands[ncands++] = L"*explorer.exe"; cands[ncands++] = L"*dwm.exe";
    cands[ncands++] = L"*vmtoolsd.exe";
    VgProcess p; bool carrierOK = false;
    CuModule mods[96]; int nMods = 0;
    char from[40] = {0}; uint64_t peb = 0;
    uint64_t user32Base = 0, enumVa=0, isVisVa=0, getPidVa=0, getTextVa=0; uint32_t rv=0;
    for (int ci = 0; ci < ncands && !carrierOK; ci++) {
        VgProcess c;
        if (!cmPickProcess(cands[ci], &c)) continue;
        CuModule m2[96]; int nm2 = 0; char f2[40] = {0}; uint64_t peb2 = 0;
        if (!cuGetModules(g_procs, g_nProcs, &c, m2, 96, &nm2, f2, &peb2)) continue;
        uint64_t u32 = 0;
        for (int i = 0; i < nm2; i++)
            if (!_stricmp(m2[i].name, "user32.dll")) u32 = m2[i].base;
        if (!u32) continue;
        uint64_t e1=0,e2=0,e3=0,e4=0;
        if (!cuFindExport(c.dtb, u32, "EnumWindows", &e1, &rv) ||
            !cuFindExport(c.dtb, u32, "IsWindowVisible", &e2, &rv) ||
            !cuFindExport(c.dtb, u32, "GetWindowThreadProcessId", &e3, &rv) ||
            !cuFindExport(c.dtb, u32, "GetWindowTextW", &e4, &rv)) continue;
        p = c; memcpy(mods, m2, (size_t)nm2 * sizeof(CuModule)); nMods = nm2;
        strncpy(from, f2, 39); peb = peb2;
        user32Base = u32; enumVa = e1; isVisVa = e2; getPidVa = e3; getTextVa = e4;
        carrierOK = true;
        printf(" tasiyici surec: %s (PID %d) — EnumWindows trap-frame hijack\n", p.name, p.pid);
        if (_stricmp(from, p.name))
            printf("[i] moduller %s uzerinden cozuldu (sistem DLL'leri ayni VA'da)\n", from);
    }
    if (!carrierOK) {
        printf("[HATA] tasiyici bulunamadi (dwm/explorer/vmtoolsd: modul ya da export\n"
               "       cozumlenemedi — tasiyicilarin PEB'i pagefile'da; oncelikle\n"
               "       VM'i bir sure kullanin ya da baska GUI sureci belirtin)\n");
        return 1;
    }
    printf("[1] user32.dll @0x%llX — export'lar cozuldu:\n", (unsigned long long)user32Base);
    printf("    EnumWindows=0x%llX IsWindowVisible=0x%llX GetWindowThreadProcessId=0x%llX GetWindowTextW=0x%llX\n",
           (unsigned long long)enumVa, (unsigned long long)isVisVa,
           (unsigned long long)getPidVa, (unsigned long long)getTextVa);

    // hijack (donukluk + frame + magaralar + yazma + yama)
    uint64_t need = 8 + (uint64_t)WENTRY_MAX * WENTRY_STRIDE + 8;
    uint8_t sc[512]; uint32_t sn = 0;
    // mağaralar hjRun icinde bulunur; shellcode cbVa = cave+0x90'dan itibaren (gövdeden sonra)
    // 1. GEÇİŞ: mağaraları önden bul (cbVa'yı gömmek için)
    uint64_t t1=0,t2=0;
    rdV(p.dtb, 0x7FFE0014, &t1, 8); Sleep(600); rdV(p.dtb, 0x7FFE0014, &t2, 8);
    if (t1 != t2) {
        printf("[2] HATA: VM CALISIYOR — once askiya al (zbx vm suspend 0 ya da --vmx <yolu>)\n");
        return 1;
    }
    printf("[2] Konuk donmus — guvenli\n");
    // frame taramasi + secim (veri alani yigit fallback'u icin RSP gerekli)
    CuFrame frames[64];
    int nf = cuScanFrames(&p, mods, nMods, frames, 64);
    if (nf <= 0) { printf("[HATA] hedefe ait trap frame yok\n"); return 1; }
    uint64_t ntdllBase=0, win32uBase=0;
    for (int i = 0; i < nMods; i++) {
        if (!_stricmp(mods[i].name, "ntdll.dll"))  ntdllBase  = mods[i].base;
        if (!_stricmp(mods[i].name, "win32u.dll")) win32uBase = mods[i].base;
    }
    static const char* fastWake2[] = { "DelayExecution", "MsgWait", "PeekMessage",
                                       "QueryPerformanceCounter", "GetMessage", NULL };
    int pick = -1;
    for (int tier = 0; tier < 3 && pick < 0; tier++) {
        for (int i = 0; i < nf && pick < 0; i++) {
            if (!frames[i].syscallVerified) continue;
            uint64_t modBase = frames[i].ripInNtdll ? ntdllBase :
                               frames[i].ripInWin32u ? win32uBase : 0;
            if (tier < 2 && !modBase) continue;
            if (tier == 0) {
                if (!frames[i].ntName[0] && modBase)
                    cuResolveNtName(p.dtb, modBase, frames[i].rip, frames[i].ntName, 79);
                bool hit = false;
                for (int k = 0; fastWake2[k]; k++)
                    if (strstr(frames[i].ntName, fastWake2[k])) { hit = true; break; }
                if (!hit) continue;
            }
            pick = i;
        }
    }
    if (pick < 0) { printf("[HATA] syscall-dogrulamali cerceve yok\n"); return 1; }
    CuFrame F = frames[pick];
    if (F.ntName[0]) printf("    (park yeri: %s — resume sonrasi kendiliginden uyanmasi beklenir)\n", F.ntName);
    printf("[5] tasiyici thread cercevesi: RIP=0x%llX RSP=0x%llX (syscall park, slot GPA 0x%llX)\n",
           (unsigned long long)F.rip, (unsigned long long)F.rsp, (unsigned long long)F.ripSlotGpa);

    // exec magarasi
    uint64_t cave=0, dCave=0; uint32_t cLen=0, dLen=0; char cOwner[40]={0}, dOwner[40]={0};
    if (!cuFindCave(p.dtb, mods, nMods, "user32.dll", &cave, &cLen, cOwner, 0)) {
        printf("[HATA] exec magarasi bulunamadi\n");
        return 1;
    }
    // veri alani: once modul .data-sonu magarasi; yoksa thread yigitinin olu bolgesi
    // (RSP-0x4000: asagidaki sayfalar commit — v2p ile dogrulanir)
    char dataWhere[64] = "";
    if (cuFindDataCave(p.dtb, mods, nMods, (uint32_t)need, &dCave, &dLen, dOwner)) {
        _snprintf(dataWhere, 64, "modul .data-sonu (%s)", dOwner);
    } else {
        for (int probe = 0x4000; probe >= 0x1800; probe -= 0x800) {
            uint64_t cand = (F.rsp - probe) & ~0xFull;
            if (v2pOK(p.dtb, cand) && v2pOK(p.dtb, cand + need - 1)) {
                dCave = cand;
                _snprintf(dataWhere, 64, "thread yigiti (RSP-0x%X)", probe);
                break;
            }
        }
    }
    if (!dCave) { printf("[HATA] veri alani bulunamadi (modul + yigit denendi)\n"); return 1; }
    printf("[3] CODE CAVE 0x%llX (%s) | VERI ALANI 0x%llX (%s, %llu bayt)\n",
           (unsigned long long)cave, cOwner, (unsigned long long)dCave, dataWhere,
           (unsigned long long)need);
    uint64_t cbVa = cave + 0x90;                  // gövde ~0x50 bayt — 0x90 güvenli
    uint64_t retSlot = dCave + 8 + (uint64_t)WENTRY_MAX * WENTRY_STRIDE;
    if (!winBuildShellcode(cbVa, dCave, retSlot, enumVa, isVisVa, getPidVa, getTextVa, sc, &sn)) {
        printf("[HATA] shellcode kurulumu (%u bayt) magaraya sigmadi\n", sn); return 1;
    }
    printf("[4] SHELLCODE (%u bayt; govde + callback) yaziliyor... ", sn);
    printf("\n    ");
    for (uint32_t i = 0; i < sn; i++) printf("%02X ", sc[i]);
    printf("\n");
    if (dry) { printf("[4] --dry: yazma/yama atlandi\n"); return 0; }
    uint64_t zero16 = 0;
    if (!wrV(p.dtb, cave, sc, sn) || !wrV(p.dtb, dCave, &zero16, 8) ||
        !wrV(p.dtb, retSlot, &zero16, 8)) {
        printf("[HATA] mağara yazma basarisiz\n"); return 1;
    }
    uint8_t chk8[8] = {0};
    rdV(p.dtb, cave, chk8, 8);
    printf("[4] yazildi (geri okundu: %02X %02X) — sayac ve sonuc yuvasi sifirlandi\n", chk8[0], chk8[1]);

    // frame + yama: HjArgs custom kod ile
    HjArgs H; ZeroMemory(&H, sizeof(H));
    H.custom = sc; H.customLen = sn; H.yes = yes; H.fnVa = enumVa; H.presetFrame = &F;
    int rc = hjRun(&p, mods, nMods, "user32.dll", &H, 0, NULL, 0, 0);
    if (rc == 2) { printf("[i] kuru calistirma tamam\n"); return 0; }
    if (rc != 0) return 1;

    // devam: VM'i çalıştır + sonucu oku
    if (g_vmxPath[0]) vmResume();
    else printf("\n[i] Simdi VM'i devam ettirin:  zbx vm start 0\n"
                "    (frame MsgWait parkta ise fareyi konukta oynatin — mesaj uyanmasi)\n");
    Sleep(2500);
    printf("[5] Sonuc okunuyor (veri mağarasi 0x%llX)...\n", (unsigned long long)dCave);
    for (int tryi = 0; tryi < 200; tryi++) {
        uint32_t cnt = 0; uint64_t retV = 0;
        rdV(p.dtb, dCave, &cnt, 4);
        rdV(p.dtb, retSlot, &retV, 8);
        if (cnt || retV) {
            printf("[5] EnumWindows dondu: %s | pencere sayaci: %u\n",
                   retV ? "TRUE (liste tamam)" : "FALSE (erken kesinti)", cnt);
            struct { uint64_t hwnd; uint32_t pid; uint32_t pad; uint16_t title[32]; } e;
            printf("\n  %-16s %6s  %-18s %s\n", "HWND", "PID", "SUREC", "BASLIK");
            printf("  ----------------------------------------------------------------\n");
            for (uint32_t i = 0; i < cnt && i < WENTRY_MAX; i++) {
                uint64_t ea = dCave + 8 + (uint64_t)i * WENTRY_STRIDE;
                if (!rdV(p.dtb, ea, &e, sizeof(e))) continue;
                char title[70]; u16ToNarrow(e.title, 32, title, sizeof(title));
                for (int k = 0; title[k]; k++) if (title[k] == '?') title[k] = '?';
                printf("  0x%016llX %6u  %-18s %s\n",
                       (unsigned long long)e.hwnd, e.pid, cmPidToName(e.pid), title);
            }
            printf("\n[i] Yontem: konukta HICBIR sey indirilmedi; tasiyici surecin (taşiyci)\n"
                   "    park etmis thread'i EnumWindows'u kendi baglaminda calistirdi;\n"
                   "    sonuc RAM'den (veri mağarasi) okundu. Ekran goruntusu YOK.\n");
            return 0;
        }
        Sleep(700);
    }
    printf("[!] ~2.5 dk'da sonuc olusmadi — thread henuz uyanmadi (mesaj parki olabilir):\n"
           "    konukta fare oynatin / pencere odaklayin. (Yama slotu checkslot ile\n"
           "    dogrulanabilir; veri alani: read *%s 0x%llX 5136)\n", p.name,
           (unsigned long long)dCave);
    return 1;
}

// ============================================================================
// 9. KONUK USERMOD FONKSİYON ÇAĞRISI (calluser paketi — MessageBoxW dahil)
// ============================================================================
int cmdCall(int argc, wchar_t** argv, int argi)
{
    if (argi >= argc) { printf("kullanim: call <pid|*ad> [--dll X] [--func Y] [--rcx 0x..] [--rdxs \"str\"] ...\n"); return 1; }
    const wchar_t* sel = argv[argi++];
    wchar_t dll[64] = L"user32.dll";
    wchar_t func[80] = L"MessageBoxW";
    wchar_t text[160], caption[96];
    wcscpy(text,    L"ControlManager calluser: RAM uzerinden tetiklenen usermode cagri "
                    L"(thread acilmadan, konuga hicbir sey kurulmadan)");
    wcscpy(caption, L"ZaiBridge - yurutme duzlemi");
    uint64_t rcxV=0, rdxV=0, r8V=0, r9V=0, mtype=0x50040;
    uint64_t caveV=0, checkSlot=0, addrV=0, rvaV=0;
    bool haveR[4]={false,false,false,false}, isWide[4]={false,false,false,false};
    wchar_t sArg[4][96] = {{0}};
    bool rawArgs=false, rawAddr=false, rawRva=false, yes=false, dry=false;

    for (; argi < argc; argi++) {
        const wchar_t* a = argv[argi];
        if (!wcscmp(a, L"--dll") && argi+1 < argc) wcsncpy_s(dll, 64, argv[++argi], 63);
        else if (!wcscmp(a, L"--func") && argi+1 < argc) wcsncpy_s(func, 80, argv[++argi], 79);
        else if (!wcscmp(a, L"--text") && argi+1 < argc) wcsncpy_s(text, 160, argv[++argi], 159);
        else if (!wcscmp(a, L"--caption") && argi+1 < argc) wcsncpy_s(caption, 96, argv[++argi], 95);
        else if (!wcscmp(a, L"--type") && argi+1 < argc) mtype = _wcstoui64(argv[++argi], NULL, 16);
        else if (!wcscmp(a, L"--rcx") && argi+1 < argc) { rcxV=_wcstoui64(argv[++argi],NULL,16); rawArgs=true; }
        else if (!wcscmp(a, L"--rdx") && argi+1 < argc) { rdxV=_wcstoui64(argv[++argi],NULL,16); rawArgs=true; }
        else if (!wcscmp(a, L"--r8")  && argi+1 < argc) { r8V =_wcstoui64(argv[++argi],NULL,16); rawArgs=true; }
        else if (!wcscmp(a, L"--r9")  && argi+1 < argc) { r9V =_wcstoui64(argv[++argi],NULL,16); rawArgs=true; }
        else if (!wcsncmp(a, L"--rcx",5) && wcslen(a)==6) { wchar_t m=a[5];
            wcsncpy_s(sArg[0],96,argv[++argi],95); haveR[0]=true; isWide[0]=(m==L'w'); rawArgs=true; }
        else if (!wcsncmp(a, L"--rdx",5) && wcslen(a)==6) { wchar_t m=a[5];
            wcsncpy_s(sArg[1],96,argv[++argi],95); haveR[1]=true; isWide[1]=(m==L'w'); rawArgs=true; }
        else if (!wcsncmp(a, L"--r8",4) && wcslen(a)==5) { wchar_t m=a[4];
            wcsncpy_s(sArg[2],96,argv[++argi],95); haveR[2]=true; isWide[2]=(m==L'w'); rawArgs=true; }
        else if (!wcsncmp(a, L"--r9",4) && wcslen(a)==5) { wchar_t m=a[4];
            wcsncpy_s(sArg[3],96,argv[++argi],95); haveR[3]=true; isWide[3]=(m==L'w'); rawArgs=true; }
        else if (!wcscmp(a, L"--addr") && argi+1 < argc) { addrV=_wcstoui64(argv[++argi],NULL,16); rawAddr=true; }
        else if (!wcscmp(a, L"--rva")  && argi+1 < argc) { rvaV =_wcstoui64(argv[++argi],NULL,16); rawRva=true; }
        else if (!wcscmp(a, L"--cave") && argi+1 < argc) { caveV=_wcstoui64(argv[++argi],NULL,16); }
        else if (!wcscmp(a, L"--checkslot") && argi+1 < argc) { checkSlot=_wcstoui64(argv[++argi],NULL,16); }
        else if (!wcscmp(a, L"--yes") || !wcscmp(a, L"-y")) yes=true;
        else if (!wcscmp(a, L"--dry")) dry=true;
        else { printf("[?] bilinmeyen secenek: %ls\n", a); return 1; }
    }
    char dllA[64]={0}, funcA[80]={0};
    for (int i=0; dll[i] && i<63; i++) dllA[i]=(char)((dll[i]>=L'A'&&dll[i]<=L'Z')?dll[i]+32:dll[i]);
    for (int i=0; func[i] && i<79; i++) funcA[i]=(char)func[i];

    if (!cmEnsureProcesses()) return 1;
    VgProcess p;
    if (!cmPickProcess(sel, &p)) return 1;
    printf("[1] HEDEF: %s (PID %d) EPROCESS GPA 0x%llX DTB 0x%llX\n", p.name, p.pid,
           (unsigned long long)p.eprocessPhys, (unsigned long long)p.dtb);
    CuModule mods[96]; int nMods=0; char from[40]={0}; uint64_t peb=0;
    if (!cuGetModules(g_procs, g_nProcs, &p, mods, 96, &nMods, from, &peb)) {
        printf("[HATA] hicbir surecte PEB/modul listesi cozumlenemedi\n"); return 1; }
    uint64_t dllBase=0;
    for (int i=0;i<nMods;i++) if (!_stricmp(mods[i].name,dllA)) dllBase=mods[i].base;
    if (!dllBase) { printf("[HATA] %s hedefte yuklu degil\n", dllA); return 1; }
    printf("[3] PEB @0x%llX, %d modul; %s @0x%llX\n", (unsigned long long)peb, nMods,
           dllA, (unsigned long long)dllBase);
    uint64_t fnVa=0; uint32_t fnRva=0;
    if (rawAddr) {
        fnVa = addrV;
        if (!isUserPtr(fnVa)) { printf("[HATA] --addr gecersiz usermode VA\n"); return 1; }
        printf("[4] HAM ADRES modu: VA 0x%llX\n", (unsigned long long)fnVa);
    } else if (rawRva) {
        fnVa = dllBase + rvaV; fnRva=(uint32_t)rvaV;
        printf("[4] RVA modu: %s + 0x%llX = 0x%llX\n", dllA, (unsigned long long)rvaV, (unsigned long long)fnVa);
    } else if (!cuFindExport(p.dtb, dllBase, funcA, &fnVa, &fnRva)) {
        printf("[HATA] %s!%s export tablosunda yok (--rva/--addr ile ham adres)\n", dllA, funcA); return 1;
    } else {
        printf("[4] %s!%s = 0x%llX (RVA 0x%X)\n", dllA, funcA, (unsigned long long)fnVa, fnRva);
    }

    // HjArgs: jmp rax kipi + mağara içi string yuvaları (+0x40/+0xA0/+0x100/+0x160)
    HjArgs H; ZeroMemory(&H, sizeof(H));
    H.fnVa = fnVa; H.yes = yes; H.dry = dry; H.useCallSeq = false;
    uint64_t strSlot[4] = { 0, 0, 0, 0 };  // hjRun mağara bulunca dolduracak
    // payload'ı iki aşamalı yaz: önce mağara gerek → hjRun'da custom değil klasik kip:
    // strSlot'u burada çözemeyiz (mağara hjRun'da bulunuyor) → en basit yol:
    // mağarayı önceden biz buluruz, slotları gömeriz, custom koda gerek yok.
    uint64_t t1=0,t2=0;
    rdV(p.dtb, 0x7FFE0014, &t1, 8); Sleep(600); rdV(p.dtb, 0x7FFE0014, &t2, 8);
    if (t1 != t2) { printf("[2] HATA: VM CALISIYOR — once askiya al (zbx vm suspend 0 / --vmx)\n"); return 1; }
    uint64_t cave=0; uint32_t caveLen=0; char owner[40]={0};
    if (!cuFindCave(p.dtb, mods, nMods, dllA, &cave, &caveLen, owner, caveV)) {
        printf("[HATA] exec magarasi yok\n"); return 1; }
    printf("[6] CODE CAVE: 0x%llX (%s)\n", (unsigned long long)cave, owner);
    uint64_t textVa=cave+0x48, capVa=cave+0x128;
    if (!rawArgs) { rcxV=0; rdxV=textVa; r8V=capVa; r9V=mtype; }
    uint64_t slotOf[4] = { cave+0x40, cave+0xA0, cave+0x100, cave+0x160 };
    for (int i=0;i<4;i++) if (haveR[i]) {
        if (i==0) rcxV=slotOf[i]; else if (i==1) rdxV=slotOf[i];
        else if (i==2) r8V=slotOf[i]; else r9V=slotOf[i];
    }
    H.rcxV=rcxV; H.rdxV=rdxV; H.r8V=r8V; H.r9V=r9V;
    // payload'ları yaz
    if (!dry) {
        if (!rawArgs) {
            if (!wrV(p.dtb, textVa, text, (uint32_t)((wcslen(text)+1)*2)) ||
                !wrV(p.dtb, capVa, caption, (uint32_t)((wcslen(caption)+1)*2))) {
                printf("[HATA] metin yazma basarisiz\n"); return 1; }
        }
        for (int i=0;i<4;i++) if (haveR[i]) {
            if (isWide[i]) {
                if (!wrV(p.dtb, slotOf[i], sArg[i], (uint32_t)((wcslen(sArg[i])+1)*2))) return 1;
            } else {
                char ab[96]; int k=0;
                for (; sArg[i][k] && k<94; k++) ab[k]=(char)sArg[i][k];
                ab[k]=0;
                if (!wrV(p.dtb, slotOf[i], ab, k+1)) return 1;
            }
        }
        printf("[7] arguman yuvalari yazildi (metin/diziler magaraya)\n");
    }
    int rc = hjRun(&p, mods, nMods, dllA, &H, 0, NULL, caveV, checkSlot);
    if (rc == 2) { printf("[i] kuru calistirma tamam\n"); return 0; }
    if (rc != 0) return 1;
    if (g_vmxPath[0]) { vmResume(); Sleep(1500); }
    else printf("\nHAZIR — VM'i devam ettirin:  zbx vm start 0\n");
    printf("    Thread usermode'a donerken shellcode -> %s!%s calisacak,\n", dllA, funcA);
    printf("    donuste orijinal akisina kaldigi yerden devam edecek.\n");
    return 0;
}

// ============================================================================
// 10. MovePlayer ORKESTRASYONU — toplu paket (tüm alt yetenekler tek komutta)
// ============================================================================
int cmdMove(int argc, wchar_t** argv, int argi)
{
    if (argi >= argc) {
        printf("kullanim: move <pid|*ad> --rva 0x<MovePlayerRVA> [--rcx 0x<yon>] [--pattern <hexdesen>]\n"
               "               [--addr 0x<VA>] [--yes] [--dry] [--cave 0x..] [--checkslot 0x..]\n"
               "  (RVA/addr/pattern yoksa test_64.exe!MovePlayer EXPORT tablosundan cozulur)\n");
        return 1;
    }
    const wchar_t* sel = argv[argi++];
    uint64_t rvaV=0, addrV=0, caveV=0, checkSlot=0, rcxV=1;
    wchar_t patS[128] = {0};
    bool rawRva=false, rawAddr=false, yes=false, dry=false, havePat=false;
    for (; argi < argc; argi++) {
        const wchar_t* a = argv[argi];
        if (!wcscmp(a, L"--rva") && argi+1 < argc) { rvaV=_wcstoui64(argv[++argi],NULL,16); rawRva=true; }
        else if (!wcscmp(a, L"--addr") && argi+1 < argc) { addrV=_wcstoui64(argv[++argi],NULL,16); rawAddr=true; }
        else if (!wcscmp(a, L"--rcx") && argi+1 < argc) { rcxV=_wcstoui64(argv[++argi],NULL,16); }
        else if (!wcscmp(a, L"--pattern") && argi+1 < argc) { wcsncpy_s(patS,128,argv[++argi],127); havePat=true; }
        else if (!wcscmp(a, L"--cave") && argi+1 < argc) { caveV=_wcstoui64(argv[++argi],NULL,16); }
        else if (!wcscmp(a, L"--checkslot") && argi+1 < argc) { checkSlot=_wcstoui64(argv[++argi],NULL,16); }
        else if (!wcscmp(a, L"--yes") || !wcscmp(a, L"-y")) yes=true;
        else if (!wcscmp(a, L"--dry")) dry=true;
        else { printf("[?] bilinmeyen secenek: %ls\n", a); return 1; }
    }
    if (!cmEnsureProcesses()) return 1;
    VgProcess p;
    if (!cmPickProcess(sel, &p)) return 1;

    printf("==============================================================\n");
    printf(" MovePlayer ORKESTRASYONU — toplu paket (alt yetenekler loglu)\n");
    printf("==============================================================\n");
    printf("[A] HEDEF SUREC: %s (PID %d) EPROCESS GPA 0x%llX DTB 0x%llX\n",
           p.name, p.pid, (unsigned long long)p.eprocessPhys, (unsigned long long)p.dtb);

    printf("[B] PEB -> LDR -> MODUL LISTESI cozumleniyor... ");
    CuModule mods[96]; int nMods=0; char from[40]={0}; uint64_t peb=0;
    if (!cuGetModules(g_procs, g_nProcs, &p, mods, 96, &nMods, from, &peb)) {
        printf("HATA (hicbir surecten PEB cozumlenemedi)\n"); return 1; }
    printf("OK (%d modul, PEB @0x%llX", nMods, (unsigned long long)peb);
    if (_stricmp(from, p.name)) printf(", %s uzerinden", from);
    printf(")\n");
    uint64_t exeBase=0; uint32_t exeSize=0;
    for (int i=0;i<nMods;i++) if (!_stricmp(mods[i].name, p.name)) { exeBase=mods[i].base; exeSize=mods[i].size; }
    if (!exeBase) for (int i=0;i<nMods;i++) if (!_stricmp(mods[i].name,"test_64.exe")) { exeBase=mods[i].base; exeSize=mods[i].size; }
    if (!exeBase) { printf("[B] HATA: oyun modulunun base'i listede yok\n"); return 1; }
    printf("    OYUN MODULU BASE: 0x%llX (boyut 0x%X)\n", (unsigned long long)exeBase, exeSize);

    uint64_t fnVa=0; uint32_t fnRva=0;
    if (rawAddr) {
        fnVa = addrV;
        if (!isUserPtr(fnVa)) { printf("[C] HATA: --addr gecersiz VA\n"); return 1; }
        printf("[C] FONKSIYON VA (ham adres): 0x%llX\n", (unsigned long long)fnVa);
    } else if (rawRva) {
        fnRva = (uint32_t)rvaV; fnVa = exeBase + rvaV;
        printf("[C] FONKSIYON VA: base 0x%llX + RVA 0x%llX = 0x%llX\n",
               (unsigned long long)exeBase, (unsigned long long)rvaV, (unsigned long long)fnVa);
    } else if (havePat) {
        uint8_t pat[64];
        int pn = parseHexBytes(patS, pat, sizeof(pat));
        if (pn <= 0) { printf("[C] HATA: desen cozumlenemedi\n"); return 1; }
        printf("[C] DESEN TARAMASI (%d bayt) hedef DTB uzayinda... ", pn);
        uint64_t res[8]; uint32_t found=0;
        if (vgScanVirt(p.dtb, pat, pn, 8, res, &found) != 0 || !found) {
            printf("eslesme yok\n"); return 1; }
        printf("OK: %u eslesme, ilki 0x%llX\n", found, (unsigned long long)res[0]);
        fnVa = res[0];
    } else {
        uint64_t vE = 0; uint32_t rE = 0;
        if (cuFindExport(p.dtb, exeBase, "MovePlayer", &vE, &rE)) {
            fnRva = rE; fnVa = vE;
            printf("[C] FONKSIYON VA: %s!MovePlayer EXPORT cozumlemesiyle = 0x%llX (RVA 0x%X)\n",
                   p.name, (unsigned long long)vE, rE);
        } else {
            printf("[C] HATA: --rva / --addr / --pattern verilmedi ve MovePlayer export'ta yok\n");
            return 1;
        }
    }

    printf("[D] TRAP FRAME: hedef thread'lerinin syscall-park anlari taranacak\n");
    printf("[E] CODE CAVE + [F] SHELLCODE + [G] HIJACK (hjRun icinde)\n");
    HjArgs H; ZeroMemory(&H, sizeof(H));
    H.fnVa = fnVa; H.rcxV = rcxV; H.useCallSeq = true; H.yes = yes; H.dry = dry;
    printf("    yon argumani: rcx=0x%llX | cagri: sub rsp,0x28; call MovePlayer; add rsp,0x28; ret\n",
           (unsigned long long)rcxV);
    int rc = hjRun(&p, mods, nMods, p.name, &H, 0, NULL, caveV, checkSlot);
    if (rc == 2) { printf("[i] kuru calistirma tamam\n"); return 0; }
    if (rc != 0) return 1;
    if (g_vmxPath[0]) {
        printf("[H] VM devam ettiriliyor...\n");
        vmResume();
        printf("[H] Uyandirma: oyun penceresine odak verirseniz (mesaj parki) thread hemen uyanir.\n");
    } else {
        printf("[H] VM'i devam ettirin:  zbx vm start 0\n");
        printf("    (thread MsgWait parkindaysa oyuna odak + tek girdi — bkz. --checkslot ile dogrulama)\n");
    }
    return 0;
}

// ============================================================================
// 11. ObRegisterCallbacks ENVANTERİ — konuğun KENDİ PDB'sinden ofsetlerle
//     _OBJECT_TYPE.CallbackList = +0xC8 (ntkrnlmp.pdb, build 18363 doğrulamalı)
//     _OB_CALLBACK (CALLBACK_ENTRY_ITEM): Ops@+0x10 Active@+0x14 Entry@+0x18
//       ObjectType@+0x20 Pre@+0x28 Post@+0x30  (Win7-10 değişmedi — RE kaynak)
//     _KLDR_DATA_TABLE_ENTRY: DllBase@+0x30 SizeOfImage@+0x40 BaseDllName@+0x58
// ============================================================================
#define OB_CALLBACKLIST_OFF   0xC8    // _OBJECT_TYPE::CallbackList (PDB)
#define OB_ITEM_OPS_OFF      0x10
#define OB_ITEM_ACTIVE_OFF   0x14
#define OB_ITEM_CENTRY_OFF   0x18
#define OB_ITEM_OBJTYPE_OFF  0x20
#define OB_ITEM_PRE_OFF      0x28
#define OB_ITEM_POST_OFF     0x30
#define OB_CENTRY_ALT_OFF    0x10    // CALLBACK_ENTRY::Altitude (UNICODE_STRING)

struct KMod { uint64_t base, size; char name[40]; };
static KMod g_kmods[256]; static int g_nKMods = 0;
static VgKernelInfo g_kinfo; static bool g_kinfoInit = false;

static bool cmInitKernel(void)
{
    if (g_kinfoInit) return true;
    ensureDtb();
    if (vgInitKernel && vgInitKernel(&g_kinfo) == 0) { g_kinfoInit = true; return true; }
    printf("[HATA] kernel kesfi basarisiz (vgInitKernel)\n");
    return false;
}

static bool cmKernelPtrValue(const char* exportName, uint64_t* valueOut)
{
    uint64_t va = 0; uint32_t rva = 0;
    uint64_t sdtb = vgGetSystemDtb();
    if (!sdtb || !cmInitKernel()) return false;
    if (!cuFindExport(sdtb, g_kinfo.ntBase, exportName, &va, &rva)) return false;
    return rdV(sdtb, va, valueOut, 8) && isKernPtr(*valueOut);
}

static int cmLoadKernelModules(void)
{
    if (g_nKMods) return g_nKMods;
    uint64_t headVa = 0;
    if (!cmKernelPtrValue("PsLoadedModuleList", &headVa)) {
        // PsLoadedModuleList export'u doğrudan LIST_ENTRY head'idir (değer değil)
        uint64_t sdtb = vgGetSystemDtb(); uint64_t va=0; uint32_t rva=0;
        if (!cuFindExport(sdtb, g_kinfo.ntBase, "PsLoadedModuleList", &va, &rva)) return 0;
        headVa = va;
    }
    uint64_t sdtb = vgGetSystemDtb();
    uint64_t cur = 0;
    rdV(sdtb, headVa, &cur, 8);               // head->Flink
    for (int i = 0; i < 256 && isKernPtr(cur) && cur != headVa; i++) {
        uint64_t dllBase = 0, sizeOfImage = 0, nameBuf = 0;
        uint16_t nlen = 0;
        rdV(sdtb, cur + 0x30, &dllBase, 8);
        rdV(sdtb, cur + 0x40, &sizeOfImage, 4);
        rdV(sdtb, cur + 0x58, &nlen, 2);
        rdV(sdtb, cur + 0x60, &nameBuf, 8);
        if (isKernPtr(dllBase)) {
            KMod& m = g_kmods[g_nKMods];
            m.base = dllBase; m.size = sizeOfImage; m.name[0] = 0;
            if (nlen && nlen < 78 && isKernPtr(nameBuf)) {
                wchar_t w[40] = {0};
                uint32_t rl = nlen < 76 ? nlen : 76;
                rdV(sdtb, nameBuf, w, rl); w[rl/2] = 0;
                wideToNarrow(w, m.name, sizeof(m.name));
            }
            g_nKMods++;
        }
        uint64_t next = 0;
        if (!rdV(sdtb, cur, &next, 8) || next == cur) break;
        cur = next;
    }
    return g_nKMods;
}

static bool cmModResolve(uint64_t va, char* out, int cap)
{
    if (!cmLoadKernelModules()) return false;
    for (int i = 0; i < g_nKMods; i++) {
        if (va >= g_kmods[i].base && va < g_kmods[i].base + (g_kmods[i].size ? g_kmods[i].size : 0x100000)) {
            _snprintf(out, cap, "%s+0x%llX", g_kmods[i].name,
                      (unsigned long long)(va - g_kmods[i].base));
            return true;
        }
    }
    return false;
}

int cmdOb(void)
{
    if (!cmEnsureProcesses()) return 1;
    if (!cmInitKernel()) return 1;
    uint64_t sdtb = vgGetSystemDtb();
    printf("==============================================================\n");
    printf(" ObRegisterCallbacks ENVANTERI (konuk RAM'den, salt-okunur)\n");
    printf("==============================================================\n");
    // PsProcessType: vgInitKernel ADRESI veriyor olabilir — degiskeni kendimize deref et
    uint64_t procType = 0;
    bool procOK = cmKernelPtrValue("PsProcessType", &procType);
    if (!procOK && isKernPtr(g_kinfo.psProcessTypeVa)) {
        uint64_t sdtb0 = vgGetSystemDtb();
        if (rdV(sdtb0, g_kinfo.psProcessTypeVa, &procType, 8) && isKernPtr(procType)) procOK = true;
    }
    if (procOK) printf("[1] ntoskrnl @0x%llX | PsProcessType(OBJECT_TYPE) = 0x%llX\n",
                       (unsigned long long)g_kinfo.ntBase, (unsigned long long)procType);
    else printf("[1] PsProcessType cozumlenemedi\n");
    uint64_t threadType = 0;
    if (!cmKernelPtrValue("PsThreadType", &threadType))
        printf("[1] PsThreadType cozumlenemedi (yalniz Process taranacak)\n");
    else
        printf("[1] PsThreadType(OBJECT_TYPE) = 0x%llX\n", (unsigned long long)threadType);
    int nMod = cmLoadKernelModules();
    printf("[2] kernel modul listesi: %d modul (PsLoadedModuleList yuruyusu — eslesme icin)\n", nMod);

    struct { const char* tag; uint64_t obj; } types[2] = {
        { "Process", procOK ? procType : 0 },
        { "Thread",  threadType } };
    for (int t = 0; t < 2; t++) {
        if (!isKernPtr(types[t].obj)) continue;
        uint64_t obj = types[t].obj;
        // dogrulama: OBJECT_TYPE.Name == "Process"/"Thread" (+0x10 UNICODE_STRING)
        uint16_t nlen = 0; uint64_t nbuf = 0;
        rdV(sdtb, obj + 0x10, &nlen, 2);
        rdV(sdtb, obj + 0x18, &nbuf, 8);
        wchar_t tname[24] = {0};
        if (nlen && nlen < 44 && isKernPtr(nbuf)) { rdV(sdtb, nbuf, tname, nlen < 44 ? nlen : 44); tname[21] = 0; }
        printf("\n=== [%ls] OBJECT_TYPE @0x%llX (ad: '%ls', dogrulama %s) ===\n",
               t < 2 ? (t == 0 ? L"Process" : L"Thread") : L"?",
               (unsigned long long)obj, tname,
               ((t == 0 && wcsncmp(tname, L"Process", 7) == 0) ||
                (t == 1 && wcsncmp(tname, L"Thread", 6) == 0)) ? "OK" : "UYUSMADI");
        uint64_t head = obj + OB_CALLBACKLIST_OFF;
        uint64_t fl = 0, bl = 0;
        rdV(sdtb, head, &fl, 8);
        rdV(sdtb, head + 8, &bl, 8);
        printf("    CallbackList @+0x%X: Flink=0x%llX Blink=0x%llX",
               OB_CALLBACKLIST_OFF, (unsigned long long)fl, (unsigned long long)bl);
        if (fl == head && bl == head) {
            printf(" → BOS LISTE (kayitli callback yok — yapi dogrulandi: Flink==Blink==self)\n");
            continue;
        }
        if (!isKernPtr(fl) || !isKernPtr(bl)) { printf(" → GECERSIZ (yapi bulunamiyor)\n"); continue; }
        printf("\n");
        uint64_t cur = fl; int n = 0;
        for (; cur != head && isKernPtr(cur) && n < 32; n++) {
            uint32_t ops = 0, active = 0;
            uint64_t centry = 0, objType = 0, pre = 0, post = 0;
            rdV(sdtb, cur + OB_ITEM_OPS_OFF, &ops, 4);
            rdV(sdtb, cur + OB_ITEM_ACTIVE_OFF, &active, 4);
            rdV(sdtb, cur + OB_ITEM_CENTRY_OFF, &centry, 8);
            rdV(sdtb, cur + OB_ITEM_OBJTYPE_OFF, &objType, 8);
            rdV(sdtb, cur + OB_ITEM_PRE_OFF, &pre, 8);
            rdV(sdtb, cur + OB_ITEM_POST_OFF, &post, 8);
            printf("  [%d] OB_CALLBACK @0x%llX  tip-dogrulama: %s\n",
                   n + 1, (unsigned long long)cur, objType == obj ? "OK (ObjectType geri isaret ediyor)" : "UYUSMADI");
            printf("      Operations: %s%s (%u) | Active: %u\n",
                   (ops & 1) ? "CREATE" : "", (ops & 2) ? " DUPLICATE" : "", ops, active);
            char preM[64] = "cozulmedi", postM[64] = "cozulmedi";
            bool okPre = cmModResolve(pre, preM, sizeof(preM));
            bool okPost = cmModResolve(post, postM, sizeof(postM));
            printf("      PreOperation : 0x%llX  %s%s\n", (unsigned long long)pre, preM,
                   okPre ? "" : "  (modul listesinde YOK — dogrulanmamis)");
            if (post) printf("      PostOperation: 0x%llX  %s%s\n", (unsigned long long)post, postM,
                             okPost ? "" : "  (modul listesinde YOK — dogrulanmamis)");
            else      printf("      PostOperation: NULL (kayit yok — Pre calisiyor)\n");
            if (isKernPtr(centry)) {
                uint16_t alen = 0; uint64_t abuf = 0;
                rdV(sdtb, centry + OB_CENTRY_ALT_OFF, &alen, 2);
                rdV(sdtb, centry + OB_CENTRY_ALT_OFF + 8, &abuf, 8);
                if (alen && alen < 80 && isKernPtr(abuf)) {
                    char alt[48] = {0};
                    rdV(sdtb, abuf, alt, alen < 46 ? alen : 46);
                    alt[alen < 46 ? alen : 46] = 0;
                    printf("      Altitude    : %s\n", alt);
                }
            }
            uint64_t next = 0;
            if (!rdV(sdtb, cur, &next, 8) || next == cur) break;
            cur = next;
        }
        printf("\n  TOPLAM: %d kayitli ObRegisterCallbacks kaydi\n", n);
    }
    printf("\n[i] Yontem: host'tan salt-okunur yuruyus — konukta kod calistirilmadi,\n"
           "    kayit degistirilmedi. Ofsetler konugun KENDI ntkrnlmp.pdb'sinden\n"
           "    (CallbackList +0xC8) ve Win7-10 sabit OB_CALLBACK duzeninden.\n"
           "    RAM okuma kayit VARSA listeyi gosterir; CAGRIYI gormek icin ekstra\n"
           "    yurutme-olay katmani gerekir (WinDbg/EPT) — salt-okuma cagriyi gormez.\n");
    return 0;
}

int cmdKInfo(void)
{
    if (!cmInitKernel()) return 1;
    printf("KERNEL KESIF (vgInitKernel zinciri: KPCR->KTHREAD->ntoskrnl->SSDT)\n");
    printf("  ntBase        : 0x%llX\n", (unsigned long long)g_kinfo.ntBase);
    printf("  ntEnd         : 0x%llX\n", (unsigned long long)g_kinfo.ntEnd);
    printf("  ntBuild       : %u\n", g_kinfo.ntBuild);
    printf("  KPCR          : 0x%llX\n", (unsigned long long)g_kinfo.kpcrVa);
    printf("  SSDT dizisi   : 0x%llX (%u girdi, %u bayt/girdi)\n",
           (unsigned long long)g_kinfo.ssdtArrayVa, g_kinfo.ssdtLimit, g_kinfo.ssdtEntrySize);
    printf("  NtOpenProcess : 0x%llX (SSDT[%u])\n",
           (unsigned long long)g_kinfo.ssdtOpenProcessVa, g_kinfo.openProcessIndex);
    printf("  PsProcessType : 0x%llX (OBJECT_TYPE 'Process')\n",
           (unsigned long long)g_kinfo.psProcessTypeVa);
    printf("  ObTypeIndexTable: 0x%llX (%u tip)\n",
           (unsigned long long)g_kinfo.obTypeIndexTableVa, g_kinfo.obTypeCount);
    printf("  kernel cave   : 0x%llX (%u bayt) | data slack: 0x%llX\n",
           (unsigned long long)g_kinfo.kernelCaveVa, g_kinfo.kernelCaveLen,
           (unsigned long long)g_kinfo.dataSlackVa);
    return 0;
}

// ============================================================================
// 12. CE KORUMA (v6 guard — v1 ControlManager'dan aynen)
// ============================================================================
static char g_pfx[8] = "chea";
static GUARDFILE gf;
static bool gfLoaded = false;

static void guardMenu(void)
{
    bool have = gfLoaded;
menu_again:
    printf("\n  --- CE KORUMA (v6 guard) ---\n");
    printf("  Guard: %s | Oenek: '%s'\n", have ? "KURULU" : "KURULU DEGIL", have ? gf.prefix : g_pfx);
    printf("  [1] KORUMA ACIK    [2] KORUMA KAPALI (izleme surer)  [3] Oenek degistir\n");
    printf("  [4] Durum + istatistik  [5] Canli izleme  [6] Guard KUR  [7] KALDIR  [8] Geri\n");
    printf("  Secim: ");
    char line[64] = {0};
    if (!fgets(line, sizeof(line), stdin)) return;
    int sel = atoi(line);
    if (sel == 1 || sel == 2 || sel == 4) ensureDtb();
    if (sel == 1) {
        if (!have) { printf("  [!] Once KUR (6)\n"); goto menu_again; }
        uint32_t cur = 0;
        uint64_t ssdtArray = gf.ssdtEntryVa - (uint64_t)gf.entrySize * gf.index;
        uint64_t expected = ((gf.stubVa - ssdtArray) << 4) | (gf.originalEntry & 0xF);
        if (!(vgReadVirt && vgGetSystemDtb() &&
              vgReadVirt(vgGetSystemDtb(), gf.ssdtEntryVa, &cur, 4) == 0 &&
              gf.entrySize == 4 && cur == (uint32_t)expected)) {
            printf("  [!] GUARD OLMUS (reboot/PatchGuard) — tekrar KUR (6)\n"); goto menu_again;
        }
        if (vgGuardSetPrefix2(gf.dataVa, g_pfx) == 0 && vgGuardSetMode2(gf.dataVa, 1) == 0)
            printf("  [OK] KORUMA ACIK — '%s' onekli surecler ACCESS_DENIED aliyor\n", g_pfx);
    } else if (sel == 2) {
        if (!have) { printf("  [!] Once KUR (6)\n"); goto menu_again; }
        if (vgGuardSetMode2(gf.dataVa, 0) == 0)
            printf("  [OK] KORUMA KAPALI — izleme modu (kimse engellenmiyor, hepsi sayiliyor)\n");
    } else if (sel == 3) {
        printf("  Yeni oenek (1-4 harf, orn chea/zzzz/expl): ");
        char p[16] = {0};
        if (fgets(p, sizeof(p), stdin)) {
            size_t L = strlen(p); while (L && (p[L-1]=='\n'||p[L-1]=='\r')) p[--L]=0;
            if (L) {
                char np[8] = {0};
                for (size_t i=0;i<L&&i<4;i++) np[i]=p[i];
                if (have && vgGuardSetPrefix2(gf.dataVa, np)==0) {
                    strcpy(gf.prefix, np); gfLoaded = true;
                }
                strcpy(g_pfx, np);
                printf("  [OK] Oenek: '%s'\n", np);
            }
        }
    } else if (sel == 4) {
        if (!have) { printf("  [!] Kurulu guard yok\n"); goto menu_again; }
        ensureDtb();
        VgGuardStats st; ZeroMemory(&st, sizeof(st));
        vgGuardReadTelem(gf.dataVa, &st);
        char p4[5]; printPrefix4(st.prefixDword, p4);
        printf("  Guard: SSDT[%u] @0x%llX | telem 0x%llX\n", gf.index,
               (unsigned long long)gf.ssdtEntryVa, (unsigned long long)gf.dataVa);
        printf("  Oenek '%s' | Mod %u (%s)\n", p4, st.mode,
               st.mode ? "ENFORCE" : "IZLEME");
        printf("  Gorulen: %llu | Engellenen: %llu\n",
               (unsigned long long)st.seenCount, (unsigned long long)st.blockedCount);
        printf("  Son cagiran EPROCESS: 0x%llX | Son erisim: 0x%llX\n",
               (unsigned long long)st.lastCallerEprocess, (unsigned long long)st.lastDesiredAccess);
    } else if (sel == 5) {
        if (!have) { printf("  [!] Kurulu guard yok\n"); goto menu_again; }
        ensureDtb();
        printf("  [WATCH] Ctrl+C ile cikin\n");
        uint64_t lS=(uint64_t)-1,lC=0;
        for (;;) {
            VgGuardStats st; ZeroMemory(&st, sizeof(st));
            vgGuardReadTelem(gf.dataVa, &st);
            if (st.seenCount != lS || st.blockedCount != lC) {
                SYSTEMTIME tm; GetLocalTime(&tm);
                printf("  [%02u:%02u:%02u] gorulen=%llu engellenen=%llu | cagiran=0x%llX | erisim=0x%llX\n",
                       tm.wHour, tm.wMinute, tm.wSecond,
                       (unsigned long long)st.seenCount, (unsigned long long)st.blockedCount,
                       (unsigned long long)st.lastCallerEprocess,
                       (unsigned long long)st.lastDesiredAccess);
                lS=st.seenCount; lC=st.blockedCount;
            }
            Sleep(700);
        }
    } else if (sel == 6) {
        VgGuardConfig gc; ZeroMemory(&gc, sizeof(gc));
        gc.structSize = sizeof(gc);
        strncpy(gc.namePrefix, g_pfx, 7);
        VgGuardState st; ZeroMemory(&st, sizeof(st));
        printf("  [..] Kernel kesif + kurulum (10-40 sn)...\n");
        if (vgGuardInstall(&gc, &st) != 0) { printf("  [HATA] kurulum basarisiz\n"); goto menu_again; }
        gf.stubVa=st.stubVa; gf.dataVa=st.dataVa; gf.ssdtEntryVa=st.ssdtEntryVa;
        gf.originalEntry=st.originalEntry; gf.index=st.index; gf.entrySize=st.entrySize;
        gf.installed=1; strcpy(gf.prefix, g_pfx); gfLoaded = true;
        stateSave(&gf);
        printf("  [OK] KURULDU: SSDT[%u] -> stub 0x%llX | telemetri 0x%llX | onek '%s'\n",
               st.index, (unsigned long long)st.stubVa, (unsigned long long)st.dataVa, g_pfx);
    } else if (sel == 7) {
        uint64_t blocked = 0;
        if (vgGuardRemove(&blocked) == 0) {
            ZeroMemory(&gf, sizeof(gf)); stateSave(&gf); gfLoaded = false;
            printf("  [OK] KALDIRILDI (toplam engellenen: %llu)\n", (unsigned long long)blocked);
        } else printf("  [HATA] kaldirma basarisiz (reboot olduysa dokunma)\n");
    } else return;
    goto menu_again;
}

// ============================================================================
// 13. ANA DAĞITIM — argüman modu + interaktif menü
// ============================================================================
static void printHelp(void)
{
    printf("Komutlar:\n");
    printf("  pslist                       surec listesi (psscan+pslist birlesik)\n");
    printf("  psinfo <pid|*ad>             surec detay (EPROC/DTB/PEB/moduller)\n");
    printf("  rename <pid|*ad> <yeniad>    surec adi degistir (kernel+PEB — her yerde)\n");
    printf("  read <pid|*ad> <va> [n]      surec bellegi OKU (hexdump)\n");
    printf("  write <pid|*ad> <va> <hex>   surec bellegi YAZ\n");
    printf("  scan <pid|*ad> <hexdesen>    surec belleginde desen tara\n");
    printf("  physread <gpa> [n]           fiziksel bellek OKU (hexdump, GPA'dan)\n");
    printf("  windows [pid|*ad]           masaustu pencere listesi (EnumWindows hijack)\n");
    printf("  call <pid|*ad> [--dll --func --rcx.. --text ...]  konukta fonksiyon cagir\n");
    printf("  move <pid|*ad> --rva 0x.. [--rcx 0x..] [--pattern <hex>]  MovePlayer paketi\n");
    printf("  mods <pid|*ad>              modul listesi (PEB->Ldr)\n");
    printf("  frames <pid|*ad>            trap frame'ler (syscall-park probe)\n");
    printf("  ob                          ObRegisterCallbacks envanteri\n");
    printf("  kinfo                       kernel kesif bilgisi\n");
    printf("  on|off|prefix X|status|watch [sn]|install|remove   CE korumasi (guard)\n");
    printf("Secenekler: --vmid <vmx-PID>  --vmx <vmx-yolu> (vmrun suspend/start otomatik)\n");
    printf("            --vmem <.vmem-yolu> (askidaki VM — dosya modu, taramalar daha hizli)\n");
}

static int runCmd(int argc, wchar_t** argv, int argi)
{
    if (argi >= argc) { printHelp(); return 1; }
    const wchar_t* c = argv[argi];
    const wchar_t* a1 = (argi+1 < argc) ? argv[argi+1] : NULL;
    const wchar_t* a2 = (argi+2 < argc) ? argv[argi+2] : NULL;
    const wchar_t* a3 = (argi+3 < argc) ? argv[argi+3] : NULL;
    if (!wcscmp(c, L"pslist") || !wcscmp(c, L"ps")) return cmdPsList();
    if (!wcscmp(c, L"psinfo") && a1) return cmdPsInfo(a1);
    if (!wcscmp(c, L"mods") && a1) return cmdMods(a1);
    if (!wcscmp(c, L"frames") && a1) return cmdFrames(a1);
    if (!wcscmp(c, L"rename") && a1 && a2) return cmdRename(a1, a2);
    if (!wcscmp(c, L"read") && a1 && a2) return cmdRead(a1, a2, a3);
    if (!wcscmp(c, L"write") && a1 && a2 && a3) return cmdWrite(a1, a2, a3);
    if (!wcscmp(c, L"scan") && a1 && a2) return cmdScan(a1, a2);
    if (!wcscmp(c, L"physread") && a1) return cmdPhysRead(a1, a2);
    if (!wcscmp(c, L"windows")) {
        bool yes = false, dry = false;
        if (a1 && a1[0] == L'-') a1 = NULL;
        for (int i = argi+1; i < argc; i++) {
            if (!wcscmp(argv[i], L"--yes") || !wcscmp(argv[i], L"-y")) yes = true;
            if (!wcscmp(argv[i], L"--dry")) dry = true;
        }
        return cmdWindows(a1, yes, dry);
    }
    if (!wcscmp(c, L"call")) return cmdCall(argc, argv, argi+1);
    if (!wcscmp(c, L"move")) return cmdMove(argc, argv, argi+1);
    if (!wcscmp(c, L"ob")) return cmdOb();
    if (!wcscmp(c, L"kinfo")) return cmdKInfo();
    if (!wcscmp(c, L"help") || !wcscmp(c, L"--help") || !wcscmp(c, L"/?")) { printHelp(); return 0; }

    // ---- guard komutlari (eski ABI birebir) ----
    gfLoaded = stateLoad(&gf);
    if (!wcscmp(c, L"install")) {
        if (gfLoaded) {
            ensureDtb();
            uint32_t cur = 0;
            uint64_t ssdtArray = gf.ssdtEntryVa - (uint64_t)gf.entrySize * gf.index;
            uint64_t expected = ((gf.stubVa - ssdtArray) << 4) | (gf.originalEntry & 0xF);
            if (vgReadVirt && vgGetSystemDtb() &&
                vgReadVirt(vgGetSystemDtb(), gf.ssdtEntryVa, &cur, 4) == 0 &&
                gf.entrySize == 4 && cur == (uint32_t)expected) {
                printf("[OK] Guard zaten kurulu (SSDT[%u])\n", gf.index); return 0;
            }
            printf("[i] Kayitli guard OLMUS (reboot/PatchGuard) — temiz kuruluyor...\n");
            ZeroMemory(&gf, sizeof(gf));
        }
        VgGuardConfig gc; ZeroMemory(&gc, sizeof(gc));
        gc.structSize = sizeof(gc);
        strncpy(gc.namePrefix, g_pfx, 7);
        VgGuardState st; ZeroMemory(&st, sizeof(st));
        printf("[..] Kernel kesif + kurulum (10-40 sn)...\n");
        if (vgGuardInstall(&gc, &st) != 0) { printf("[HATA] kurulum basarisiz\n"); return 1; }
        gf.stubVa=st.stubVa; gf.dataVa=st.dataVa; gf.ssdtEntryVa=st.ssdtEntryVa;
        gf.originalEntry=st.originalEntry; gf.index=st.index; gf.entrySize=st.entrySize;
        gf.installed=1; strcpy(gf.prefix, g_pfx);
        stateSave(&gf); gfLoaded = true;
        printf("[OK] KURULDU: SSDT[%u] -> stub 0x%llX | telemetri 0x%llX | onek '%s'\n",
               st.index, (unsigned long long)st.stubVa,
               (unsigned long long)st.dataVa, g_pfx);
        return 0;
    }
    if (!wcscmp(c, L"remove")) {
        uint64_t blocked = 0;
        if (vgGuardRemove(&blocked) == 0) {
            ZeroMemory(&gf, sizeof(gf)); stateSave(&gf); gfLoaded = false;
            printf("[OK] KALDIRILDI (toplam engellenen: %llu)\n", (unsigned long long)blocked);
            return 0;
        }
        printf("[HATA] kaldirma basarisiz (reboot olduysa dokunma)\n");
        return 1;
    }
    if (!wcscmp(c, L"on") || !wcscmp(c, L"off") || !wcscmp(c, L"prefix") ||
        !wcscmp(c, L"status") || !wcscmp(c, L"watch")) {
        if (!gfLoaded) { printf("[!] Guard kurulu degil — once install\n"); return 1; }
        ensureDtb();
        uint32_t cur = 0;
        uint64_t ssdtArray = gf.ssdtEntryVa - (uint64_t)gf.entrySize * gf.index;
        uint64_t expected = ((gf.stubVa - ssdtArray) << 4) | (gf.originalEntry & 0xF);
        if (!(vgReadVirt && vgGetSystemDtb() &&
              vgReadVirt(vgGetSystemDtb(), gf.ssdtEntryVa, &cur, 4) == 0 &&
              gf.entrySize == 4 && cur == (uint32_t)expected)) {
            printf("[!] GUARD OLMUS (reboot/PatchGuard) — tekrar install\n"); return 1;
        }
        if (!wcscmp(c, L"on")) {
            vgGuardSetPrefix2(gf.dataVa, g_pfx);
            if (vgGuardSetMode2(gf.dataVa, 1) != 0) { printf("[HATA] mod yazilamadi\n"); return 1; }
            printf("[OK] KORUMA ACIK — '%s' onekli surecler ACCESS_DENIED aliyor\n", g_pfx);
        } else if (!wcscmp(c, L"off")) {
            if (vgGuardSetMode2(gf.dataVa, 0) != 0) { printf("[HATA] mod yazilamadi\n"); return 1; }
            printf("[OK] KORUMA KAPALI — izleme modu (her cagri sayiliyor)\n");
        } else if (!wcscmp(c, L"prefix") && a1) {
            char p[8] = {0};
            for (int i = 0; i < 4 && a1[i]; i++) p[i] = (char)a1[i];
            if (vgGuardSetPrefix2(gf.dataVa, p) != 0) { printf("[HATA]\n"); return 1; }
            strcpy(gf.prefix, p); stateSave(&gf); strcpy(g_pfx, p);
            printf("[OK] Oenek degisti: '%s'\n", p);
        } else if (!wcscmp(c, L"status")) {
            VgGuardStats st; ZeroMemory(&st, sizeof(st));
            vgGuardReadTelem(gf.dataVa, &st);
            char p4[5]; printPrefix4(st.prefixDword, p4);
            printf("Guard   : KURULU (SSDT[%u] @0x%llX, telem 0x%llX)\n", gf.index,
                   (unsigned long long)gf.ssdtEntryVa, (unsigned long long)gf.dataVa);
            printf("Oenek   : '%s' | Mod: %u (%s)\n", p4, st.mode,
                   st.mode ? "ENFORCE — onek eslesenler engelli" : "IZLEME — engelleme yok");
            printf("Gorulen : %llu cagri\n", (unsigned long long)st.seenCount);
            printf("Engel.  : %llu cagri\n", (unsigned long long)st.blockedCount);
            printf("Son cagiran EPROCESS : 0x%llX\n", (unsigned long long)st.lastCallerEprocess);
            printf("Son erisim maskesi  : 0x%llX (%s)\n",
                   (unsigned long long)st.lastDesiredAccess,
                   st.lastDesiredAccess == 0x1FFFFF ? "PROCESS_ALL_ACCESS" : "-");
        } else if (!wcscmp(c, L"watch")) {
            uint32_t dur = a1 ? (uint32_t)wcstoul(a1, NULL, 10) : 30;
            printf("[WATCH] Canli izleme (%s)\n", dur ? "süre kadar" : "Ctrl+C ile cikin");
            uint64_t lS=(uint64_t)-1,lC=0;
            for (uint32_t t = 0; !dur || t < dur; t++) {
                VgGuardStats st; ZeroMemory(&st, sizeof(st));
                if (vgGuardReadTelem(gf.dataVa, &st) == 0 &&
                    (st.seenCount != lS || st.blockedCount != lC)) {
                    SYSTEMTIME tm; GetLocalTime(&tm);
                    printf("  [%02u:%02u:%02u] gorulen=%llu engellenen=%llu | cagiran=0x%llX | erisim=0x%llX\n",
                           tm.wHour, tm.wMinute, tm.wSecond,
                           (unsigned long long)st.seenCount, (unsigned long long)st.blockedCount,
                           (unsigned long long)st.lastCallerEprocess,
                           (unsigned long long)st.lastDesiredAccess);
                    lS=st.seenCount; lC=st.blockedCount;
                }
                Sleep(700);
            }
        }
        return 0;
    }
    printf("[?] Bilinmeyen komut: %ls  (help)\n", c);
    return 1;
}

static void interactive(void)
{
    for (;;) {
        printf("\n=====================================================\n");
        printf("  CONTROL MANAGER v2.0 — TAM YETENEK PAKETI\n");
        printf("  (vmxgate3.dll ustu; konuga hicbir sey kurulmaz)\n");
        printf("=====================================================\n");
        printf("  SUREC\n");
        printf("   [1] Surec listesi (pslist+psscan)\n");
        printf("   [2] Surec adi degistir (her yerde)\n");
        printf("   [3] Surec bilgi (PEB/moduller/DTB)\n");
        printf("  BELLEK\n");
        printf("   [4] Surec bellegi OKU\n");
        printf("   [5] Surec bellegi YAZ\n");
        printf("   [6] Surec bellegi TARA\n");
        printf("  MASAUSTU\n");
        printf("   [7] Masaustu pencere listesi (RAM'den, ekran goruntusu YOK)\n");
        printf("  YURUTME (calluser paketi)\n");
        printf("   [8] Konukta fonksiyon cagir (dll!func / MessageBoxW)\n");
        printf("   [9] MovePlayer orkestrasyonu (toplu paket)\n");
        printf("   [10] Modul listesi | [11] Trap frame'ler (probe)\n");
        printf("  KERNEL\n");
        printf("   [12] Ob callback envanteri | [13] Kernel kesif bilgisi\n");
        printf("   [14] CE KORUMA menusu\n");
        printf("   [0] Cikis\n");
        printf("-----------------------------------------------------\n");
        printf("  Secim veya komut: ");
        char line[512] = {0};
        if (!fgets(line, sizeof(line), stdin)) return;
        size_t L = strlen(line);
        while (L && (line[L-1]=='\n'||line[L-1]=='\r')) line[--L] = 0;
        if (!L) continue;
        if (strcmp(line, "0") == 0 || _stricmp(line, "cikis") == 0) return;

        // komut satırına çevir
        wchar_t wline[512] = {0};
        for (size_t i = 0; i < L && i < 510; i++) wline[i] = (wchar_t)(unsigned char)line[i];
        wchar_t* av[24] = {0}; int ac = 0;
        wchar_t* tok = wcstok(wline, L" ");
        while (tok && ac < 24) { av[ac++] = tok; tok = wcstok(NULL, L" "); }
        if (!ac) continue;

        if (_wtoi(av[0]) >= 1 && _wtoi(av[0]) <= 14 && !wcscmp(av[0], L"") == 0) {
            int sel = _wtoi(av[0]);
            char pl[512];
            const char* p;
            if (ac > 1) { printf("[i] menu secimi + arg yok — tek secim girin\n"); continue; }
            switch (sel) {
                case 1: runCmd(1, (wchar_t*[]){ (wchar_t*)L"pslist" }, 0); break;
                case 2: case 3: case 4: case 5: case 6: case 8: case 9: case 10: case 11: {
                    // arg isteyenler: ek satir promptu
                    static const char* prompts[] = { "", "",
                        "Surec (pid | *ad): ",
                        "Surec (pid | *ad): ",
                        "Surec + VA (pid | *ad): ",
                        "Surec + VA + hex (pid | *ad): ",
                        "Surec + hex desen (pid | *ad): ",
                        "",
                        "Surec (pid | *ad) [diger secenekler icin: call ...]: ",
                        "Surec (pid | *ad): ",
                        "Surec (pid | *ad): ",
                        "Surec (pid | *ad): " };
                    printf("%s", prompts[sel]);
                    char a2[512] = {0};
                    if (!fgets(a2, sizeof(a2), stdin)) return;
                    size_t l2 = strlen(a2); while (l2 && (a2[l2-1]=='\n'||a2[l2-1]=='\r')) a2[--l2]=0;
                    wchar_t w2[512] = {0};
                    for (size_t i = 0; i < l2 && i < 510; i++) w2[i] = (wchar_t)(unsigned char)a2[i];
                    if (sel == 2) {
                        printf("Yeni ad (1-15 karakter): ");
                        char a3[512] = {0};
                        if (!fgets(a3, sizeof(a3), stdin)) return;
                        size_t l3 = strlen(a3); while (l3 && (a3[l3-1]=='\n'||a3[l3-1]=='\r')) a3[--l3]=0;
                        wchar_t w3[64] = {0};
                        for (size_t i = 0; i < l3 && i < 60; i++) w3[i] = (wchar_t)(unsigned char)a3[i];
                        wchar_t* avv[3] = { (wchar_t*)L"rename", w2, w3 };
                        runCmd(3, avv, 0);
                    } else if (sel == 4) {
                        printf("VA (hex, orn 7FF800000000): ");
                        char a3[512] = {0};
                        if (!fgets(a3, sizeof(a3), stdin)) return;
                        size_t l3 = strlen(a3); while (l3 && (a3[l3-1]=='\n'||a3[l3-1]=='\r')) a3[--l3]=0;
                        wchar_t w3[64] = {0};
                        for (size_t i = 0; i < l3 && i < 60; i++) w3[i] = (wchar_t)(unsigned char)a3[i];
                        wchar_t* avv[3] = { (wchar_t*)L"read", w2, w3 };
                        runCmd(3, avv, 0);
                    } else if (sel == 5) {
                        printf("VA (hex): ");
                        char a3[512] = {0}; if (!fgets(a3, sizeof(a3), stdin)) return;
                        size_t l3 = strlen(a3); while (l3 && (a3[l3-1]=='\n'||a3[l3-1]=='\r')) a3[--l3]=0;
                        printf("Yeni deger (hex, orn: 0F 27 00 00): ");
                        char a4[512] = {0}; if (!fgets(a4, sizeof(a4), stdin)) return;
                        size_t l4 = strlen(a4); while (l4 && (a4[l4-1]=='\n'||a4[l4-1]=='\r')) a4[--l4]=0;
                        wchar_t w3[64]={0}, w4[128]={0};
                        for (size_t i=0;i<l3&&i<60;i++) w3[i]=(wchar_t)(unsigned char)a3[i];
                        for (size_t i=0;i<l4&&i<120;i++) w4[i]=(wchar_t)(unsigned char)a4[i];
                        wchar_t* avv[4] = { (wchar_t*)L"write", w2, w3, w4 };
                        runCmd(4, avv, 0);
                    } else if (sel == 6) {
                        printf("Hex desen (orn 48 8B 05): ");
                        char a3[512] = {0}; if (!fgets(a3, sizeof(a3), stdin)) return;
                        size_t l3 = strlen(a3); while (l3 && (a3[l3-1]=='\n'||a3[l3-1]=='\r')) a3[--l3]=0;
                        wchar_t w3[128]={0};
                        for (size_t i=0;i<l3&&i<120;i++) w3[i]=(wchar_t)(unsigned char)a3[i];
                        wchar_t* avv[3] = { (wchar_t*)L"scan", w2, w3 };
                        runCmd(3, avv, 0);
                    } else if (sel == 8) {
                        printf("dll!func (ornek: user32.dll MessageBoxW ya da bos=MessageBoxW): ");
                        char a3[512] = {0}; if (!fgets(a3, sizeof(a3), stdin)) return;
                        size_t l3 = strlen(a3); while (l3 && (a3[l3-1]=='\n'||a3[l3-1]=='\r')) a3[--l3]=0;
                        char dl[64]="user32.dll", fn[80]="MessageBoxW";
                        if (l3) {
                            char* sp = strchr(a3, '!');
                            if (sp) { *sp=0; strncpy(dl, a3, 63); strncpy(fn, sp+1, 79); }
                            else strncpy(dl, a3, 63);
                        }
                        wchar_t wdl[64]={0}, wfn[80]={0};
                        for (int i=0; dl[i]&&i<63;i++) wdl[i]=(wchar_t)dl[i];
                        for (int i=0; fn[i]&&i<79;i++) wfn[i]=(wchar_t)fn[i];
                        wchar_t* avv[6] = { (wchar_t*)L"call", w2, (wchar_t*)L"--dll", wdl, (wchar_t*)L"--func", wfn };
                        runCmd(6, avv, 0);
                    } else if (sel == 9) {
                        printf("MovePlayer RVA (hex, IDA'dan) ya da bos + --pattern ile: ");
                        char a3[512] = {0}; if (!fgets(a3, sizeof(a3), stdin)) return;
                        size_t l3 = strlen(a3); while (l3 && (a3[l3-1]=='\n'||a3[l3-1]=='\r')) a3[--l3]=0;
                        if (!l3) { printf("[i] komut satirindan deneyin: move %ls --pattern <hex>\n", w2); continue; }
                        wchar_t w3[64]={0};
                        for (size_t i=0;i<l3&&i<60;i++) w3[i]=(wchar_t)(unsigned char)a3[i];
                        wchar_t* avv[4] = { (wchar_t*)L"move", w2, (wchar_t*)L"--rva", w3 };
                        runCmd(4, avv, 0);
                    } else if (sel == 3) {
                        wchar_t* avv[2] = { (wchar_t*)L"psinfo", w2 }; runCmd(2, avv, 0);
                    } else if (sel == 10) {
                        wchar_t* avv[2] = { (wchar_t*)L"mods", w2 }; runCmd(2, avv, 0);
                    } else if (sel == 11) {
                        wchar_t* avv[2] = { (wchar_t*)L"frames", w2 }; runCmd(2, avv, 0);
                    }
                    break;
                }
                case 7: runCmd(1, (wchar_t*[]){ (wchar_t*)L"windows" }, 0); break;
                case 12: runCmd(1, (wchar_t*[]){ (wchar_t*)L"ob" }, 0); break;
                case 13: runCmd(1, (wchar_t*[]){ (wchar_t*)L"kinfo" }, 0); break;
                case 14: guardMenu(); break;
                default: break;
            }
        } else {
            runCmd(ac, av, 0);
        }
        printf("\n(Enter ile menuye donun)"); getchar();
    }
}

int wmain(int argc, wchar_t** argv)
{
    uint32_t vmxPid = 0;
    int argi = 1;
    for (; argi < argc; argi++) {
        if (!wcscmp(argv[argi], L"--vmid") && argi+1 < argc)
            vmxPid = (uint32_t)wcstoul(argv[++argi], NULL, 10);
        else if (!wcscmp(argv[argi], L"--vmx") && argi+1 < argc)
            wcsncpy_s(g_vmxPath, MAX_PATH, argv[++argi], MAX_PATH-1);
        else if (!wcscmp(argv[argi], L"--vmem") && argi+1 < argc)
            wcsncpy_s(g_vmemPath, 512, argv[++argi], 511);
        else break;
    }

    HMODULE h = LoadLibraryW(L"vmxgate3.dll");
    if (!h) { printf("[HATA] vmxgate3.dll bulunamadi — exe'nin yanina koyun\n"); return 1; }
    vgInit            = (PFN_vgInit)GetProcAddress(h, "vgInit");
    vgShutdown        = (PFN_vgShutdown)GetProcAddress(h, "vgShutdown");
    vgGetInfo         = (PFN_vgGetInfo)GetProcAddress(h, "vgGetInfo");
    vgReadPhys        = (PFN_vgReadPhys)GetProcAddress(h, "vgReadPhys");
    vgWritePhys       = (PFN_vgWritePhys)GetProcAddress(h, "vgWritePhys");
    vgVirt2Phys       = (PFN_vgVirt2Phys)GetProcAddress(h, "vgVirt2Phys");
    vgReadVirt        = (PFN_vgReadVirt)GetProcAddress(h, "vgReadVirt");
    vgWriteVirt       = (PFN_vgWriteVirt)GetProcAddress(h, "vgWriteVirt");
    vgScanProcs       = (PFN_vgScanProcesses)GetProcAddress(h, "vgScanProcesses");
    vgGetSystemDtb    = (PFN_vgGetSystemDtb)GetProcAddress(h, "vgGetSystemDtb");
    vgScanVirt        = (PFN_vgScanVirt)GetProcAddress(h, "vgScanVirt");
    vgInitKernel      = (PFN_vgInitKernel)GetProcAddress(h, "vgInitKernel");
    vgGetKernelInfo   = (PFN_vgGetKernelInfo)GetProcAddress(h, "vgGetKernelInfo");
    vgGuardInstall    = (PFN_vgGuardInstall)GetProcAddress(h, "vgGuardInstall");
    vgGuardRemove     = (PFN_vgGuardRemove)GetProcAddress(h, "vgGuardRemove");
    vgGuardStats      = (PFN_vgGuardStats)GetProcAddress(h, "vgGuardStats");
    vgGuardSetMode    = (PFN_vgGuardSetMode)GetProcAddress(h, "vgGuardSetMode");
    vgGuardSetPrefix  = (PFN_vgGuardSetPrefix)GetProcAddress(h, "vgGuardSetPrefix");
    vgGuardReadTelem  = (PFN_vgGuardReadTelem)GetProcAddress(h, "vgGuardReadTelem");
    vgGuardSetMode2   = (PFN_vgGuardSetMode2)GetProcAddress(h, "vgGuardSetMode2");
    vgGuardSetPrefix2 = (PFN_vgGuardSetPrefix2)GetProcAddress(h, "vgGuardSetPrefix2");
    if (!vgInit || !vgReadVirt || !vgScanProcs) {
        printf("[HATA] vmxgate3.dll eski (v6 API yok) — guncelleyin\n"); return 1;
    }

    VGConfig cfg; ZeroMemory(&cfg, sizeof(cfg));
    cfg.structSize = sizeof(VGConfig);
    cfg.logLevel = 1;
    cfg.vmxPid = vmxPid;
    if (g_vmemPath[0]) {                   // dosya modu: askidaki VM (.vmem)
        cfg.vmemMode = 1;
        cfg.vmemPath = g_vmemPath;
        printf("[i] Dosya modu: %ls (askidaki VM — vmx sureci gerekmez)\n", g_vmemPath);
    }
    if (vgInit(&cfg) != 0) { printf("[HATA] vmware-vmx'e baglanilamadi (PID %u)\n", vmxPid); return 1; }
    gfLoaded = stateLoad(&gf);

    if (argi >= argc) { interactive(); }
    else runCmd(argc, argv, argi);

    if (vgShutdown) vgShutdown();
    FreeLibrary(h);
    return 0;
}
