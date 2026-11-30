// ============================================================================
//  vmxgate — cli/main.cpp
//  Komut satırı ön ucu. vmxgate.dll'i LoadLibrary ile dinamik yükler
//  (video'daki CE + vmm.dll mimarisinin sade hali: exe = ön uç, dll = çekirdek).
//
//  Kullanım:
//    vmxgate.exe [seçenekler] <komut> [parametreler]
//
//    info                bağlantı ve RAM eşleme bilgisi
//    selftest            tam tanılama zinciri (ağır debug çıktısı)
//    ps                  konuk süreç listesi (psscan + pslist)
//    read <pid|*ad> <va> <uzunluk>      konuk sürecin VA'sından hexdump
//    write <pid|*ad> <va> <hex>         konuk sürecin VA'sına yaz (DİKKAT)
//    physread <gpa> <uzunluk>           konuk fiziksel bellekten hexdump
//    physwrite <gpa> <hex>              konuk fiziksel belleğe yaz (DİKKAT)
//    dump <pid|*ad> <va> <uzunluk> <dosya>
//    scan <pid|*ad> <hex-desen>         süreç VA uzayında desen ara
//    physscan <hex-desen>               tüm konuk RAM'inde ara
//    handles <pid|*ad>                  handle tablosu (DENEYSEL)
//
//    Seçenekler: -v (debug) -vv (trace) --vmid <pid> --readonly --relaxed
//                --offs links=0x448[,name=0x450][,ppid=0x540] --yes --logfile <dosya>
// ============================================================================
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../common/vg_types.hpp"
#include "../common/vg_log.hpp"
#include "cli_api.hpp"

// main.cpp dışındaki CLI kaynaklarında da kullanılır (calluser.cpp)
ApiTable A;

// calluser.cpp — yürütme düzlemi (deneysel) + mods komutu
int cmdCallUser(int argc, wchar_t** argv, int argi);
int cmdMods(const wchar_t* sel);

// v1.5 — cli_inspect.cpp / cli_host.cpp / cli_guard.cpp
int cmdPsFull(const wchar_t* sel);
int cmdThreads(const wchar_t* sel);
int cmdHandles2(const wchar_t* sel, uint32_t rawMode);
int cmdPe(const wchar_t* sel, const wchar_t* modName, int sec, int exp,
          int imp, const wchar_t* expFilter);
int cmdVads(const wchar_t* sel, int onlyFree);
int cmdSearch(const wchar_t* sel, const wchar_t* pattern, const wchar_t* strPat,
              const wchar_t* valPat, uint32_t maxResults);
int cmdPeek(const wchar_t* sel, uint64_t va, uint32_t len);
int cmdHostVer(void);
int cmdVms(void);
int cmdVmStart(const wchar_t* vmxPath, int gui);
int cmdVmStop(const wchar_t* vmxPath, int hard);
int cmdVmSuspend(const wchar_t* vmxPath);
int cmdGuard(int argc, wchar_t** argv, int argi, const wchar_t* vmemPath, uint32_t vmid);
int cmdKernelInfo(void);

// diğer CLI dosyalarına sunulan çözümleyiciler (cli_inspect.cpp extern kullanır)
extern "C" bool cliParseHex64(const wchar_t* s, uint64_t* out)
{
    if (!s || !*s) return false;
    wchar_t* end = NULL;
    *out = _wcstoui64(s, &end, 16);
    return end && *end == 0;
}
extern "C" bool cliParseDec32(const wchar_t* s, uint32_t* out)
{
    if (!s || !*s) return false;
    wchar_t* end = NULL;
    *out = (uint32_t)wcstoul(s, &end, 10);
    return end && *end == 0;
}

static bool loadApi(void)
{
    A.h = LoadLibraryW(L"vmxgate3.dll");          // v3 dağitimi (exe ile eş)
    if (!A.h) A.h = LoadLibraryW(L"vmxgate2.dll"); // v2 dağitimi
    if (!A.h) A.h = LoadLibraryW(L"vmxgate.dll");  // klasik ad
    if (!A.h) {
        fprintf(stderr, "[CLI] HATA: vmxgate.dll yuklenemedi (%lu)\n", GetLastError());
        fprintf(stderr, "[CLI] DLL'i exe'nin yanina koyun.\n");
        return false;
    }
    printf("[CLI] vmxgate.dll yuklendi (LoadLibrary -> DLL yoluyla baglaniyoruz)\n");

#define RESOLVE(name, type, str) \
    A.name = (type)GetProcAddress(A.h, str); \
    if (!A.name) { fprintf(stderr, "[CLI] HATA: %s bulunamadi\n", str); return false; }

    RESOLVE(init,        PFN_vgInit,          "vgInit")
    RESOLVE(shutdown,    PFN_vgShutdown,      "vgShutdown")
    RESOLVE(apiVersion,  PFN_vgApiVersion,    "vgApiVersion")
    RESOLVE(setLogLevel, PFN_vgSetLogLevel,   "vgSetLogLevel")
    RESOLVE(setLogFile,  PFN_vgSetLogFile,    "vgSetLogFile")
    RESOLVE(getInfo,     PFN_vgGetInfo,       "vgGetInfo")
    RESOLVE(readPhys,    PFN_vgReadPhys,      "vgReadPhys")
    RESOLVE(writePhys,   PFN_vgWritePhys,     "vgWritePhys")
    RESOLVE(virt2phys,   PFN_vgVirt2Phys,     "vgVirt2Phys")
    RESOLVE(readVirt,    PFN_vgReadVirt,      "vgReadVirt")
    RESOLVE(writeVirt,   PFN_vgWriteVirt,     "vgWriteVirt")
    RESOLVE(scanProcs,   PFN_vgScanProcesses, "vgScanProcesses")
    RESOLVE(sysDtb,      PFN_vgGetSystemDtb,  "vgGetSystemDtb")
    RESOLVE(scanVirt,    PFN_vgScanVirt,      "vgScanVirt")
    RESOLVE(scanPhys,    PFN_vgScanPhys,      "vgScanPhys")
    RESOLVE(dumpHandles, PFN_vgDumpHandles,   "vgDumpHandles")
    RESOLVE(diagnose,    PFN_vgDiagnose,      "vgDiagnose")
    RESOLVE(scanThreads, PFN_vgScanThreads,   "vgScanThreads")
    RESOLVE(dumpHandles2,PFN_vgDumpHandles2,  "vgDumpHandles2")
    RESOLVE(enumRegions, PFN_vgEnumRegions,   "vgEnumRegions")
    RESOLVE(searchVirtEx,PFN_vgSearchVirtEx,  "vgSearchVirtEx")
    RESOLVE(initKernel,  PFN_vgInitKernel,    "vgInitKernel")
    RESOLVE(getKernelInfo,PFN_vgGetKernelInfo,"vgGetKernelInfo")
    RESOLVE(guardInstall,PFN_vgGuardInstall,  "vgGuardInstall")
    RESOLVE(guardRemove, PFN_vgGuardRemove,   "vgGuardRemove")
    RESOLVE(guardStats,  PFN_vgGuardStats,    "vgGuardStats")
    RESOLVE(guardSetMode,   PFN_vgGuardSetMode,   "vgGuardSetMode")
    RESOLVE(guardSetPrefix, PFN_vgGuardSetPrefix, "vgGuardSetPrefix")
    RESOLVE(guardReadTelem,  PFN_vgGuardReadTelem,  "vgGuardReadTelem")
    RESOLVE(guardSetMode2,   PFN_vgGuardSetMode2,   "vgGuardSetMode2")
    RESOLVE(guardSetPrefix2, PFN_vgGuardSetPrefix2, "vgGuardSetPrefix2")
#undef RESOLVE
    return true;
}

// ---------------------------------------------------------------------------
// Yardımcılar
// ---------------------------------------------------------------------------
static bool parseHex64(const wchar_t* s, uint64_t* out)
{
    return cliParseHex64(s, out);
}
static bool parseDec32(const wchar_t* s, uint32_t* out)
{
    return cliParseDec32(s, out);
}

// "AABBCC" veya "AA BB CC" veya "aa:bb" -> baytlar
static bool parseHexBytes(const wchar_t* s, uint8_t* buf, uint32_t max, uint32_t* lenOut)
{
    uint32_t n = 0;
    uint32_t digit = 0, acc = 0;
    for (const wchar_t* p = s; *p; p++) {
        wchar_t c = *p;
        int v;
        if (c >= L'0' && c <= L'9') v = c - L'0';
        else if (c >= L'a' && c <= L'f') v = c - L'a' + 10;
        else if (c >= L'A' && c <= L'F') v = c - L'A' + 10;
        else if (c == L' ' || c == L':' || c == L'-' || c == L',') continue;
        else return false;
        acc = (acc << 4) | v;
        if (++digit == 2) {
            if (n >= max) return false;
            buf[n++] = (uint8_t)acc;
            digit = 0; acc = 0;
        }
    }
    if (digit != 0) return false;    // yarım bayt
    *lenOut = n;
    return n > 0;
}

static void hexdump(uint64_t base, const uint8_t* buf, uint32_t len)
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

// Süreç seçici: "1234" (PID) veya "*explorer.exe" (ad)
static bool pickProcess(const VgProcess* list, uint32_t count, const wchar_t* sel, VgProcess* out)
{
    if (sel[0] == L'*') {
        char name[64];
        uint32_t n = 0;
        for (const wchar_t* p = sel + 1; *p && n < 63; p++)
            name[n++] = (char)*p;
        name[n] = 0;
        for (uint32_t i = 0; i < count; i++)
            if (_stricmp(list[i].name, name) == 0) { *out = list[i]; return true; }
        // kısmi eşleşme de kabul
        for (uint32_t i = 0; i < count; i++)
            if (strstr(list[i].name, name)) { *out = list[i]; return true; }
        fprintf(stderr, "[CLI] '%s' adli surec bulunamadi\n", name);
        return false;
    }
    uint32_t pid = 0;
    if (!parseDec32(sel, &pid)) { fprintf(stderr, "[CLI] Gecersiz surec secici\n"); return false; }
    for (uint32_t i = 0; i < count; i++)
        if ((uint32_t)list[i].pid == pid) { *out = list[i]; return true; }
    fprintf(stderr, "[CLI] PID %u konukta bulunamadi\n", pid);
    return false;
}

static int ensureProcesses(VgProcess* list, uint32_t* count)
{
    uint32_t n = 0;
    int32_t rc = A.scanProcs(list, VG_MAX_PROCESSES, &n);
    if (rc != VG_OK) { fprintf(stderr, "[CLI] Surec taramasi basarisiz (kod %d)\n", rc); return 1; }
    *count = n;
    return 0;
}

// ---------------------------------------------------------------------------
// Komutlar
// ---------------------------------------------------------------------------
static int cmdInfo(void)
{
    VGInfo info;
    if (A.getInfo(&info) != VG_OK) { fprintf(stderr, "[CLI] vgGetInfo basarisiz\n"); return 1; }

    printf("\n==================== BAGLANTI BILGISI ====================\n");
    printf(" vmware-vmx PID   : %u\n", info.vmxPid);
    printf(" vmx surec yolu   : %ls\n", info.vmxImagePath[0] ? info.vmxImagePath : L"-");
    printf(" .vmem dosyasi    : %ls\n", info.vmemFilePath[0] ? info.vmemFilePath : L"-");
    printf(" erisim modu      : %ls\n", info.isReadOnly ? L"SALT-OKUNUR" : L"OKUMA+YAZMA");
    printf(" konuk RAM'i      : %llu MB (%.2f GB)\n",
           (unsigned long long)(info.guestRamSize >> 20), info.guestRamSize / 1073741824.0);
    printf(" PCI deligi       : [0x%llX .. 0x%llX)\n",
           (unsigned long long)info.pciHoleStart, (unsigned long long)info.pciHoleEnd);
    printf(" GPA esleme araliklari (%u):\n", info.gpaRangeCount);
    for (uint32_t i = 0; i < info.gpaRangeCount; i++)
        printf("   [%u] GPA [0x%llX .. 0x%llX) -> hostVA 0x%llX (%.2f GB)\n", i,
               (unsigned long long)info.gpaRanges[i].gpaStart,
               (unsigned long long)info.gpaRanges[i].gpaEnd,
               (unsigned long long)info.gpaRanges[i].hostVa,
               (double)(info.gpaRanges[i].gpaEnd - info.gpaRanges[i].gpaStart) / 1073741824.0);
    printf(" ofset seti       : %s (links=0x%X pid=0x%X name=0x%X ppid=0x%X)\n",
           info.offsetSetName, info.offsLinks, info.offsPid, info.offsName, info.offsPpid);
    printf(" kernel DTB       : 0x%llX\n", (unsigned long long)info.systemDtb);
    printf("===========================================================\n");
    return 0;
}

static int cmdSelftest(void)
{
    int pass = 0, fail = 0;
    printf("\n********************** ÖZ-TEST **********************\n");

    VGInfo info;
    if (A.getInfo(&info) == VG_OK) { printf(" [+] vgGetInfo                     OK\n"); pass++; }
    else { printf(" [ ] vgGetInfo                     HATA\n"); fail++; }

    // fiziksel okuma testi
    uint8_t buf[32];
    if (A.readPhys(0x1000, buf, sizeof(buf)) == VG_OK) {
        printf(" [+] vgReadPhys (GPA 0x1000)       OK\n"); pass++;
        hexdump(0x1000, buf, 32);
    } else { printf(" [ ] vgReadPhys (GPA 0x1000)       HATA\n"); fail++; }

    // süreç taraması
    VgProcess list[VG_MAX_PROCESSES];
    uint32_t n = 0;
    if (A.scanProcs(list, VG_MAX_PROCESSES, &n) == VG_OK && n > 0) {
        printf(" [+] vgScanProcesses               OK (%u surec)\n", n); pass++;
        uint32_t act = 0;
        for (uint32_t i = 0; i < n; i++) act += list[i].active ? 1 : 0;
        printf("     pslist aktif: %u / psscan toplam: %u\n", act, n);
    } else { printf(" [ ] vgScanProcesses               HATA\n"); fail++; }

    // sanal çeviri testi: System DTB ile kernel VA çevir
    uint64_t dtb = A.sysDtb();
    if (dtb) {
        uint64_t gpa = 0;
        VgProcess sys; ZeroMemory(&sys, sizeof(sys));
        bool found = false;
        for (uint32_t i = 0; i < n; i++) if (list[i].pid == 4) { sys = list[i]; found = true; break; }
        if (found && info.offsLinks) {
            uint64_t sysEprocVa = sys.linksVa - info.offsLinks;
            if (A.virt2phys(dtb, sysEprocVa, &gpa) == VG_OK) {
                printf(" [+] vgVirt2Phys (kernel VA)       OK (EPROCESS GPA 0x%llX)\n",
                       (unsigned long long)gpa); pass++;
            } else { printf(" [ ] vgVirt2Phys (kernel VA)       HATA\n"); fail++; }
        }
    } else { printf(" [ ] kernel DTB bilinmiyor\n"); fail++; }

    // sanal okuma testi: süreç PE başlığı (varsa)
    if (n > 0 && dtb) {
        uint8_t mz[2] = {0};
        // explorer.exe gibi bir kullanıcı sürecinin 0x400000'ini dene
        bool any = false;
        for (uint32_t i = 0; i < n && !any; i++) {
            if (A.readVirt(list[i].dtb, 0x400000, mz, 2) == VG_OK && mz[0] == 'M' && mz[1] == 'Z') {
                printf(" [+] vgReadVirt (0x400000 -> 'MZ') OK (%s)\n", list[i].name); pass++; any = true;
            }
        }
        if (!any) { printf(" [-] vgReadVirt MZ testi           atlandi (eslesen surec yok)\n"); }
    }

    printf("**************** SONUC: %d PASS / %d FAIL ****************\n", pass, fail);
    return fail ? 1 : 0;
}

static int cmdPs(bool onlyActive)
{
    VgProcess list[VG_MAX_PROCESSES];
    uint32_t n = 0;
    if (ensureProcesses(list, &n)) return 1;

    printf("\n  %-4s %-6s %-6s %-18s %-18s %-16s %s\n",
           "*", "PID", "PPID", "EPROCESS(GPA)", "DTB", "LINKS(VA)", "AD");
    printf("  -----------------------------------------------------------------------------");
    printf("----------------\n");
    uint32_t shown = 0;
    for (uint32_t i = 0; i < n; i++) {
        if (onlyActive && !list[i].active) continue;
        printf("  %-4c %-6d %-6d 0x%016llX 0x%016llX 0x%014llX %s\n",
               list[i].active ? '*' : ' ', list[i].pid, list[i].ppid,
               (unsigned long long)list[i].eprocessPhys,
               (unsigned long long)list[i].dtb,
               (unsigned long long)list[i].linksVa, list[i].name);
        shown++;
    }
    printf("\n  %u surec listelendi (* = pslist zincirinde aktif; digerleri yalnizca psscan)\n", shown);
    printf("  NOT: konukta hicbir iz birakilmadi; liste tamamen host tarafinda cozumlendi.\n");
    return 0;
}

static int cmdRead(const wchar_t* sel, uint64_t va, uint32_t len)
{
    VgProcess list[VG_MAX_PROCESSES]; uint32_t n = 0;
    if (ensureProcesses(list, &n)) return 1;
    VgProcess p;
    if (!pickProcess(list, n, sel, &p)) return 1;
    printf("[CLI] %s (PID %d, DTB 0x%llX) VA 0x%llX, %u bayt okunuyor...\n",
           p.name, p.pid, (unsigned long long)p.dtb, (unsigned long long)va, len);

    uint8_t* buf = (uint8_t*)HeapAlloc(GetProcessHeap(), 0, len);
    int32_t rc = A.readVirt(p.dtb, va, buf, len);
    if (rc != VG_OK) { printf("[CLI] okuma basarisiz (kod %d — sayfa ekli olmayabilir)\n", rc); HeapFree(GetProcessHeap(), 0, buf); return 1; }
    hexdump(va, buf, len);
    HeapFree(GetProcessHeap(), 0, buf);
    return 0;
}

static int cmdWrite(const wchar_t* sel, uint64_t va, const uint8_t* bytes, uint32_t len, bool yes)
{
    VgProcess list[VG_MAX_PROCESSES]; uint32_t n = 0;
    if (ensureProcesses(list, &n)) return 1;
    VgProcess p;
    if (!pickProcess(list, n, sel, &p)) return 1;

    printf("[CLI] HEDEF: %s (PID %d) VA 0x%llX\n", p.name, p.pid, (unsigned long long)va);
    printf("[CLI] YAZILACAK (%u bayt): ", len);
    for (uint32_t i = 0; i < len; i++) printf("%02X ", bytes[i]);
    printf("\n");

    // mevcut içeriği göster
    uint8_t before[64];
    uint32_t bl = len < 64 ? len : 64;
    if (A.readVirt(p.dtb, va, before, bl) == VG_OK) {
        printf("[CLI] MEVCUT icerik:\n");
        hexdump(va, before, bl);
    }

    if (!yes) {
        printf("[CLI] Emin misiniz? Konuk surecinin bellegi DEGISECEK. (y/N): ");
        int c = getchar();
        if (c != 'y' && c != 'Y') { printf("[CLI] iptal edildi\n"); return 1; }
    }

    int32_t rc = A.writeVirt(p.dtb, va, bytes, len);
    if (rc != VG_OK) { printf("[CLI] yazma basarisiz (kod %d)\n", rc); return 1; }
    printf("[CLI] YAZILDI. Dogrulama:\n");
    uint8_t after[64];
    if (A.readVirt(p.dtb, va, after, bl) == VG_OK) hexdump(va, after, bl);
    return 0;
}

static int cmdPhysRead(uint64_t gpa, uint32_t len)
{
    uint8_t* buf = (uint8_t*)HeapAlloc(GetProcessHeap(), 0, len);
    int32_t rc = A.readPhys(gpa, buf, len);
    if (rc != VG_OK) { printf("[CLI] fiziksel okuma basarisiz (kod %d)\n", rc); HeapFree(GetProcessHeap(), 0, buf); return 1; }
    hexdump(gpa, buf, len);
    HeapFree(GetProcessHeap(), 0, buf);
    return 0;
}

static int cmdPhysWrite(uint64_t gpa, const uint8_t* bytes, uint32_t len, bool yes)
{
    if (!yes) {
        printf("[CLI] Konuk FIZIKSEL bellegine %u bayt yazilacak. Emin misiniz? (y/N): ", len);
        int c = getchar();
        if (c != 'y' && c != 'Y') { printf("[CLI] iptal edildi\n"); return 1; }
    }
    int32_t rc = A.writePhys(gpa, bytes, len);
    if (rc != VG_OK) { printf("[CLI] fiziksel yazma basarisiz (kod %d)\n", rc); return 1; }
    printf("[CLI] YAZILDI (GPA 0x%llX, %u bayt)\n", (unsigned long long)gpa, len);
    return 0;
}

static int cmdDump(const wchar_t* sel, uint64_t va, uint32_t len, const wchar_t* file)
{
    VgProcess list[VG_MAX_PROCESSES]; uint32_t n = 0;
    if (ensureProcesses(list, &n)) return 1;
    VgProcess p;
    if (!pickProcess(list, n, sel, &p)) return 1;

    uint8_t* buf = (uint8_t*)HeapAlloc(GetProcessHeap(), 0, len);
    printf("[CLI] %s (PID %d) VA 0x%llX, %u bayt okunup dosyaya yaziliyor...\n",
           p.name, p.pid, (unsigned long long)va, len);
    int32_t rc = A.readVirt(p.dtb, va, buf, len);
    if (rc != VG_OK) { printf("[CLI] okuma basarisiz (kod %d)\n", rc); HeapFree(GetProcessHeap(), 0, buf); return 1; }

    HANDLE h = CreateFileW(file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) { printf("[CLI] dosya acilamadi (%lu)\n", GetLastError()); HeapFree(GetProcessHeap(), 0, buf); return 1; }
    DWORD wr = 0;
    WriteFile(h, buf, len, &wr, NULL);
    CloseHandle(h);
    HeapFree(GetProcessHeap(), 0, buf);
    printf("[CLI] %lu bayt yazildi: %ls\n", wr, file);
    return 0;
}

static int cmdScan(const wchar_t* sel, const uint8_t* pat, uint32_t patLen)
{
    VgProcess list[VG_MAX_PROCESSES]; uint32_t n = 0;
    if (ensureProcesses(list, &n)) return 1;
    VgProcess p;
    if (!pickProcess(list, n, sel, &p)) return 1;

    uint64_t results[512];
    uint32_t found = 0;
    printf("[CLI] %s (PID %d) kullanici VA uzayinda desen araniyor...\n", p.name, p.pid);
    int32_t rc = A.scanVirt(p.dtb, pat, patLen, 512, results, &found);
    if (rc != VG_OK) { printf("[CLI] tarama basarisiz (kod %d)\n", rc); return 1; }
    for (uint32_t i = 0; i < found; i++)
        printf("  [%u] VA 0x%016llX\n", i, (unsigned long long)results[i]);
    printf("[CLI] toplam %u eslesme\n", found);
    return 0;
}

static int cmdPhysScan(const uint8_t* pat, uint32_t patLen)
{
    uint64_t results[512];
    uint32_t found = 0;
    int32_t rc = A.scanPhys(pat, patLen, 512, results, &found);
    if (rc != VG_OK) { printf("[CLI] tarama basarisiz (kod %d)\n", rc); return 1; }
    for (uint32_t i = 0; i < found; i++)
        printf("  [%u] GPA 0x%016llX\n", i, (unsigned long long)results[i]);
    printf("[CLI] toplam %u eslesme\n", found);
    return 0;
}

static int cmdHandles(const wchar_t* sel)
{
    VgProcess list[VG_MAX_PROCESSES]; uint32_t n = 0;
    if (ensureProcesses(list, &n)) return 1;
    VgProcess p;
    if (!pickProcess(list, n, sel, &p)) return 1;

    VgHandleEntry entries[VG_MAX_HANDLES];
    uint32_t cnt = 0;
    printf("[CLI] %s (PID %d) handle tablosu cozumleniyor (DENEYSEL)...\n", p.name, p.pid);
    int32_t rc = A.dumpHandles(p.eprocessPhys, entries, VG_MAX_HANDLES, &cnt);
    if (rc != VG_OK) { printf("[CLI] handle cozumlemesi basarisiz (kod %d)\n", rc); return 1; }

    printf("\n  %-12s %-18s %-10s %s\n", "HANDLE", "NESNE (VA)", "ERISIM", "RAW");
    printf("  --------------------------------------------------------------\n");
    for (uint32_t i = 0; i < cnt; i++)
        printf("  0x%04llX     0x%016llX 0x%08X q0=%016llX q1=%016llX\n",
               (unsigned long long)entries[i].handleValue,
               (unsigned long long)entries[i].objectPtr,
               entries[i].grantedAccess,
               (unsigned long long)entries[i].rawEntryQ0,
               (unsigned long long)entries[i].rawEntryQ1);
    printf("\n  %u handle (DENEYSEL: Win10 sifreli girdi formati ile cozumlendi)\n", cnt);
    return 0;
}

// ---------------------------------------------------------------------------
// usage
// ---------------------------------------------------------------------------
static void usage(void)
{
    printf("vmxgate v%d.%d — agentless VMware konuk erisimi (host usermode, surucusuz)\n",
           VG_VERSION_MAJOR, VG_VERSION_MINOR);
    printf("Teknik: vmware-vmx.exe icindeki .vmem eslemesi uzerinden konuk RAM'i\n\n");
    printf("KULLANIM: vmxgate.exe [secenekler] <komut> [parametreler]\n\n");
    printf("KOMUTLAR:\n");
    printf("  info                              baglanti + RAM esleme bilgisi\n");
    printf("  selftest                          tam tanilama zinciri\n");
    printf("  ps [-a]                           konuk surec listesi (-a: sadece aktif)\n");
    printf("  read <pid|*ad> <va> <uzunluk>     surec VA'dan hexdump\n");
    printf("  write <pid|*ad> <va> <hex>        surec VA'ya yaz (soru sorar)\n");
    printf("  physread <gpa> <uzunluk>          fiziksel bellekten hexdump\n");
    printf("  physwrite <gpa> <hex>             fiziksel bellege yaz\n");
    printf("  dump <pid|*ad> <va> <uzunluk> <dosya>\n");
    printf("  scan <pid|*ad> <hex-desen>        surec VA uzayinda desen ara\n");
    printf("  physscan <hex-desen>              tum konuk RAM'inde ara\n");
    printf("  handles <pid|*ad>                 handle tablosu (DENEYSEL)\n");
    printf("  mods <pid|*ad>                    surecin modul listesi (PEB->Ldr)\n");
    printf("  calluser <pid|*ad> [secenekler]   KONUKTA USERMODE CAGRI (DENEYSEL)\n");
    printf("      --dll user32.dll --func MessageBoxW  cagrilacak fonksiyon (export)\n");
    printf("      --text \"...\" --caption \"...\"  MessageBox metinleri\n");
    printf("      --rcx/--rdx/--r8/--r9 0x..   ham argumanlar (denemefunc_ icin)\n");
    printf("      --rcxs/--rdxs/--r8s/--r9s \"...\"  ANSI string arguman (mağaraya yazilir,\n");
    printf("                                    isaretcisi kayitciya koyulur; WinExec gibi)\n");
    printf("      --rcxw/--rdxw/--r8w/--r9w \"...\"  UTF-16 string arguman\n");
    printf("      --rva 0x..   --dll icindeki RVA'dan cagri (export'suz fonksiyon)\n");
    printf("      --addr 0x..  mutlak VA'dan cagri (export'suz fonksiyon)\n");
    printf("      --dry                        sadece planla, yazma\n");
    printf("      (VM askida olmali: zbx vm suspend 0)\n\n");
    printf("SECENEKLER:\n");
    printf("  -v / -vv                          debug / trace seviyesi log\n");
    printf("  --vmem <dosya>                    ASIKI VM'in .vmem dosyasindan calis\n");
    printf("  --vmid <pid>                      birden fazla VM varsa vmware-vmx secimi\n");
    printf("  --readonly                        yazma hakki isteme (gvenli mod)\n");
    printf("  --relaxed                         gevsek .vmem bolge filtreleri\n");
    printf("  --offs links=0x448[,name=0x450][,ppid=0x540]  ofsetleri elle zorla\n");
    printf("  --yes                             yazma onayini atla\n");
    printf("  --logfile <dosya>                 loglari dosyaya da yaz\n");
    printf("  psfull [pid|*ad]                  surec listesi TUM degerlerle (x2)\n");
    printf("  threads <pid|*ad>                 surecin thread'leri (ETHREAD taramasi)\n");
    printf("  handles <pid|*ad> [--raw]         handle tablosu v2 (kalibre + tip adlari)\n");
    printf("  pe <pid|*ad> <mod> [--sec|--exp|--imp|--find X]\n");
    printf("                                    modul PE cozumlemesi (python27.dll!Py_None)\n");
    printf("  vads <pid|*ad> / free <pid|*ad>   VA uzayi haritasi / serbest bellek\n");
    printf("  search <pid|*ad> <hex> [--str s] [--val u32=..] [--max N]\n");
    printf("                                    jokerli (??) desen/dize/deger arama\n");
    printf("  peek <pid|*ad> <va> [n]           adresin ilk n bayti (varsayilan 5)\n");
    printf("  ver                               VMware surumu + host bilgisi\n");
    printf("  vms                               VM envanteri (calisan/kapali/guestOS)\n");
    printf("  vmstart <vmx> [gui] / vmstop <vmx> [hard] / vmsuspend <vmx>\n");
    printf("  kernel                            konuk kernel kesfi (KPCR/SSDT/nt/SSN)\n");
    printf("  guard [--dur 180] [--prefix chea] [--all]\n");
    printf("                                    CE-GUARD: NtOpenProcess yakala+engelle,\n");
    printf("                                    host'ta 3dk MessageBox, canli telemetri\n");
    printf("\nORNEKLER:\n");
    printf("  vmxgate.exe -v ps\n");
    printf("  vmxgate.exe read *explorer.exe 0x400000 200\n");
    printf("  vmxgate.exe -vv scan *notepad.exe 4883EC2857\n");
    printf("  vmxgate.exe psfull *explorer.exe\n");
    printf("  vmxgate.exe threads *Test_64.exe\n");
    printf("  vmxgate.exe handles *csrss.exe\n");
    printf("  vmxgate.exe pe *Test_64.exe Test_64.exe --exp\n");
    printf("  vmxgate.exe free *explorer.exe\n");
    printf("  vmxgate.exe search *Test_64.exe \"48 8B ?? 05\"\n");
    printf("  vmxgate.exe peek *Test_64.exe 7FF6073E14C0 5\n");
    printf("  vmxgate.exe guard --dur 180\n");
    printf("  vmxgate.exe selftest\n");
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------
struct Globals {
    uint32_t logLevel = VG_LOG_INFO;
    uint32_t vmxPid = 0;
    uint32_t readOnly = 0;
    uint32_t relaxed = 0;
    uint32_t offsLinks = 0, offsName = 0, offsPpid = 0;
    uint32_t vmemMode = 0;
    const wchar_t* vmemPath = NULL;
    bool yes = false;
    const wchar_t* logfile = NULL;
};

static bool parseOffsets(const wchar_t* s, Globals* g)
{
    wchar_t tmp[256];
    wcsncpy_s(tmp, 256, s, _TRUNCATE);
    wchar_t* ctx = NULL;
    for (wchar_t* tok = wcstok_s(tmp, L",", &ctx); tok; tok = wcstok_s(NULL, L",", &ctx)) {
        wchar_t* eq = wcschr(tok, L'=');
        if (!eq) return false;
        *eq = 0;
        uint64_t v = _wcstoui64(eq + 1, NULL, 16);
        if (wcscmp(tok, L"links") == 0) g->offsLinks = (uint32_t)v;
        else if (wcscmp(tok, L"name") == 0) g->offsName = (uint32_t)v;
        else if (wcscmp(tok, L"ppid") == 0) g->offsPpid = (uint32_t)v;
        else return false;
    }
    return true;
}

int wmain(int argc, wchar_t** argv)
{
    if (argc < 2) { usage(); return 0; }

    Globals g;
    int argi = 1;

    for (; argi < argc; argi++) {
        const wchar_t* a = argv[argi];
        if (wcscmp(a, L"-v") == 0) { g.logLevel = VG_LOG_DEBUG; }
        else if (wcscmp(a, L"-vv") == 0) { g.logLevel = VG_LOG_TRACE; }
        else if (wcscmp(a, L"--vmid") == 0 && argi + 1 < argc) { parseDec32(argv[++argi], &g.vmxPid); }
        else if (wcscmp(a, L"--readonly") == 0) { g.readOnly = 1; }
        else if (wcscmp(a, L"--relaxed") == 0) { g.relaxed = 1; }
        else if (wcscmp(a, L"--yes") == 0 || wcscmp(a, L"-y") == 0) { g.yes = true; }
        else if (wcscmp(a, L"--offs") == 0 && argi + 1 < argc) {
            if (!parseOffsets(argv[++argi], &g)) { printf("[CLI] --offs bicimi hatali\n"); return 1; }
        }
        else if (wcscmp(a, L"--logfile") == 0 && argi + 1 < argc) { g.logfile = argv[++argi]; }
        else if (wcscmp(a, L"--vmem") == 0 && argi + 1 < argc) {
            g.vmemMode = 1;
            g.vmemPath = argv[++argi];
        }
        else break;
    }

    if (argi >= argc) { usage(); return 0; }
    const wchar_t* cmd = argv[argi++];

    if (!loadApi()) return 1;
    if (A.apiVersion() != VG_API_VERSION) {
        printf("[CLI] UYARI: DLL api surumu uyusmuyor\n");
    }
    if (g.logfile) A.setLogFile(g.logfile);

    VGConfig cfg;
    ZeroMemory(&cfg, sizeof(cfg));
    cfg.structSize = sizeof(VGConfig);
    cfg.logLevel = g.logLevel;
    cfg.vmxPid = g.vmxPid;
    cfg.readOnly = g.readOnly;
    cfg.relaxedScan = g.relaxed;
    cfg.offsLinks = g.offsLinks;
    cfg.offsName = g.offsName;
    cfg.offsPpid = g.offsPpid;
    cfg.vmemMode = g.vmemMode;
    cfg.vmemPath = g.vmemPath;

    printf("[CLI] vmxgate v%d.%d — komut: %ls\n", VG_VERSION_MAJOR, VG_VERSION_MINOR, cmd);
    printf("[CLI] DLL'e baglaniliyor (vgInit -> tam erisim zinciri)...\n\n");

    int32_t rc = A.init(&cfg);
    if (rc != VG_OK) {
        printf("\n[CLI] vgInit basarisiz (kod %d). Yukaridaki loglara bakin.\n", rc);
        A.shutdown();
        return 1;
    }

    int ret = 1;
    uint64_t va = 0; uint32_t len = 0;

    if (wcscmp(cmd, L"info") == 0) {
        ret = cmdInfo();
    } else if (wcscmp(cmd, L"selftest") == 0) {
        ret = cmdSelftest();
    } else if (wcscmp(cmd, L"ps") == 0) {
        bool onlyActive = argi < argc && wcscmp(argv[argi], L"-a") == 0;
        ret = cmdPs(onlyActive);
    } else if (wcscmp(cmd, L"read") == 0 && argi + 2 < argc) {
        if (!parseHex64(argv[argi + 1], &va) || !parseDec32(argv[argi + 2], &len)) {
            printf("[CLI] read <pid|*ad> <va-hex> <uzunluk-des>\n");
        } else ret = cmdRead(argv[argi], va, len);
    } else if (wcscmp(cmd, L"write") == 0 && argi + 2 < argc) {
        uint8_t bytes[512]; uint32_t blen = 0;
        if (!parseHex64(argv[argi + 1], &va) || !parseHexBytes(argv[argi + 2], bytes, 512, &blen)) {
            printf("[CLI] write <pid|*ad> <va-hex> <hex-baytlar>\n");
        } else ret = cmdWrite(argv[argi], va, bytes, blen, g.yes);
    } else if (wcscmp(cmd, L"physread") == 0 && argi + 1 < argc) {
        if (!parseHex64(argv[argi], &va) || !parseDec32(argv[argi + 1], &len)) {
            printf("[CLI] physread <gpa-hex> <uzunluk-des>\n");
        } else ret = cmdPhysRead(va, len);
    } else if (wcscmp(cmd, L"physwrite") == 0 && argi + 1 < argc) {
        uint8_t bytes[512]; uint32_t blen = 0;
        if (!parseHex64(argv[argi], &va) || !parseHexBytes(argv[argi + 1], bytes, 512, &blen)) {
            printf("[CLI] physwrite <gpa-hex> <hex-baytlar>\n");
        } else ret = cmdPhysWrite(va, bytes, blen, g.yes);
    } else if (wcscmp(cmd, L"dump") == 0 && argi + 3 < argc) {
        if (!parseHex64(argv[argi + 1], &va) || !parseDec32(argv[argi + 2], &len)) {
            printf("[CLI] dump <pid|*ad> <va-hex> <uzunluk-des> <dosya>\n");
        } else ret = cmdDump(argv[argi], va, len, argv[argi + 3]);
    } else if (wcscmp(cmd, L"scan") == 0 && argi + 1 < argc) {
        uint8_t pat[64]; uint32_t plen = 0;
        if (!parseHexBytes(argv[argi + 1], pat, 64, &plen)) {
            printf("[CLI] scan <pid|*ad> <hex-desen> (orn: 4883EC28)\n");
        } else ret = cmdScan(argv[argi], pat, plen);
    } else if (wcscmp(cmd, L"physscan") == 0 && argi < argc) {
        uint8_t pat[64]; uint32_t plen = 0;
        if (!parseHexBytes(argv[argi], pat, 64, &plen)) {
            printf("[CLI] physscan <hex-desen>\n");
        } else ret = cmdPhysScan(pat, plen);
    } else if (wcscmp(cmd, L"diag") == 0) {
        ret = A.diagnose() == VG_OK ? 0 : 1;
    } else if (wcscmp(cmd, L"handles1") == 0 && argi < argc) {
        ret = cmdHandles(argv[argi]);          // v1 (eski deneysel)
    } else if (wcscmp(cmd, L"mods") == 0 && argi < argc) {
        ret = cmdMods(argv[argi]);
    } else if (wcscmp(cmd, L"calluser") == 0 && argi < argc) {
        ret = cmdCallUser(argc, argv, argi);
    } else if (wcscmp(cmd, L"psfull") == 0) {
        ret = cmdPsFull(argi < argc ? argv[argi] : NULL);
    } else if (wcscmp(cmd, L"threads") == 0 && argi < argc) {
        ret = cmdThreads(argv[argi]);
    } else if (wcscmp(cmd, L"handles") == 0 && argi < argc) {
        uint32_t raw = (argi + 1 < argc && wcscmp(argv[argi+1], L"--raw") == 0) ? 1u : 0u;
        ret = cmdHandles2(argv[argi], raw);
    } else if (wcscmp(cmd, L"pe") == 0 && argi + 1 < argc) {
        int s = 0, e = 0, m = 0; const wchar_t* filt = NULL;
        for (int i = argi + 2; i < argc; i++) {
            if (wcscmp(argv[i], L"--sec") == 0) s = 1;
            else if (wcscmp(argv[i], L"--exp") == 0) e = 1;
            else if (wcscmp(argv[i], L"--imp") == 0) m = 1;
            else if (wcscmp(argv[i], L"--all") == 0) { s = e = m = 1; }
            else if (wcscmp(argv[i], L"--find") == 0 && i + 1 < argc) filt = argv[++i];
        }
        ret = cmdPe(argv[argi], argv[argi+1], s, e, m, filt);
    } else if ((wcscmp(cmd, L"vads") == 0 || wcscmp(cmd, L"free") == 0) && argi < argc) {
        ret = cmdVads(argv[argi], wcscmp(cmd, L"free") == 0);
    } else if (wcscmp(cmd, L"search") == 0 && argi + 1 < argc) {
        const wchar_t *pat = argv[argi+1], *strp = NULL, *valp = NULL;
        uint32_t mx = 512;
        for (int i = argi + 2; i < argc; i++) {
            if (wcscmp(argv[i], L"--str") == 0 && i + 1 < argc) strp = argv[++i];
            else if (wcscmp(argv[i], L"--val") == 0 && i + 1 < argc) valp = argv[++i];
            else if (wcscmp(argv[i], L"--max") == 0 && i + 1 < argc)
                mx = (uint32_t)wcstoul(argv[++i], NULL, 10);
        }
        ret = cmdSearch(argv[argi], pat, strp, valp, mx);
    } else if (wcscmp(cmd, L"peek") == 0 && argi + 1 < argc) {
        uint64_t va2 = 0; uint32_t n2 = 5;
        if (parseHex64(argv[argi+1], &va2)) {
            if (argi + 2 < argc) parseDec32(argv[argi+2], &n2);
            ret = cmdPeek(argv[argi], va2, n2 ? n2 : 5);
        } else printf("[CLI] peek <pid|*ad> <va-hex> [n]\n");
    } else if (wcscmp(cmd, L"ver") == 0) {
        ret = cmdHostVer();
    } else if (wcscmp(cmd, L"vms") == 0) {
        ret = cmdVms();
    } else if (wcscmp(cmd, L"vmstart") == 0 && argi < argc) {
        ret = cmdVmStart(argv[argi],
                         argi + 1 < argc && wcscmp(argv[argi+1], L"gui") == 0);
    } else if (wcscmp(cmd, L"vmstop") == 0 && argi < argc) {
        ret = cmdVmStop(argv[argi],
                        argi + 1 < argc && wcscmp(argv[argi+1], L"hard") == 0);
    } else if (wcscmp(cmd, L"vmsuspend") == 0 && argi < argc) {
        ret = cmdVmSuspend(argv[argi]);
    } else if (wcscmp(cmd, L"kernel") == 0) {
        ret = cmdKernelInfo();
    } else if (wcscmp(cmd, L"guard") == 0) {
        ret = cmdGuard(argc, argv, argi, g.vmemPath, g.vmxPid);
    } else if (wcscmp(cmd, L"help") == 0 || wcscmp(cmd, L"--help") == 0) {
        usage(); ret = 0;
    } else {
        printf("[CLI] Bilinmeyen komut veya eksik parametre: %ls\n\n", cmd);
        usage(); ret = 1;
    }

    A.shutdown();
    FreeLibrary(A.h);
    return ret;
}

// kernel bilgisi komutu (dispatch icin)
int cmdKernelInfo(void)
{
    VgKernelInfo K;
    printf("[KERN] konuk kernel kesfi basliyor (KPCR -> SSDT -> nt -> SSN)...\n");
    if (A.initKernel(&K) != VG_OK) { printf("[KERN] kesif basarisiz\n"); return 1; }
    return 0;
}
