// ============================================================================
//  vmxgate — cli/cli_guard.cpp   (v1.5)
//  CE-GUARD: konuktaki NtOpenProcess çağrılarını host'tan yakala & engelle.
//
//  KULLANICI AKIŞI (tek komut):
//    vmxgate3.exe guard [--dur 180] [--prefix chea] [--all] [--vmx <yol>]
//      1) VM'i vmrun ile askıya alır
//      2) kernel keşfi (KPCR -> SSDT -> ntoskrnl -> ZwOpenProcess SSN)
//      3) stub'u nt .text mağarasına yazar, SSDT[NtOpenProcess] noktası
//      4) VM'i devam ettirir
//      5) HOST EKRANINDA MessageBox: "3 dakika boyunca aktif olarak
//         engellemeyi başlattım" (MessageBoxTimeoutW ile süre sonunda
//         kendiliğinden kapanır) — bu sırada konsolda engellenen denemeler
//         canlı akar
//      6) süre bitince: askıya al -> SSDT'yi orijinaline döndür -> devam
//
//  FAZLAR (betikler için):
//    guard --phase install [--prefix X] [--all]   (VM askıda olmalı)
//    guard --phase monitor --dur <sn> [--state <dosya>]
//    guard --phase remove  [--state <dosya>]
//  Guard durumu exe'nin yanındaki vmxgate_guard.state dosyasına yazılır
//  (süreçler arası taşınabilirlik için; kaldırma yine SSDT doğrulamalıdır).
// ============================================================================
#define WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <shellapi.h>
#include "cli_api.hpp"

extern int cmdVmSuspend(const wchar_t* vmxPath);      // cli_host.cpp
extern int cmdVmStart(const wchar_t* vmxPath, int gui);
extern int cmdVmStop(const wchar_t* vmxPath, int hard);

// ---------------------------------------------------------------------------
// durum dosyası
// ---------------------------------------------------------------------------
static void guardStatePath(wchar_t* out, size_t cap)
{
    wchar_t self[MAX_PATH];
    GetModuleFileNameW(NULL, self, MAX_PATH);
    wchar_t* slash = wcsrchr(self, L'\\');
    if (slash) *slash = 0;
    _snwprintf(out, cap, L"%s\\vmxgate_guard.state", self);
}

typedef struct _GUARDFILE {
    uint64_t stubVa, dataVa, ssdtEntryVa, originalEntry, ntBase, ssdtArrayVa;
    uint32_t index, entrySize, installed;
    char     prefix[8];
} GUARDFILE;

static bool guardStateSave(const GUARDFILE* g)
{
    wchar_t p[MAX_PATH]; guardStatePath(p, MAX_PATH);
    FILE* f = _wfopen(p, L"wb");
    if (!f) return false;
    fwrite(g, sizeof(*g), 1, f);
    fclose(f);
    return true;
}
static bool guardStateLoad(GUARDFILE* g)
{
    wchar_t p[MAX_PATH]; guardStatePath(p, MAX_PATH);
    FILE* f = _wfopen(p, L"rb");
    if (!f) return false;
    size_t r = fread(g, sizeof(*g), 1, f);
    fclose(f);
    return r == 1;
}

// ---------------------------------------------------------------------------
// yardımcılar
// ---------------------------------------------------------------------------
static void printKernelChain(const VgKernelInfo* K)
{
    printf("\n  [K1] KPCR (gs tabani)     : 0x%016llX\n", (unsigned long long)K->kpcrVa);
    printf("  [K2] gs:0x188 CurrentThread: 0x%016llX (KTHREAD->Process=+0x%X ile"
           " System EPROCESS'e dogrulandi)\n",
           (unsigned long long)K->idleThreadVa, K->kthreadProcOff);
    printf("  [K3] ntoskrnl tabani      : 0x%016llX (build %u)\n",
           (unsigned long long)K->ntBase, K->ntBuild);
    printf("  [K4] KeServiceDescriptorTable: 0x%016llX (SSDT dizisi 0x%016llX, %u hizmet)\n",
           (unsigned long long)K->ssdtDescVa, (unsigned long long)K->ssdtArrayVa,
           K->ssdtLimit);
    printf("  [K5] nt!NtOpenProcess     : 0x%016llX\n", (unsigned long long)K->ntOpenProcessVa);
    printf("  [K6] SSN (ZwOpenProcess)  : 0x%X  ->  SSDT[%u] = 0x%016llX %s\n",
           K->openProcessIndex, K->openProcessIndex,
           (unsigned long long)K->ssdtOpenProcessVa,
           K->ssdtOpenProcessVa == K->ntOpenProcessVa ? "(CAPRAZ DOGRULANDI)" : "(DIKKAT)");
    printf("  [K7] kernel magarasi      : 0x%016llX (%u bayt, nt .text sonu)\n",
           (unsigned long long)K->kernelCaveVa, K->kernelCaveLen);
    if (K->psProcessTypeVa) {
        printf("  [K8] PsProcessType        : 0x%016llX  ObTypeIndexTable: 0x%016llX (%u tip)\n",
               (unsigned long long)K->psProcessTypeVa,
               (unsigned long long)K->obTypeIndexTableVa, K->obTypeCount);
    }
}

// ---------------------------------------------------------------------------
// FAZ: install
// ---------------------------------------------------------------------------
static int guardPhaseInstall(const wchar_t* prefix, uint32_t blockAll)
{
    VgKernelInfo K;
    printf("[GUARD][install] kernel kesfi basliyor (VM askida olmali)...\n");
    int rc = A.initKernel(&K);
    if (rc != VG_OK) { printf("[GUARD] kernel kesfi basarisiz (kod %d)\n", rc); return 1; }
    printKernelChain(&K);

    // çağıran süreçleri göster (bilgi)
    VgProcess list[VG_MAX_PROCESSES]; uint32_t n = 0;
    if (A.scanProcs(list, VG_MAX_PROCESSES, &n) == VG_OK) {
        char pfx[8]; uint32_t pl = 0;
        for (const wchar_t* q = prefix; *q && pl < 7; q++) pfx[pl++] = (char)*q;
        pfx[pl] = 0;
        printf("\n  [BILGI] '%s' ile baslayan surecler (engellenecek cagiranlar):\n", pfx);
        int found = 0;
        for (uint32_t i = 0; i < n; i++) {
            if (_strnicmp(list[i].name, pfx, pl) == 0) {
                printf("         PID %-6d %s\n", list[i].pid, list[i].name);
                found++;
            }
        }
        if (!found) printf("         (su an yok — '%s' adli surec baslayinca yakalanacak)\n", pfx);
    }

    VgGuardConfig cfg;
    ZeroMemory(&cfg, sizeof(cfg));
    cfg.structSize = sizeof(cfg);
    cfg.blockAll = blockAll;
    for (int i = 0; i < 7 && prefix[i]; i++)
        cfg.namePrefix[i] = (char)(prefix[i] | 0x20);

    VgGuardState st;
    rc = A.guardInstall(&cfg, &st);
    if (rc != VG_OK) { printf("[GUARD] kurulum basarisiz (kod %d)\n", rc); return 1; }

    GUARDFILE gf;
    ZeroMemory(&gf, sizeof(gf));
    gf.stubVa = st.stubVa; gf.dataVa = st.dataVa;
    gf.ssdtEntryVa = st.ssdtEntryVa; gf.originalEntry = st.originalEntry;
    gf.ntBase = K.ntBase; gf.ssdtArrayVa = K.ssdtArrayVa;
    gf.index = st.index; gf.entrySize = st.entrySize; gf.installed = 1;
    for (int i = 0; i < 7 && prefix[i]; i++) gf.prefix[i] = (char)(prefix[i] | 0x20);
    guardStateSave(&gf);

    printf("\n  KURULDU: SSDT[%u] -> stub 0x%llX (%u bayt girdi) | telemetri 0x%llX |"
           " on ek '%s'%s\n",
           st.index, (unsigned long long)st.stubVa, st.entrySize,
           (unsigned long long)st.dataVa,
           gf.prefix, blockAll ? " | TUM CAGIRANLAR" : "");
    printf("GUARD_INSTALLED\n");
    return 0;
}

// ---------------------------------------------------------------------------
// v1.6.1: guard fazlari (monitor/status/remove) A.sysDtb() kullanır ama DTB
// yalnız süreç taramasından doluyor — fazda tarama yoksa 0 kalır ve tüm
// okuma/yazmalar sessizce başarısız olur (status hep 0 basıyordu!).
// ---------------------------------------------------------------------------
static void guardEnsureDtb(void)
{
    if (A.sysDtb()) return;
    static VgProcess tmp[16]; uint32_t n = 0;
    if (A.scanProcs(tmp, 16, &n) == VG_OK && n) {
        printf("[GUARD] System DTB hazirlandi (0x%llX, %u surec)\n",
               (unsigned long long)A.sysDtb(), n);
    } else {
        printf("[GUARD] UYARI: System DTB cozulemedi — okumalar basarisiz olabilir\n");
    }
}

// ---------------------------------------------------------------------------
// FAZ: monitor
// ---------------------------------------------------------------------------
static int guardPhaseMonitor(uint32_t durSec, int box)
{
    GUARDFILE gf;
    if (!guardStateLoad(&gf) || !gf.installed) {
        printf("[GUARD][monitor] kurulu guard yok\n");
        return 1;
    }
    guardEnsureDtb();
    printf("[GUARD][monitor] %u sn boyunca izleniyor (telemetri 0x%llX)...\n",
           durSec, (unsigned long long)gf.dataVa);

    // MessageBox (isteğe bağlı): süre sonunda kendiliğinden kapanır
    typedef int (WINAPI *MBTW)(HWND, LPCWSTR, LPCWSTR, UINT, WORD, DWORD);
    static MBTW mbtw = NULL;
    if (!mbtw) mbtw = (MBTW)GetProcAddress(GetModuleHandleW(L"user32.dll"),
                                           "MessageBoxTimeoutW");

    if (box) {
        wchar_t text[512];
        _snwprintf(text, 512,
            L"CE-GUARD AKTİF!\n\n"
            L"Konuk Windows'ta NtOpenProcess engellemesi %u dakika (%u sn) boyunca aktif.\n"
            L"Şimdi konukta Cheat Engine ile bir süreç açmayı deneyebilirsin.\n\n"
            L"Engellenen denemeler bu kutunun arkasındaki konsolda canlı akıyor.\n"
            L"(Cheat Engine'de 'Failure opening the process' / erişim reddi görmen beklenir.)",
            durSec / 60, durSec);
        if (mbtw) {
            mbtw(NULL, text, L"vmxgate CE-GUARD — 3 dakika aktif engelleme",
                 MB_OK | MB_ICONWARNING | MB_SETFOREGROUND | MB_TOPMOST, 0,
                 durSec * 1000);
        } else {
            printf("%ls\n", text);
            Sleep(durSec * 1000);
        }
        return 0;
    }

    uint64_t lastSeen = (uint64_t)-1, lastCaught = 0, lastCaller = 0, lastAccess = 0;
    printf("  [sn] gorulen / engellenen — son cagiran EPROCESS, erisim maskesi\n");
    for (uint32_t t = 0; t < durSec; t += 2) {
        VgGuardStats st; ZeroMemory(&st, sizeof(st));
        A.guardReadTelem(gf.dataVa, &st);   // v6: capraz surec okuma
        if (st.seenCount != lastSeen || st.blockedCount != lastCaught) {
            printf("  [%3u sn] gorulen: %llu | engellenen: %llu | cagiran EPROCESS: 0x%llX"
                   " | erisim: 0x%llX\n",
                   t, (unsigned long long)st.seenCount,
                   (unsigned long long)st.blockedCount,
                   (unsigned long long)st.lastCallerEprocess,
                   (unsigned long long)st.lastDesiredAccess);
            if (lastCaller && st.lastCallerEprocess != lastCaller)
                printf("         (cagiran degisti: 0x%llX -> 0x%llX)\n",
                       (unsigned long long)lastCaller,
                       (unsigned long long)st.lastCallerEprocess);
            if (lastAccess && st.lastDesiredAccess != lastAccess)
                printf("         (erisim maskesi degisti: 0x%llX -> 0x%llX)\n",
                       (unsigned long long)lastAccess,
                       (unsigned long long)st.lastDesiredAccess);
            fflush(stdout);
            lastSeen = st.seenCount; lastCaught = st.blockedCount;
            lastCaller = st.lastCallerEprocess; lastAccess = st.lastDesiredAccess;
        }
        Sleep(2000);
    }
    return 0;
}

// ---------------------------------------------------------------------------
// FAZ: remove
// ---------------------------------------------------------------------------
static int guardPhaseRemove(void)
{
    GUARDFILE gf;
    if (!guardStateLoad(&gf) || !gf.installed) {
        printf("[GUARD][remove] kurulu guard yok\n");
        return 1;
    }
    guardEnsureDtb();
    // SSDT girdisi hâlâ stub'a mı bakıyor? (VM reboot edildiyse dokunma!)
    uint32_t esz = gf.entrySize ? gf.entrySize : 8;
    uint64_t cur = 0;
    if (esz == 4) {
        uint32_t c32 = 0;
        if (A.readVirt(A.sysDtb(), gf.ssdtEntryVa, &c32, 4) == VG_OK)
            cur = c32;
    } else {
        A.readVirt(A.sysDtb(), gf.ssdtEntryVa, &cur, 8);
    }
    if (cur) {
        uint64_t decoded = gf.ssdtArrayVa + ((int64_t)(int32_t)(uint32_t)cur >> 4);
        if (decoded != gf.stubVa) {
            printf("[GUARD][remove] DIKKAT: SSDT[%u] stub'a isaret etmiyor"
                   " (0x%llX) — VM reboot mu edildi? Dokunulmadi.\n",
                   gf.index, (unsigned long long)decoded);
            return 1;
        }
    }

    // istatistiği yakala (kaldırmadan önce)
    uint64_t blk[3] = { 0, 0, 0 };
    A.readVirt(A.sysDtb(), gf.dataVa, blk, 24);

    // v1.6.1: bağımsız süreçte DLL'in bellek-içi guard durumu yok
    // (g_vg.guard.installed=0) — geri yazmayı BIZ yapıyoruz:
    //   1) SSDT girdisini orijinaline döndür (girdi genişliği kadar bayt)
    //   2) doğrula, 3) mağarayı temizle
    if (A.writeVirt(A.sysDtb(), gf.ssdtEntryVa, &gf.originalEntry, esz) != VG_OK) {
        printf("[GUARD][remove] SSDT geri yazma BASARISIZ — guard halen kurulu!\n");
        return 1;
    }
    uint64_t chk = 0;
    if (esz == 4) {
        uint32_t c32 = 0;
        if (A.readVirt(A.sysDtb(), gf.ssdtEntryVa, &c32, 4) == VG_OK) chk = c32;
    } else {
        A.readVirt(A.sysDtb(), gf.ssdtEntryVa, &chk, 8);
    }
    if (chk != gf.originalEntry) {
        printf("[GUARD][remove] geri okuma uyusmadi (0x%llX != 0x%llX)\n",
               (unsigned long long)chk, (unsigned long long)gf.originalEntry);
        return 1;
    }
    uint8_t zeros[0x68]; ZeroMemory(zeros, sizeof(zeros));
    A.writeVirt(A.sysDtb(), gf.stubVa, zeros, sizeof(zeros));

    gf.installed = 0;
    guardStateSave(&gf);
    printf("GUARD_REMOVED blocked=%llu\n", (unsigned long long)blk[0]);
    printf("  SSDT orijinale dondu, magara temizlendi. Toplam engellenen: %llu\n",
           (unsigned long long)blk[0]);
    return 0;
}

// ---------------------------------------------------------------------------
// ORKESTRATOR (kullanıcı tek komut akışı)
// ---------------------------------------------------------------------------
static int spawnSelf(const wchar_t* extraArgs, const wchar_t* vmemPath,
                     uint32_t vmid, int waitMs)
{
    wchar_t self[MAX_PATH]; GetModuleFileNameW(NULL, self, MAX_PATH);
    wchar_t cmd[2048] = L"";
    if (vmemPath)
        _snwprintf(cmd, 2048, L"\"%s\" --vmem \"%s\" %ls", self, vmemPath, extraArgs);
    else if (vmid)
        _snwprintf(cmd, 2048, L"\"%s\" --vmid %u %ls", self, vmid, extraArgs);
    else
        _snwprintf(cmd, 2048, L"\"%s\" %ls", self, extraArgs);

    STARTUPINFOW si; ZeroMemory(&si, sizeof(si)); si.cb = sizeof(si);
    PROCESS_INFORMATION pi; ZeroMemory(&pi, sizeof(pi));
    if (!CreateProcessW(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) {
        printf("[GUARD] kendini baslatamadi (%lu)\n", GetLastError());
        return -1;
    }
    CloseHandle(pi.hThread);
    if (waitMs == INFINITE) {
        WaitForSingleObject(pi.hProcess, INFINITE);
    } else if (waitMs == 0) {
        // bekleme yok: bagimsiz calisir (monitor cocugu)
    } else {
        if (WaitForSingleObject(pi.hProcess, waitMs) == WAIT_TIMEOUT) {
            printf("[GUARD] (cocuk hala calisiyor — beklemeye devam)\n");
            WaitForSingleObject(pi.hProcess, INFINITE);
        }
    }
    DWORD code = 0; GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess);
    return (int)code;
}

// NTDBG icin export cozumleyici (A.readVirt tabanli)
static bool kkFindExportByBaseCli(uint64_t dtb, uint64_t base, const char* func, uint64_t* vaOut)
{
    uint8_t b[64];
    if (A.readVirt(dtb, base, b, 64) != 0 || b[0] != 'M' || b[1] != 'Z') return false;
    int32_t e = 0;
    if (A.readVirt(dtb, base + 0x3C, &e, 4) != 0 || e <= 0 || e > 0x400) return false;
    uint32_t expRva = 0, expSize = 0;
    if (A.readVirt(dtb, base + e + 0x18 + 0x70, &expRva, 4) != 0) return false;
    if (A.readVirt(dtb, base + e + 0x18 + 0x74, &expSize, 4) != 0) return false;
    if (!expRva || !expSize) return false;
    uint64_t exp = base + expRva;
    uint32_t nNames = 0, aFuncs = 0, aNames = 0, aOrds = 0;
    if (A.readVirt(dtb, exp + 0x18, &nNames, 4) != 0) return false;
    if (A.readVirt(dtb, exp + 0x1C, &aFuncs, 4) != 0) return false;
    if (A.readVirt(dtb, exp + 0x20, &aNames, 4) != 0) return false;
    if (A.readVirt(dtb, exp + 0x24, &aOrds, 4) != 0) return false;
    if (!nNames || nNames > 32768) return false;
    for (uint32_t i = 0; i < nNames; i++) {
        uint32_t nameRva = 0;
        if (A.readVirt(dtb, base + aNames + 4ull * i, &nameRva, 4) != 0) return false;
        char nm[80] = {0};
        if (A.readVirt(dtb, base + nameRva, nm, 64) != 0) continue;
        nm[63] = 0;
        if (strcmp(nm, func) != 0) continue;
        uint16_t ord = 0;
        if (A.readVirt(dtb, base + aOrds + 2ull * i, &ord, 2) != 0) return false;
        uint32_t funcRva = 0;
        if (A.readVirt(dtb, base + aFuncs + 4ull * ord, &funcRva, 4) != 0) return false;
        *vaOut = base + funcRva;
        return true;
    }
    return false;
}

int cmdGuard(int argc, wchar_t** argv, int argi, const wchar_t* vmemPath, uint32_t vmid)
{
    // argümanlar
    wchar_t prefix[16] = L"chea";
    uint32_t dur = 180, blockAll = 0;
    wchar_t phase[32] = L"";
    wchar_t vmxPath[VG_PATH_LEN] = L"";
    for (int i = argi; i < argc; i++) {
        if (wcscmp(argv[i], L"--prefix") == 0 && i + 1 < argc)
            wcsncpy_s(prefix, 16, argv[++i], _TRUNCATE);
        else if (wcscmp(argv[i], L"--all") == 0) blockAll = 1;
        else if (wcscmp(argv[i], L"--dur") == 0 && i + 1 < argc)
            dur = (uint32_t)wcstoul(argv[++i], NULL, 10);
        else if (wcscmp(argv[i], L"--phase") == 0 && i + 1 < argc)
            wcsncpy_s(phase, 32, argv[++i], _TRUNCATE);
        else if (wcscmp(argv[i], L"--vmx") == 0 && i + 1 < argc)
            wcsncpy_s(vmxPath, VG_PATH_LEN, argv[++i], _TRUNCATE);
    }

    // ---- faz komutları ----
    if (wcscmp(phase, L"ntdbg") == 0) {
        // teshis: verilen VA'dan asagi yuruyus — her MZ ve PE adimini raporla
        uint64_t startVa = 0;
        for (int i = argi; i < argc; i++)
            if (wcsncmp(argv[i], L"--va", 4) == 0 && i + 1 < argc) {
                wchar_t* endp = NULL;
                startVa = _wcstoui64(argv[++i], &endp, 16);
            }
        if (!startVa) { printf("[NTDBG] --va <hex> gerekli\n"); return 1; }
        uint64_t page = startVa & ~0xFFFull;
        printf("[NTDBG] 0x%llX'den asagi yuruyus (maks 0x4000 sayfa)\n",
               (unsigned long long)page);
        for (uint32_t steps = 0; steps < 0x4000; steps++, page -= 0x1000) {
            uint8_t hdr[0x40];
            int rc = A.readVirt(A.sysDtb(), page, hdr, 0x40);
            if (rc != 0) { continue; }
            if (hdr[0] != 'M' || hdr[1] != 'Z') continue;
            printf("[NTDBG] MZ @ 0x%llX (%u adim) e_lfanew=0x%02X%02X%02X%02X\n",
                   (unsigned long long)page, steps, hdr[0x3F], hdr[0x3E], hdr[0x3D], hdr[0x3C]);
            uint64_t nt = 0, ksd = 0;
            if (kkFindExportByBaseCli(A.sysDtb(), page, "NtOpenProcess", &nt))
                printf("[NTDBG]   NtOpenProcess export VAR: 0x%llX  <<<< NTOSKRNL!\n",
                       (unsigned long long)nt);
            else
                printf("[NTDBG]   NtOpenProcess export yok (surucu)\n");
            if (kkFindExportByBaseCli(A.sysDtb(), page, "KeServiceDescriptorTable", &ksd))
                printf("[NTDBG]   KSDT export VAR: 0x%llX\n", (unsigned long long)ksd);
        }
        printf("[NTDBG] bitti\n");
        return 0;
    }
    if (wcscmp(phase, L"install") == 0) return guardPhaseInstall(prefix, blockAll);
    if (wcscmp(phase, L"remove") == 0)  return guardPhaseRemove();
    if (wcscmp(phase, L"mode") == 0) {          // v6: aninda izleme/enforce cevrimi
        GUARDFILE gf;
        if (!guardStateLoad(&gf) || !gf.installed) { printf("GUARD kurulu degil\n"); return 1; }
        guardEnsureDtb();
        uint32_t m = wcstoul(wcscmp(prefix, L"1") == 0 ? L"1" : L"0", NULL, 10);
        if (A.guardSetMode2(gf.dataVa, m) != 0) { printf("[GUARD] mod cevrilemedi\n"); return 1; }
        printf("GUARD modu: %s\n", m ? "ENFORCE (engelleme acik)" : "IZLEME (engelleme yok)");
        return 0;
    }
    if (wcscmp(phase, L"prefix") == 0) {        // v6: aninda onek degistir
        GUARDFILE gf;
        if (!guardStateLoad(&gf) || !gf.installed) { printf("GUARD kurulu degil\n"); return 1; }
        guardEnsureDtb();
        char p8[8] = { 0 };
        for (int i = 0; i < 7 && prefix[i]; i++) p8[i] = (char)prefix[i];
        if (A.guardSetPrefix2(gf.dataVa, p8) != 0) { printf("[GUARD] onek degistirilemedi\n"); return 1; }
        printf("GUARD on eki: '%s'\n", p8);
        return 0;
    }
    if (wcscmp(phase, L"status") == 0) {
        GUARDFILE gf;
        if (guardStateLoad(&gf) && gf.installed) {
            guardEnsureDtb();
            VgGuardStats st; ZeroMemory(&st, sizeof(st));
            A.guardReadTelem(gf.dataVa, &st);   // v6: capraz surec okuma (standby toleransli)
            printf("GUARD kurulu (SSDT[%u] @0x%llX, telem 0x%llX). Oenek '%c%c%c%c', mod %u (%s)\n",
                   gf.index, (unsigned long long)gf.ssdtEntryVa,
                   (unsigned long long)gf.dataVa,
                   (char)(st.prefixDword & 0xFF), (char)((st.prefixDword >> 8) & 0xFF),
                   (char)((st.prefixDword >> 16) & 0xFF), (char)((st.prefixDword >> 24) & 0xFF),
                   st.mode, st.mode ? "ENFORCE" : "IZLEME");
            printf("Gorulen: %llu | Engellenen: %llu | Son cagiran EPROCESS: 0x%llX |"
                   " Son erisim: 0x%llX\n",
                   (unsigned long long)st.seenCount, (unsigned long long)st.blockedCount,
                   (unsigned long long)st.lastCallerEprocess,
                   (unsigned long long)st.lastDesiredAccess);
        } else printf("GUARD kurulu degil\n");
        return 0;
    }
    if (wcscmp(phase, L"monitor") == 0)
        return guardPhaseMonitor(dur, 0);
    if (wcscmp(phase, L"box") == 0)
        return guardPhaseMonitor(dur, 1);

    // ---- orkestrator ----
    printf("[GUARD] === CE-GUARD orkestrator ===\n");
    printf("[GUARD] on ek: '%ls' | sure: %u sn | mod: %ls\n",
           prefix, dur, blockAll ? L"TUM CAGIRANLAR" : L"yalniz filtrelenen");

    // 0) VMX yolunu çöz (--vmx yoksa .vmem yolundan)
    VGInfo info;
    wchar_t vmem[VG_PATH_LEN] = L"";
    if (A.getInfo(&info) == VG_OK) {
        wcscpy_s(vmem, VG_PATH_LEN, info.vmemFilePath);
        if (!vmxPath[0] && vmem[0]) {
            wchar_t dir[VG_PATH_LEN];
            wcscpy_s(dir, VG_PATH_LEN, vmem);
            wchar_t* slash = wcsrchr(dir, L'\\');
            if (slash) {
                *slash = 0;
                WIN32_FIND_DATAW fd;
                wchar_t pat[VG_PATH_LEN];
                _snwprintf(pat, VG_PATH_LEN, L"%s\\*.vmx", dir);
                HANDLE h = FindFirstFileW(pat, &fd);
                if (h != INVALID_HANDLE_VALUE) {
                    _snwprintf(vmxPath, VG_PATH_LEN, L"%s\\%s", dir, fd.cFileName);
                    FindClose(h);
                }
            }
        }
    }
    if (!vmxPath[0]) {
        printf("[GUARD] VMX yolu cozulemedi — --vmx ile verin\n");
        return 1;
    }
    printf("[GUARD] VMX: %ls\n", vmxPath);
    if (!vmem[0]) { printf("[GUARD] .vmem yolu bilinmiyor\n"); return 1; }

    // 1) askıya al
    printf("\n[GUARD] [1/6] VM askiya aliniyor (vmrun suspend)...\n");
    cmdVmSuspend(vmxPath);
    Sleep(4000);

    // 2) install (cocuk: --vmem modu)
    printf("\n[GUARD] [2/6] kurulum (kernel kesfi + SSDT yamasi)...\n");
    wchar_t args[256];
    _snwprintf(args, 256, L"guard --phase install --prefix %ls%s", prefix,
               blockAll ? L" --all" : L"");
    if (spawnSelf(args, vmem, 0, INFINITE) != 0) {
        printf("[GUARD] kurulum basarisiz — VM yine de devam ettiriliyor\n");
        cmdVmStart(vmxPath, 0);
        return 1;
    }

    // 3) devam ettir
    printf("\n[GUARD] [3/6] VM devam ettiriliyor...\n");
    cmdVmStart(vmxPath, 0);
    Sleep(6000);

    // 4) izleme + MessageBox (cocuk monitor + biz kutuyu gosteririz)
    printf("\n[GUARD] [4/6] engelleme penceresi (%u sn) — MessageBox aciliyor...\n", dur);
    _snwprintf(args, 256, L"guard --phase monitor --dur %u", dur);
    spawnSelf(args, NULL, 0 /*otomatik*/, 0);          // arka planda
    guardPhaseMonitor(dur, 1);                          // bloklayan MessageBox

    // 5) kaldır
    printf("\n[GUARD] [5/6] sure doldu — VM askiya aliniyor, guard kaldiriliyor...\n");
    cmdVmSuspend(vmxPath);
    Sleep(4000);
    int rrc = spawnSelf(L"guard --phase remove", vmem, 0, INFINITE);

    // 6) devam
    printf("\n[GUARD] [6/6] VM devam ettiriliyor.\n", vmxPath);
    cmdVmStart(vmxPath, 0);

    printf("\n[GUARD] === TAMAMLANDI ===\n");
    if (rrc != 0) printf("[GUARD] UYARI: kaldirma kodu %d — 'guard --phase status' ile kontrol et\n", rrc);
    return rrc;
}
