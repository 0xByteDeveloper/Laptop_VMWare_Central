// ============================================================================
//  ControlManager — CE OpenProcess Koruması (konsol kontrol aracı)
//  vmxgate3.dll üzerine inşa edilmiştir (vmxgate v6 guard motoru).
//  Kaynak: https://github.com/0xByteDeveloper/Laptop_VMWare_Central
//
//  Ne yapar: VMware konuğunda (sanal PC) NtOpenProcess çağrılarını GÖRÜR ve
//  istenen önekli süreçlerin (varsayılan 'chea' = Cheat Engine) açılışını
//  ENGELLER — konuğa hiçbir şey kurmadan, tamamen host tarafından.
//
//  Kullanım (interaktif):  ControlManager.exe [--vmid <vmx-PID>]
//  Kullanım (tek atım):    ControlManager.exe [--vmid <pid>] <komut>
//     on            KORUMA AÇIK   (önek eşleşenler ACCESS_DENIED alır)
//     off           KORUMA KAPALI (izleme modu: kimse engellenmez, hepsi sayılır)
//     prefix XXXX   engellenecek öneki değiştir (anında; 'zzzz' = kimse)
//     status        durum + istatistik (görülen/engellenen/son çağıran/maske)
//     watch [sn]    canlı izleme — debug log (her çağrı satırı; sürece kadar)
//     install       guard'ı kur (kernel keşif dahil, ~10-40 sn)
//     remove        guard'ı kaldır (SSDT orijinale döner)
//
//  NOTLAR:
//   - vmxgate3.dll bu exe'nin yanında olmalıdır.
//   - "off" izleme modudur: engelleme yok ama her çağrı sayılır/loglanır.
//   - VM yeniden başlarsa kanca silinir: tekrar "install" (menü 6).
//   - PATCHGUARD uyarısı: SSDT girdi yaması saatler içinde 0x109 BSOD
//     tetikleyebilir (30.11'de 3 kez yakalandı — bugcheck kayıtları kanıtlı).
//     Risk: kanca kurulu kaldıkça PG periyodik kontrolü (5 dk - 2,5 sa).
// ============================================================================
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

// ---- vmxgate ortak tipleri (DLL ABI) ----
#pragma pack(push, 8)
struct VGConfig {
    uint32_t structSize, logLevel, vmxPid, readOnly, relaxedScan;
    uint32_t offsLinks, offsName, offsPpid, vmemMode;
    const wchar_t* vmemPath;
};
struct VgProcess {               // DLL ABI (vg_types.hpp) — DTB hazirligi icin
    uint64_t eprocessPhys, dtb, linksVa;
    int32_t  pid, ppid, active, reserved;
    char     name[16];
};
struct VgGuardConfig {           // DLL ABI ile BIREBIR ayni (vg_types.hpp)
    uint32_t structSize;
    char     namePrefix[8];
    uint32_t blockAll;
    uint32_t reserved;
};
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
typedef int32_t  (*PFN_vgInitKernel)(void*);
typedef int32_t  (*PFN_vgGuardInstall)(const VgGuardConfig*, VgGuardState*);
typedef int32_t  (*PFN_vgGuardRemove)(uint64_t*);
typedef int32_t  (*PFN_vgGuardStats)(VgGuardStats*);
typedef int32_t  (*PFN_vgGuardSetMode)(uint32_t);
typedef int32_t  (*PFN_vgGuardSetPrefix)(const char*);
typedef int32_t  (*PFN_vgScanProcesses)(VgProcess*, uint32_t, uint32_t*);
typedef uint64_t (*PFN_vgGetSystemDtb)(void);
// v6 ÇAPRAZ SÜREÇ API (state dosyasındaki telemVa ile — kurmayan süreçten):
typedef int32_t  (*PFN_vgReadVirt)(uint64_t, uint64_t, void*, uint32_t);
typedef int32_t  (*PFN_vgGuardReadTelem)(uint64_t, VgGuardStats*);
typedef int32_t  (*PFN_vgGuardSetMode2)(uint64_t, uint32_t);
typedef int32_t  (*PFN_vgGuardSetPrefix2)(uint64_t, const char*);

static PFN_vgInit          vgInit;
static PFN_vgShutdown      vgShutdown;
static PFN_vgInitKernel    vgInitKernel;
static PFN_vgGuardInstall  vgGuardInstall;
static PFN_vgGuardRemove   vgGuardRemove;
static PFN_vgGuardStats    vgGuardStats;
static PFN_vgGuardSetMode  vgGuardSetMode;
static PFN_vgGuardSetPrefix vgGuardSetPrefix;
static PFN_vgScanProcesses vgScanProcs;
static PFN_vgGetSystemDtb  vgGetSystemDtb;
static PFN_vgReadVirt      vgReadVirt;
static PFN_vgGuardReadTelem  vgGuardReadTelem;
static PFN_vgGuardSetMode2   vgGuardSetMode2;
static PFN_vgGuardSetPrefix2 vgGuardSetPrefix2;

// DTB yalniz surec taramasindan doluyor; tarama yoksa 0 kalir ve TUM VA
// okuma/yazmalar sessizce basarisiz olur (status hep 0 basardi — ders!)
static void ensureDtb(void)
{
    if (!vgGetSystemDtb || vgGetSystemDtb()) return;
    static VgProcess tmp[16]; uint32_t n = 0;
    if (vgScanProcs && vgScanProcs(tmp, 16, &n) == 0 && n)
        printf("[i] System DTB hazirlandi (0x%llX, %u surec)\n",
               (unsigned long long)vgGetSystemDtb(), n);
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

int wmain(int argc, wchar_t** argv)
{
    uint32_t vmxPid = 0;
    int argi = 1;
    // --vmid <pid>
    for (; argi < argc; argi++) {
        if (wcscmp(argv[argi], L"--vmid") == 0 && argi + 1 < argc)
            vmxPid = (uint32_t)wcstoul(argv[++argi], NULL, 10);
        else break;
    }
    const wchar_t* cmd  = (argi < argc) ? argv[argi] : NULL;
    const wchar_t* arg1 = (argi + 1 < argc) ? argv[argi + 1] : NULL;
    bool interactive = (cmd == NULL);

    // ---- DLL yükle ----
    HMODULE h = LoadLibraryW(L"vmxgate3.dll");
    if (!h) { printf("[HATA] vmxgate3.dll bulunamadi — exe'nin yanina koyun\n"); return 1; }
    vgInit          = (PFN_vgInit)GetProcAddress(h, "vgInit");
    vgShutdown      = (PFN_vgShutdown)GetProcAddress(h, "vgShutdown");
    vgInitKernel    = (PFN_vgInitKernel)GetProcAddress(h, "vgInitKernel");
    vgGuardInstall  = (PFN_vgGuardInstall)GetProcAddress(h, "vgGuardInstall");
    vgGuardRemove   = (PFN_vgGuardRemove)GetProcAddress(h, "vgGuardRemove");
    vgGuardStats    = (PFN_vgGuardStats)GetProcAddress(h, "vgGuardStats");
    vgGuardSetMode  = (PFN_vgGuardSetMode)GetProcAddress(h, "vgGuardSetMode");
    vgGuardSetPrefix= (PFN_vgGuardSetPrefix)GetProcAddress(h, "vgGuardSetPrefix");
    vgScanProcs     = (PFN_vgScanProcesses)GetProcAddress(h, "vgScanProcesses");
    vgGetSystemDtb  = (PFN_vgGetSystemDtb)GetProcAddress(h, "vgGetSystemDtb");
    vgReadVirt        = (PFN_vgReadVirt)GetProcAddress(h, "vgReadVirt");
    vgGuardReadTelem  = (PFN_vgGuardReadTelem)GetProcAddress(h, "vgGuardReadTelem");
    vgGuardSetMode2   = (PFN_vgGuardSetMode2)GetProcAddress(h, "vgGuardSetMode2");
    vgGuardSetPrefix2 = (PFN_vgGuardSetPrefix2)GetProcAddress(h, "vgGuardSetPrefix2");
    if (!vgInit || !vgGuardInstall || !vgGuardSetMode) {
        printf("[HATA] vmxgate3.dll eski (v6 API yok) — guncelleyin\n"); return 1;
    }

    // ---- vmx bağlantısı ----
    VGConfig cfg; ZeroMemory(&cfg, sizeof(cfg));
    cfg.structSize = sizeof(VGConfig);
    cfg.logLevel = 1;          // WARN
    cfg.vmxPid = vmxPid;       // 0 = otomatik (tek vmware-vmx)
    if (vgInit(&cfg) != 0) { printf("[HATA] vmware-vmx'e baglanilamadi (PID %u)\n", vmxPid); return 1; }

    GUARDFILE gf; ZeroMemory(&gf, sizeof(gf));
    bool have = stateLoad(&gf);
    char pfx[8] = "chea";

menu_again:
    if (interactive) {
        printf("\n=====================================================\n");
        printf("  CONTROL MANAGER — CE OpenProcess Korumasi (v6)\n");
        printf("=====================================================\n");
        printf("  Guard: %s | Oenek: '%s' | Mod: %s\n",
               have ? "KURULU" : "KURULU DEGIL", have ? gf.prefix : pfx,
               have ? "?" : "-");
        printf("-----------------------------------------------------\n");
        printf("  [1] KORUMA ACIK    (CE acilisi ENGELLI)\n");
        printf("  [2] KORUMA KAPALI  (engelleme yok, izleme suruyor)\n");
        printf("  [3] Oenek degistir (hangi surec engellenecek)\n");
        printf("  [4] Durum + istatistik\n");
        printf("  [5] Canli izleme (debug log — sonsuz, Ctrl+C cikis)\n");
        printf("  [6] Guard KUR (kernel kesif dahil)\n");
        printf("  [7] Guard KALDIR (SSDT orijinale)\n");
        printf("  [8] Cikis\n");
        printf("-----------------------------------------------------\n");
        printf("  Secim: ");
        char line[64] = { 0 };
        if (!fgets(line, sizeof(line), stdin)) return 0;
        int sel = atoi(line);
        switch (sel) {
            case 1: cmd = L"on"; break;
            case 2: cmd = L"off"; break;
            case 3: {
                printf("  Yeni oenek (1-4 harf, orn chea / zzzz / expl): ");
                char p[16] = { 0 };
                if (fgets(p, sizeof(p), stdin)) {
                    size_t L = strlen(p); while (L && (p[L-1] == '\n' || p[L-1] == '\r')) p[--L] = 0;
                    static wchar_t wp[16]; size_t i;
                    for (i = 0; i < L && i < 15; i++) wp[i] = (wchar_t)p[i];
                    wp[i] = 0;
                    cmd = L"prefix"; arg1 = wp;
                } else return 0;
                break;
            }
            case 4: cmd = L"status"; break;
            case 5: cmd = L"watch"; arg1 = L"0"; break;
            case 6: cmd = L"install"; break;
            case 7: cmd = L"remove"; break;
            default: return 0;
        }
    }

    // ---- komut işleme ----
    if (wcscmp(cmd, L"install") == 0) {
        // bayat state kontrolu: reboot/PG sonrasi 'zaten kurulu' demesin —
        // girdiyi dogrula, olmus ise temiz kur
        if (have) {
            uint32_t cur = 0;
            uint64_t ssdtArray = gf.ssdtEntryVa - (uint64_t)gf.entrySize * gf.index;
            uint64_t expected = ((gf.stubVa - ssdtArray) << 4) | (gf.originalEntry & 0xF);
            bool alive = (vgReadVirt && vgGetSystemDtb() &&
                          vgReadVirt(vgGetSystemDtb(), gf.ssdtEntryVa, &cur, 4) == 0 &&
                          gf.entrySize == 4 && cur == (uint32_t)expected);
            if (alive) { printf("[OK] Guard zaten kurulu (SSDT[%u])\n", gf.index); goto done; }
            printf("[i] Kayitli guard OLMUS (reboot/PatchGuard) — temiz kuruluyor...\n");
            ZeroMemory(&gf, sizeof(gf));
        }
        VgGuardConfig gc; ZeroMemory(&gc, sizeof(gc));
        gc.structSize = sizeof(gc);
        strncpy_s(gc.namePrefix, sizeof(gc.namePrefix), pfx, _TRUNCATE);
        VgGuardState st; ZeroMemory(&st, sizeof(st));
        printf("[..] Kernel kesfi + kurulum (10-40 sn)...\n");
        int32_t rc = vgGuardInstall(&gc, &st);
        if (rc != 0) { printf("[HATA] kurulum basarisiz (kod %d)\n", rc); goto done; }
        gf.stubVa = st.stubVa; gf.dataVa = st.dataVa; gf.ssdtEntryVa = st.ssdtEntryVa;
        gf.originalEntry = st.originalEntry; gf.index = st.index; gf.entrySize = st.entrySize;
        gf.installed = 1; strcpy_s(gf.prefix, sizeof(gf.prefix), pfx);
        stateSave(&gf); have = true;
        printf("[OK] KURULDU: SSDT[%u] -> stub 0x%llX | telemetri 0x%llX | onek '%s'\n",
               st.index, (unsigned long long)st.stubVa,
               (unsigned long long)st.dataVa, pfx);
        goto done;
    }
    if (wcscmp(cmd, L"remove") == 0) {
        if (!have) { printf("[OK] Kurulu guard yok\n"); goto done; }
        uint64_t blocked = 0;
        int32_t rc = vgGuardRemove(&blocked);
        if (rc != 0) { printf("[HATA] kaldirma basarisiz (kod %d — reboot olduysa dokunma)\n", rc); goto done; }
        ZeroMemory(&gf, sizeof(gf)); stateSave(&gf); have = false;
        printf("[OK] KALDIRILDI (toplam engellenen: %llu)\n", (unsigned long long)blocked);
        goto done;
    }
    if (!have) {
        printf("[!] Guard kurulu degil — once kur (menude 6 / komut: install)\n");
        goto done;
    }
    ensureDtb();
    // GUVENLIK: girdi hâla stub'a bakıyor mu? (reboot/PG öldürdüyse yazma —
    // bayat VA'ya yazmak YENİ boot'un rastgele kernel belleğini BOZAR!)
    {
        uint32_t cur = 0;
        uint64_t ssdtArray = gf.ssdtEntryVa - (uint64_t)gf.entrySize * gf.index;
        uint64_t expected = ((gf.stubVa - ssdtArray) << 4) | (gf.originalEntry & 0xF);
        bool alive = (vgReadVirt && vgGetSystemDtb() &&
                      vgReadVirt(vgGetSystemDtb(), gf.ssdtEntryVa, &cur, 4) == 0 &&
                      gf.entrySize == 4 && cur == (uint32_t)expected);
        if (!alive) {
            printf("[!] GUARD OLMUS (reboot / PatchGuard) — tekrar KUR (menü 6 / install).\n");
            printf("    (Bunu bilmeden yazmak yeni boot'un belleğini bozabilir — yazma iptal.)\n");
            goto done;
        }
    }

    if (wcscmp(cmd, L"on") == 0) {
        if (vgGuardSetPrefix2(gf.dataVa, pfx) != 0) { printf("[HATA] onek yazilamadi\n"); goto done; }
        if (vgGuardSetMode2(gf.dataVa, 1) != 0)     { printf("[HATA] mod yazilamadi\n"); goto done; }
        printf("[OK] KORUMA ACIK — '%s' onekli surecler ACCESS_DENIED aliyor\n", pfx);
    }
    else if (wcscmp(cmd, L"off") == 0) {
        if (vgGuardSetMode2(gf.dataVa, 0) != 0) { printf("[HATA] mod yazilamadi\n"); goto done; }
        printf("[OK] KORUMA KAPALI — izleme modu: kimse engellenmiyor, her cagri sayiliyor\n");
    }
    else if (wcscmp(cmd, L"prefix") == 0) {
        char p[8] = { 0 };
        for (int i = 0; i < 4 && arg1 && arg1[i]; i++) p[i] = (char)arg1[i];
        if (vgGuardSetPrefix2(gf.dataVa, p) != 0) { printf("[HATA] onek yazilamadi\n"); goto done; }
        strcpy_s(gf.prefix, sizeof(gf.prefix), p); stateSave(&gf);
        strcpy_s(pfx, sizeof(pfx), p);
        printf("[OK] Oenek degisti: '%s'\n", p);
    }
    else if (wcscmp(cmd, L"status") == 0) {
        VgGuardStats st; ZeroMemory(&st, sizeof(st));
        vgGuardReadTelem(gf.dataVa, &st);   // v6: capraz surec okuma
        char p4[5]; printPrefix4(st.prefixDword, p4);
        printf("Guard   : KURULU (SSDT[%u] @0x%llX, telem 0x%llX)\n",
               gf.index, (unsigned long long)gf.ssdtEntryVa, (unsigned long long)gf.dataVa);
        printf("Oenek   : '%s' | Mod: %u (%s)\n", p4, st.mode,
               st.mode ? "ENFORCE — onek eslesenler engelli" : "IZLEME — engelleme yok");
        printf("Gorulen : %llu cagri\n", (unsigned long long)st.seenCount);
        printf("Engel.  : %llu cagri\n", (unsigned long long)st.blockedCount);
        printf("Son cagiran EPROCESS : 0x%llX\n", (unsigned long long)st.lastCallerEprocess);
        printf("Son erisim maskesi  : 0x%llX (%s)\n",
               (unsigned long long)st.lastDesiredAccess,
               st.lastDesiredAccess == 0x1FFFFF ? "PROCESS_ALL_ACCESS" : "-");
    }
    else if (wcscmp(cmd, L"watch") == 0) {
        uint32_t dur = arg1 ? (uint32_t)wcstoul(arg1, NULL, 10) : 30;
        if (!dur) dur = 0; // 0 = sonsuz (Ctrl+C)
        printf("[WATCH] Canli izleme basladi%s\n", dur ? "" : " (Ctrl+C ile cikin)");
        printf("  Her satir: gorulen/engellenen + son cagiran EPROCESS + erisim maskesi\n");
        uint64_t lSeen = (uint64_t)-1, lCaught = 0, lCaller = 0, lAcc = 0;
        for (uint32_t t = 0; !dur || t < dur; t++) {
            VgGuardStats st; ZeroMemory(&st, sizeof(st));
            if (vgGuardReadTelem(gf.dataVa, &st) == 0 &&
                (st.seenCount != lSeen || st.blockedCount != lCaught)) {
                SYSTEMTIME tm; GetLocalTime(&tm);
                printf("  [%02u:%02u:%02u] gorulen=%llu engellenen=%llu | cagiran=0x%llX | erisim=0x%llX",
                       tm.wHour, tm.wMinute, tm.wSecond,
                       (unsigned long long)st.seenCount, (unsigned long long)st.blockedCount,
                       (unsigned long long)st.lastCallerEprocess,
                       (unsigned long long)st.lastDesiredAccess);
                if (lCaller && st.lastCallerEprocess != lCaller)
                    printf("  [CAGIRAN DEGISTI]");
                if (lAcc && st.lastDesiredAccess != lAcc)
                    printf("  [MASK] %llX->%llX", (unsigned long long)lAcc,
                           (unsigned long long)st.lastDesiredAccess);
                printf("\n"); fflush(stdout);
                lSeen = st.seenCount; lCaught = st.blockedCount;
                lCaller = st.lastCallerEprocess; lAcc = st.lastDesiredAccess;
            }
            Sleep(700);
        }
    }
    else {
        printf("[?] Bilinmeyen komut: %ls (on|off|prefix X|status|watch [sn]|install|remove)\n", cmd);
    }

done:
    if (interactive) { cmd = NULL; arg1 = NULL; printf("\n(Devam icin Enter)"); getchar(); goto menu_again; }
    if (vgShutdown) vgShutdown();
    FreeLibrary(h);
    return 0;
}
