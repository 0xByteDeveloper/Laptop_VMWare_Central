// ============================================================================
// ControlManagerPRO.cpp — UI'SIZ / HTML'SIZ / HTTP'SIZ / OPSUZ konsol aracı
// ----------------------------------------------------------------------------
// 02.12 kullanıcı istemi: "OP olayını kaldır — OP olmadan API takibi. UI ve
// HTML olmadan ControlManagerPRO kodla. VMware'deki programların usermode +
// kernelmode API monitor'ü gibi bir şey. Kontrol tamamen agent'ta."
//
// Yapı: ControlManagerUI.cpp'in TÜM sertleştirilmiş motoru (v2.9.14'e kadarki
// dersler: KVAS-aware SSN deseni, sayfa-parçalı rdVPages, 4-düzey yürüyüş,
// çok-dtb yeniden deneme, tier-3 frame, stack-cave NX, demand-zero dokunuşu,
// koşma-imzası, uyandı-denetimi) tek çeviri birimi olarak derlenir; wWinMain
// hiç çağrılmaz. PRO kendi main() ile komut sürer.
//
// Felsefe (OP'süz):
//   - KURULUM (install/call/remove): TEK askı penceresi — VM donmuşken yaz.
//   - OKUMA/İZLEME (poll/watch/read/aob/ps): TAMAMEN CANLI, askı YOK.
//     (02.12 kanıtı: canlı okumalar çalışıyor; askı yalnız yazım için şart.)
//
// Komutlar (agent sh ile köprüden çağrılır):
//   pro vm
//   pro ps | pro kinfo
//   pro mods <pid>
//   pro read <pid> <va> [len]           (canlı; hex döker)
//   pro write <pid> <va> <hexbayt...>  (canlı; geri-oku doğrulamalı)
//   pro aob <pid> <aob> [mod:isim]
//   pro ssncache <pid>
//   pro install <pid>                   (tek pencere; v2.9.15 motor-bekleme)
//   pro poll [tekrar [aralıkms]]        (canlı — askı YOK)
//   pro watch [aralıkms]                (sonsuz canlı izleme)
//   pro call <pid> <dll>!<fn> [rcx] [rdx] [r8] [r9]   (arka planda API çağır)
//   pro remove [pid]
// ============================================================================
#define PRO_CONSOLE_BUILD 1
#include "ControlManagerUI.cpp"

static bool g_proInited = false;

// ---- motor yükleme (wWinMain'den birebir — PFN zinciri) ----
static bool proEngineLoad(void)
{
    HMODULE h = LoadLibraryW(L"vmxgate3.dll");
    if (!h) { printf("[HATA] vmxgate3.dll bulunamadi — exe yaninda olmali\n"); return false; }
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
    vgScanThreads     = (PFN_vgScanThreads)GetProcAddress(h, "vgScanThreads");
    vgScanThreads2    = (PFN_vgScanThreads2)GetProcAddress(h, "vgScanThreads2");
    vgDumpHandles2    = (PFN_vgDumpHandles2)GetProcAddress(h, "vgDumpHandles2");
    vgEnumRegions     = (PFN_vgEnumRegions)GetProcAddress(h, "vgEnumRegions");
    if (!vgInit || !vgReadVirt || !vgScanProcs) {
        printf("[HATA] vmxgate3.dll eski (v6 API yok)\n");
        return false;
    }
    return true;
}

// ---- çalışır VM'i bul → g_curVmx; .vmem bul → g_vmemPath ----
static void proStatePath(char* out, int cap);   // ileri bildirim (v2.9.28)
static bool proPickVmx(void)
{
    if (g_curVmx[0]) return true;
    char out[4096]; DWORD ec = 1;
    ZeroMemory(out, sizeof(out));
    vmrunExec("list", out, sizeof(out), &ec);
    char* p = strstr(out, "VMs:");
    if (!p) p = out;
    char path[MAX_PATH] = "";
    for (char* ln = strtok(p, "\r\n"); ln; ln = strtok(NULL, "\r\n")) {
        if (ln[0] == 'T' || ln[0] == 't') continue;         // "Total running..."
        if (!ln[0] || ln[0] == '\n') continue;
        if (strstr(ln, ".vmx")) { strncpy(path, ln, MAX_PATH - 1); break; }
    }
    bool running = (path[0] != 0);
    if (!running) {
        // v2.9.28 (06:05 saha): VM askida olabilir (onceki kosunun hata yolu
        // askida birakabilir) — son bilinen .vmx yolunu kalici dosyadan al
        char p2[MAX_PATH + 32]; proStatePath(p2, sizeof(p2));   // dir
        char* cut = p2 + strlen(p2) - strlen("pro_state.txt");
        if (cut > p2) { *cut = 0; strcat(p2, "pro_vmx.txt"); }
        FILE* f = fopen(p2, "r");
        if (f) {
            if (fgets(path, MAX_PATH - 1, f)) {
                size_t L = strlen(path);
                while (L && (path[L-1] == '\n' || path[L-1] == '\r')) path[--L] = 0;
            }
            fclose(f);
        }
        if (!path[0]) { printf("[HATA] calisan VM yok ve son bilinen yol yok (pro_vmx.txt)\n"); return false; }
        printf("[pro] not: VM calismiyor — son bilinen yol kullaniliyor: %s\n", path);
    }
    int k = 0;
    for (; path[k] && k < MAX_PATH - 1; k++) g_curVmx[k] = (wchar_t)(unsigned char)path[k];
    g_curVmx[k] = 0;
    printf("[pro] VM secildi: %s\n", path);
    {   // v2.9.28: yolu kalici yaz — askida kalma sonrasi de bilinsin
        char p3[MAX_PATH + 32]; proStatePath(p3, sizeof(p3));
        char* cut = p3 + strlen(p3) - strlen("pro_state.txt");
        if (cut > p3) { *cut = 0; strcat(p3, "pro_vmx.txt");
            FILE* f = fopen(p3, "w");
            if (f) { fputs(path, f); fputc('\n', f); fclose(f); } }
    }
    // .vmem: VM dizinindeki en yeni .vmem (askı anında yazılan kontrol noktası)
    wchar_t dir[MAX_PATH] = L"";
    {   wchar_t* cut = g_curVmx;
        while (*cut) { if (*cut == L'\\') cut++; else break; }
        wchar_t* lastSlash = NULL; wchar_t* q = g_curVmx;
        while (*q) { if (*q == L'\\') lastSlash = q; q++; }
        if (lastSlash) { int n = (int)(lastSlash - g_curVmx); wcsncpy(dir, g_curVmx, n); dir[n] = 0; }
    }
    if (dir[0]) {
        wchar_t pat[MAX_PATH + 16]; _snwprintf(pat, MAX_PATH + 16, L"%s\\*.vmem", dir);
        WIN32_FIND_DATAW fd; HANDLE hf = FindFirstFileW(pat, &fd);
        if (hf != INVALID_HANDLE_VALUE) {
            FILETIME best = {0, 0}; wchar_t bestName[MAX_PATH] = L"";
            do {
                if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
                if (best.dwLowDateTime == 0 && best.dwHighDateTime == 0 ||
                    CompareFileTime(&fd.ftLastWriteTime, &best) > 0) {
                    best = fd.ftLastWriteTime;
                    wcsncpy(bestName, fd.cFileName, MAX_PATH - 1); bestName[MAX_PATH-1] = 0;
                }
            } while (FindNextFileW(hf, &fd));
            FindClose(hf);
            if (bestName[0]) { _snwprintf(g_vmemPath, 512, L"%s\\%s", dir, bestName); }
        }
    }
    if (g_vmemPath[0]) {
        char nb[512]; int j = 0;
        for (; g_vmemPath[j] && j < 500; j++) nb[j] = (char)g_vmemPath[j];
        nb[j] = 0;
        printf("[pro] .vmem (dosya modu icin): %s\n", nb);
    }
    return true;
}

// ---- tek seferlik açılış: CS'ler + motor + VM seçimi + CANLI init ----
static bool proBoot(void)
{
    if (!g_proInited) {
        InitializeCriticalSection(&g_logCs);
        InitializeCriticalSection(&g_apiLock);
        InitializeCriticalSection(&g_vmCs);
        InitializeCriticalSection(&g_evCs);
        InitializeCriticalSection(&g_engineCs);
        SetUnhandledExceptionFilter(uiCrashFilter);
        if (!proEngineLoad()) return false;
        g_proInited = true;
    }
    if (!proPickVmx()) return false;
    {   // v2.9.28: VM askida olabilir — once devam ettir (canli motor icin sart)
        char out2[2048]; DWORD ec2 = 1;
        ZeroMemory(out2, sizeof(out2));
        vmrunExec("list", out2, sizeof(out2), &ec2);
        if (!strstr(out2, ".vmx")) {
            printf("[pro] VM askida gorunuyor — devam ettiriliyor...\n");
            char args[MAX_PATH + 32]; char vmxA[MAX_PATH]; int j = 0;
            for (; g_curVmx[j] && j < MAX_PATH-1; j++) vmxA[j] = (char)g_curVmx[j];
            vmxA[j] = 0;
            _snprintf(args, sizeof(args), "start \"%s\"", vmxA);
            ZeroMemory(out2, sizeof(out2));
            vmrunExec(args, out2, sizeof(out2), &ec2);
            Sleep(4000);
        }
    }
    if (!uiReinitMode(false)) {          // CANLI motor (VM çalışıyor olmalı)
        printf("[HATA] canli motor acilamadi — VM calisiyor mu?\n");
        return false;
    }
    return true;
}

static VgProcess* proFindPid(int pid)
{
    for (int i = 0; i < g_nProcs; i++)
        if (g_procs[i].pid == pid) return &g_procs[i];
    return NULL;
}

static void proLogTail(void)   // [hj5]/[Yol2] tanılarını konsola yansıt
{
    char buf[8192];
    uiLogDump(buf, sizeof(buf), 0);
    for (char* ln = strtok(buf, "\n"); ln; ln = strtok(NULL, "\n")) {
        if (strstr(ln, "hj5") || strstr(ln, "hj6") || strstr(ln, "hj9") ||
            strstr(ln, "Yol2") || strstr(ln, "[x6]"))
            printf("    %s\n", ln);
    }
}

// ---- durum dosyası (poll/watch kurulumdan bağımsız çağrılabilsin) ----
static void proStatePath(char* out, int cap)
{
    wchar_t w[MAX_PATH]; GetModuleFileNameW(NULL, w, MAX_PATH);
    wchar_t* last = NULL;
    for (wchar_t* q = w; *q; q++) if (*q == L'\\') last = q;
    if (last) *last = 0;
    char d[MAX_PATH]; int k = 0;
    for (; w[k] && k < MAX_PATH-1; k++) d[k] = (char)w[k];
    d[k] = 0;
    _snprintf(out, cap, "%s\\pro_state.txt", d);
}
static void proStateSave(void)
{
    char p[MAX_PATH + 32]; proStatePath(p, sizeof(p));
    FILE* f = fopen(p, "w");
    if (!f) return;
    fprintf(f, "pid=%u\npage=0x%llX\nstub=0x%llX\nring=0x%llX\ndtb=0x%llX\nname=%s\n",
            g_awPid, (unsigned long long)g_awPage, (unsigned long long)g_awStub,
            (unsigned long long)g_awRing, (unsigned long long)g_awDtb, g_awName);
    fclose(f);
}
static bool proStateLoad(uint32_t* pidOut)
{
    char p[MAX_PATH + 32]; proStatePath(p, sizeof(p));
    FILE* f = fopen(p, "r");
    if (!f) { printf("[HATA] kurulum yok — once: pro install <pid>\n"); return false; }
    char line[256];
    while (fgets(line, sizeof(line), f)) {
        if (!strncmp(line, "pid=", 4)) g_awPid = (uint32_t)strtoul(line + 4, NULL, 10);
        else if (!strncmp(line, "page=", 5)) g_awPage = _strtoui64(line + 5, NULL, 16);
        else if (!strncmp(line, "stub=", 5)) g_awStub = _strtoui64(line + 5, NULL, 16);
        else if (!strncmp(line, "ring=", 5)) g_awRing = _strtoui64(line + 5, NULL, 16);
        else if (!strncmp(line, "dtb=", 4))  g_awDtb  = _strtoui64(line + 4, NULL, 16);
        else if (!strncmp(line, "name=", 5)) { char* q = line + 5; while (*q == ' ') q++;
            char* e = q + strlen(q); while (e > q && (e[-1] == '\n' || e[-1] == '\r')) e--;
            int n = (int)(e - q); if (n > 23) n = 23; strncpy(g_awName, q, n); g_awName[n] = 0; }
    }
    fclose(f);
    g_awHdr = g_awPage;
    InterlockedExchange(&g_awInstalled, 1);   // v2.9.18: durum dosyasi = kurulu kaniti (awPollYol2 ilk satiri g_awInstalled denetler)
    if (pidOut) *pidOut = g_awPid;
    printf("[pro] durum: pid=%u page=0x%llX (%s)\n", g_awPid, (unsigned long long)g_awPage, g_awName);
    return g_awPage != 0;
}

// ---- CANLI halka okuma (askı YOK — OP'süz takibin kalbi) ----
static int proPollOnce(bool watch)
{
    int n = awPollYol2();
    if (n == -1) { printf("[poll] kurulu degil (magic yok)\n"); return -1; }
    if (n == -2) { printf("[poll] hedef/sayfa gitmis\n"); return -2; }
    for (int i = 0; i < n; i++) {
        AwRow& r = g_awRows[i];
        printf("[API] %llu.%03llu pid=%u tid=%u %-34s ssn=0x%X %s%s\n",
               (unsigned long long)(r.ts / 10000000ULL), (unsigned long long)((r.ts / 10000ULL) % 1000ULL),
               r.pid, r.tid, r.api[0] ? r.api : "(bilinmeyen)", r.ssn,
               r.kind == 1 ? "[donus]" : (r.kind == 2 ? "[direkt]" : ""),
               r.extra[0] ? r.extra : "");
    }
    if (!n && !watch) printf("[poll] yeni kayit yok\n");
    return n;
}

// v2.9.21: export cozumu saglikli dtb'lerle — ntdll/kernel32 sayfalari PAYLASIK;
// hedefin gorunumu pagefile'a kiprilmissa ayni sayfayi goren baska dtb kullan
// (21:44 saha: explorer header okuyamadi, csrss/sihost OK).
static bool proFindExportAny(const VgProcess* target, const char* dllName,
                             const char* func, uint64_t* vaOut, uint32_t* ordOut)
{
    const CuModule* m = NULL;
    // modul tabanini once hedefin listesinde ara (taban sayilar butun sureclerde ayni)
    CuModule mods[96]; int nMods = 0; char from[40] = ""; uint64_t peb = 0;
    if (cuGetModules(g_procs, g_nProcs, target, mods, 96, &nMods, from, &peb)) {
        for (int i = 0; i < nMods; i++)
            if (!_stricmp(mods[i].name, dllName)) { m = &mods[i]; break; }
    }
    if (!m) return false;
    if (cuFindExport(target->dtb, m->base, func, vaOut, ordOut)) return true;
    static const char* alt[] = { "csrss.exe", "sihost.exe", "winlogon.exe", "services.exe", NULL };
    for (int a = 0; alt[a]; a++) {
        for (uint32_t i = 0; i < (uint32_t)g_nProcs; i++) {
            if (_stricmp(g_procs[i].name, alt[a]) || g_procs[i].dtb == target->dtb) continue;
            if (cuFindExport(g_procs[i].dtb, m->base, func, vaOut, ordOut)) {
                printf("[pro] export %s!%s: %s dtb ile cozuldu (hedefin sayfasi kiprilik)\n",
                       dllName, func, alt[a]);
                return true;
            }
            break;
        }
    }
    return false;
}

// ============================================================================
// KURULUM — tek askı penceresi + v2.9.15 motor-hazır-beklemeli canlı yazım
// ============================================================================
static int proInstall(int pid)
{
    printf("[pro] kurulucu: pid %d\n", pid);
    if (!proBoot()) return 1;
    if (!cmEnsureProcesses()) { printf("[HATA] surec taramasi yok\n"); awResumeCycle("pro", 2000); uiReinitMode(false); return 1; }
    VgProcess* p = proFindPid(pid);
    if (!p) { printf("[HATA] pid %d listede yok\n", pid); awResumeCycle("pro", 2000); uiReinitMode(false); return 1; }
    VgProcess target = *p; uint64_t dtb = target.dtb;
    printf("[pro] hedef: %s pid=%d dtb=0x%llX eproc=0x%llX\n",
           target.name, target.pid, (unsigned long long)dtb,
           (unsigned long long)target.eprocessPhys);

    // v2.9.20: motor yakalaması flaky olabilir (18:36 saha: taze boot'ta SSN=0,
    // modül okumaları düştü; tekrar boot iyi yakalama getirebilir) — modül
    // listesi + SSN haritası 3 denemede: her denemede motoru yeniden başlat +
    // süreci yeniden tara.
    CuModule mods[96]; int nMods = 0; char from[40] = ""; uint64_t peb = 0;
    const CuModule *ntdll = NULL, *k32 = NULL;
    bool okMods = false;
    for (int boot = 0; boot < 3 && !okMods; boot++) {
        if (boot) {
            printf("[pro] tekrar deneme %d: motor yeniden baslatiliyor (yakalama flaky olabilir)...\n", boot);
            if (!uiReinitMode(false)) { printf("[HATA] canli yeniden init\n"); return 1; }
            if (!cmEnsureProcesses()) { printf("[HATA] yeniden tarama\n"); return 1; }
            VgProcess* p2 = proFindPid(pid);
            if (!p2) { printf("[HATA] pid %d yeniden listede yok\n", pid); return 1; }
            target = *p2;
            dtb = target.dtb;
        }
        if (cuGetModules(g_procs, g_nProcs, &target, mods, 96, &nMods, from, &peb)) {
            ntdll = NULL; k32 = NULL;
            for (int i = 0; i < nMods; i++) {
                if (!_stricmp(mods[i].name, "ntdll.dll")) ntdll = &mods[i];
                if (!_stricmp(mods[i].name, "kernel32.dll")) k32 = &mods[i];
            }
            if (ntdll && k32) {
                if (!g_awNSsn || g_awSsnDtb != dtb) {
                    int n = awBuildSsnMap(dtb, mods, nMods);
                    printf("[pro] SSN haritasi: %d stub\n", n);
                    if (n < 200) {
                        g_awNSsn = 0; g_awSsnDtb = 0;      // kotuk yakalama — yeniden dene
                        continue;
                    }
                }
                okMods = true;
            }
        }
    }
    if (!okMods) {
        printf("[HATA] 3 denemede modul/SSN alinamadi (motor yakalamasi kotu)\n");
        proLogTail(); awResumeCycle("pro", 2000); uiReinitMode(false); return 1;
    }
    uint64_t fnVa = 0; uint32_t rr = 0;
    if (!proFindExportAny(&target, "kernel32.dll", "VirtualAlloc", &fnVa, &rr)) {
        printf("[HATA] kernel32!VirtualAlloc yok\n"); return 1;
    }

    // ---- TEK ASKI PENCERESİ ----
    printf("[pro] VM askiya aliniyor (kurulum penceresi)...\n");
    if (!awSuspendCycle("pro")) { printf("[HATA] suspend basarisiz\n"); awResumeCycle("pro", 2000); uiReinitMode(false); return 1; }
    if (!uiReinitMode(true)) { printf("[HATA] dosya modu yok\n"); awResumeCycle("pro", 2000); uiReinitMode(false); return 1; }

    HjArgs H; ZeroMemory(&H, sizeof(H));
    H.fnVa = fnVa; H.callFull = true; H.storeRax = true; H.yes = true;
    H.touchRaxPage = true;                 // demand-zero sayfayı konukta materialize et
    H.touchExtraOff = AW_STUB_OFF;         // v2.9.17: stub sayfasi (+0x1000) da dokun
    H.rcxV = 0; H.rdxV = AW_PAGE_SIZE; H.r8V = 0x3000; H.r9V = 0x40;
    uint64_t dataCave = 0;
    int rc = hjRun(&target, mods, nMods, "kernel32.dll", &H, 64, &dataCave, 0, 0);
    if (rc != 0) { printf("[HATA] VirtualAlloc hijack rc=%d\n", rc); proLogTail(); awResumeCycle("pro", 2000); uiReinitMode(false); return 1; }

    // v2.9.24 UYANDIRMA HALKASI (22:12 saha: Test_64 tek aday frame'i VAR ama
    // konsol-okuma parki kendi uyanmaz — imza 0x600DCAFE degil, slot bayat deger).
    // Cozum ("arkaplanda tiklama"): kendinden uyanan bir UI surecinin parkli
    // thread'ini hijack edip user32!keybd_event(Enter) calistir — konsol girdisi
    // biter, hedef thread yamali frame'ine doner, shellcode kosar.
    auto proWake = [&](void) -> bool {
        static const char* wakers[] = { "explorer.exe", "sihost.exe", "dwm.exe", NULL };
        for (int w = 0; wakers[w]; w++) {
            VgProcess* wp = NULL;
            for (uint32_t i = 0; i < (uint32_t)g_nProcs; i++)
                if (!_stricmp(g_procs[i].name, wakers[w])) { wp = &g_procs[i]; break; }
            if (!wp || wp->pid == target.pid) continue;
            CuModule wmods[96]; int wnMods = 0; char wfrom[40] = ""; uint64_t wpeb = 0;
            if (!cuGetModules(g_procs, g_nProcs, wp, wmods, 96, &wnMods, wfrom, &wpeb)) continue;
            uint64_t kfn = 0; uint32_t krr = 0;
            if (!proFindExportAny(wp, "user32.dll", "keybd_event", &kfn, &krr)) continue;
            VgProcess wtarget = *wp;
            HjArgs WH; ZeroMemory(&WH, sizeof(WH));
            WH.fnVa = kfn; WH.callFull = true; WH.yes = true;
            WH.rcxV = 0x0D; WH.rdxV = 0; WH.r8V = 0; WH.r9V = 0;   // Enter, scan, flags, extra
            printf("[pro] uyandirma: %s uzerinden keybd_event(Enter)...\n", wakers[w]);
            int wrc = hjRun(&wtarget, wmods, wnMods, "kernel32.dll", &WH, 0, NULL, 0, 0);
            if (wrc != 0) { printf("[pro] uyandirma hijack rc=%d — sonraki aday\n", wrc); continue; }
            return true;
        }
        return false;
    };

    printf("[pro] VM devam ediyor (konuk VirtualAlloc calistiriyor, 10 sn)...\n");
    awResumeCycle("pro", 10000);
    if (!awSuspendCycle("pro")) { printf("[HATA] ikinci aski basarisiz\n"); awResumeCycle("pro", 2000); uiReinitMode(false); return 1; }
    if (!uiReinitMode(true)) { printf("[HATA] dosya modu 2 yok\n"); awResumeCycle("pro", 2000); uiReinitMode(false); return 1; }

    uint64_t page = 0, mk = 0;
    rdV(dtb, dataCave + 0x40, &page, 8);
    rdV(dtb, dataCave + 0x48, &mk, 8);
    printf("[pro] kosma-imzasi: 0x%llX | VirtualAlloc = 0x%llX\n",
           (unsigned long long)mk, (unsigned long long)page);
    if (mk != 0x600DCAFE) {
        printf("[pro] hedef thread uyanmadi (konsol beklemesi olabilir) — arkaplan uyandirmasi...\n");
        for (int wakeTry = 0; wakeTry < 2 && mk != 0x600DCAFE; wakeTry++) {
            // uyandirmaci hijack VM SUSPENDED istiyor: once askiya al
            if (!awSuspendCycle("pro")) break;
            if (!uiReinitMode(true)) break;
            if (!proWake()) { printf("[pro] uyandirici bulunamadi\n"); break; }
            awResumeCycle("pro", 8000);
            if (!awSuspendCycle("pro")) break;
            if (!uiReinitMode(true)) break;
            rdV(dtb, dataCave + 0x48, &mk, 8);
            rdV(dtb, dataCave + 0x40, &page, 8);
            printf("[pro] uyandirma denemesi %d: imza 0x%llX | sayfa 0x%llX\n",
                   wakeTry + 1, (unsigned long long)mk, (unsigned long long)page);
        }
        if (mk != 0x600DCAFE) {
            printf("[HATA] shellcode kosmadi (imza yok; hedefin penceresi konsol degilse odak farkli olabilir — konutta hedefin penceresine tiklayip yeniden kur)\n");
            proLogTail(); awResumeCycle("pro", 2000); uiReinitMode(false); return 1;
        }
    }
    if (!page || !isUserPtr(page)) { printf("[HATA] sayfa yok\n"); awResumeCycle("pro", 2000); uiReinitMode(false); return 1; }

    uint64_t hdrVa = page, stubVa = page + AW_STUB_OFF, ringVa = page + AW_RING_OFF;
    uint8_t pg[AW_STUB_OFF + 0x100];
    ZeroMemory(pg, sizeof(pg));
    AwHdr* h = (AwHdr*)pg;
    h->magic = AW_MAGIC; h->stubVa = stubVa; h->ringVa = ringVa;
    h->ringEnts = AW_ENTS; h->entrySize = 32; h->writeIdx = 0;
    uint32_t sn = awEmitStub(pg + AW_STUB_OFF, hdrVa, ringVa);
    *(uint64_t*)(pg + AW_CBINFO_OFF) = 0;   // v2.9.24: 1903 bilgisi {Version=0,Reserved=0} — Callback +0x48'da (asagida)
    *(uint64_t*)(pg + 0x210) = 0x600DCAFE;   // v2.9.24: aktivasyon kosma-isigi (NtSIP sonrasi NTSTATUS yazar)

    // --- yazım (v2.9.16 — 02.12 21:09 saha dersi): ---
    // Motorun dosya-modu vgWriteVirt'i YAZAR (.vmem'e) ama hata dönebilir; VM
    // resume'da .vmem'den geri gelir → yazım KONUĞA ULAŞIR (20:33 kanıtı:
    // 'sayfa yazilamadi' sonrası canlı okumada 'CAMW2' vardı). Dosya-modu
    // DOĞRULAMA bayat PTE önbelleğine takılır; CANLI yazım imkânsız (motor
    // canlı modu read-only — VGInfo.isReadOnly). Akış: dosya-modunda yaz
    // (dönüşü umursama) → resume → CANLI doğrula → düşerse bir kez daha dene.
    bool wrote = false;
    for (int attempt = 0; attempt < 2 && !wrote; attempt++) {
        if (attempt) {
            printf("[pro] yazim yeniden denemesi: aski → yaz → resume...\n");
            if (!awSuspendCycle("pro")) { printf("[HATA] tekrar aski\n"); awResumeCycle("pro", 2000); uiReinitMode(false); return 1; }
            if (!uiReinitMode(true)) { printf("[HATA] dosya modu (tekrar)\n"); awResumeCycle("pro", 2000); uiReinitMode(false); return 1; }
            uint64_t pg2 = 0;
            rdV(dtb, dataCave + 0x40, &pg2, 8);
            if (pg2 != page) printf("[pro] not: sayfa degeri degismis (0x%llX)\n", (unsigned long long)pg2);
        }
        bool w = wrV(dtb, hdrVa, pg, AW_STUB_OFF + sn);
        printf("[pro] dosya-modu yazim cagrisi: %s (yanlis-negatif olabilir — canli dogrulanacak)\n",
               w ? "OK" : "hata dondu (yine de .vmem'e dusmus olabilir)");
        awResumeCycle("pro", 2500);
        // v2.9.15: resume sonrasi motor live-init'i bitmemis olabilir — hazir olana dek probe + kurtar
        uint8_t probe[16]; int tries = 0;
        for (; tries < 25; tries++) {
            if (rdV(dtb, 0x7FFE0000, probe, 16)) break;
            Sleep(200);
        }
        if (tries >= 25) {
            if (!uiReinitMode(false)) { printf("[HATA] canli init\n"); awResumeCycle("pro", 2000); uiReinitMode(false); return 1; }
            for (tries = 0; tries < 10; tries++) {
                if (rdV(dtb, 0x7FFE0000, probe, 16)) break;
                Sleep(200);
            }
        }
        // CANLI dogrulama (21:09 kaniti: canli rdV taze sayfayi okur)
        uint8_t* chk = (uint8_t*)HeapAlloc(GetProcessHeap(), 0, AW_STUB_OFF + sn + 8);
        if (!chk) { printf("[HATA] bellek\n"); awResumeCycle("pro", 2000); uiReinitMode(false); return 1; }
        bool hdrOk = rdV(dtb, hdrVa, chk, 64) && memcmp(chk, pg, 64) == 0;
        bool stubOk = rdV(dtb, stubVa, chk, 8) && memcmp(chk, pg + AW_STUB_OFF, 8) == 0;
        HeapFree(GetProcessHeap(), 0, chk);
        wrote = hdrOk && stubOk;
        printf("[pro] CANLI dogrulama: hdr=%s stub=%s (probe %d denemede)\n",
               hdrOk ? "OK" : "HATA", stubOk ? "OK" : "HATA", tries + 1);
    }
    if (!wrote) { printf("[HATA] sayfa yazilamadi (2 deneme)\n"); proLogTail(); awResumeCycle("pro", 2000); uiReinitMode(false); return 1; }
    // etkinlestirme dosya modunda: tekrar askiya al
    if (!awSuspendCycle("pro")) { printf("[HATA] aski (etkinlestirme)\n"); awResumeCycle("pro", 2000); uiReinitMode(false); return 1; }
    if (!uiReinitMode(true)) { printf("[HATA] dosya modu (etkinlestirme)\n"); awResumeCycle("pro", 2000); uiReinitMode(false); return 1; }
    printf("[pro] sayfa kuruldu: hdr=0x%llX stub=0x%llX (%u B) ring=0x%llX (%u girdi)\n",
           (unsigned long long)hdrVa, (unsigned long long)stubVa, sn,
           (unsigned long long)ringVa, AW_ENTS);

    // --- etkinleştirme (v2.9.19): ÖNCE meşru API yolu — NtSetInformationProcess(
    //     ProcessInstrumentationCallback=0x28). 21:35 saha: dogrudan KPROCESS
    //     +0x2D0 yazımı İŞARETÇİYİ koydu (fiziksel doğrulandı) ama callback
    //     tetiklenmedi (writeIdx=0) → ya ofset yanlış ya da kernelin bayrağı
    //     gerekli; API yolu İKİSİNİ de dogru kurar. 1903+ bilgi yapısı:
    //     {ULONG Version=0; ULONG Reserved; PVOID Callback} = 16 bayt.
    bool act = false;
    {
        uint64_t fnNsip = 0;
        if (proFindExportAny(&target, "ntdll.dll", "NtSetInformationProcess", &fnNsip, &rr)) {
            // bilgi yapısı sayfada: +0x40..0x47 = 0, +0x48 = stubVa (16 B)
            memcpy(pg + AW_CBINFO_OFF + 8, &stubVa, 8);        // Callback
            *(uint64_t*)(pg + AW_CBINFO_OFF) = 0;              // Version+Reserved
            uint8_t sc[160];
            uint32_t scn = awEmitDualCall(sc, false, 0,0,0,0,0,
                fnNsip, (uint64_t)(uintptr_t)-1, 0x28, page + AW_CBINFO_OFF, 16, 0, 0,
                page + 0x210);
            HjArgs H2; ZeroMemory(&H2, sizeof(H2));
            H2.custom = sc; H2.customLen = scn; H2.yes = true;
            printf("[pro] etkinlestirme (API): NtSetInformationProcess(0x28) hijack...\n");
            int rc2 = hjRun(&target, mods, nMods, "ntdll.dll", &H2, 0, NULL, 0, 0);
            if (rc2 == 0) {
                awResumeCycle("pro", 10000);
                // v2.9.24: slot sihirli degerde kaldiysa shellcode kosmamis (konsol
                // parki) — arkaplan uyandirmasi + tekrar bekle
                {
                    uint8_t pr[16]; int t = 0;
                    for (; t < 20; t++) { if (rdV(dtb, 0x7FFE0000, pr, 16)) break; Sleep(200); }
                    uint64_t stc = 0;
                    if (t < 20 && rdV(dtb, page + 0x210, &stc, 8) && stc == 0x600DCAFE) {
                        printf("[pro] aktivasyon turlari uyanmadi — arkaplan uyandirmasi...\n");
                        if (awSuspendCycle("pro") && uiReinitMode(true) && proWake()) {
                            awResumeCycle("pro", 8000);
                            awSuspendCycle("pro");
                            uiReinitMode(true);
                        }
                    }
                }
                if (!awSuspendCycle("pro")) { printf("[HATA] aski (API yolu)\n"); awResumeCycle("pro", 2000); uiReinitMode(false); return 1; }
                if (!uiReinitMode(true)) { printf("[HATA] dosya modu (API yolu)\n"); awResumeCycle("pro", 2000); uiReinitMode(false); return 1; }
                uint64_t st = 0;
                rdV(dtb, page + 0x210, &st, 8);
                if (st) {
                    printf("[pro] NtSIP NTSTATUS=0x%llX — API yolu olmadi, dogrudan yazim deneniyor\n", (unsigned long long)st);
                } else {
                    printf("[pro] NtSetInformationProcess(0x28) OK — callback kayitli (meşru yol)\n");
                    act = true;
                }
            } else {
                printf("[pro] NtSIP hijack rc=%d — dogrudan yazim deneniyor\n", rc2);
            }
        } else printf("[pro] ntdll!NtSetInformationProcess yok — dogrudan yazim deneniyor\n");
    }
    if (!act) {
        act = awKprocWrite(&target, stubVa);
        printf("[pro] KPROCESS+0x2D0 = stub (dogrudan yazim): %s\n", act ? "OK" : "OLMADI");
    }

    g_awPage = page; g_awStub = stubVa; g_awRing = ringVa; g_awHdr = hdrVa;
    g_awDtb = dtb; g_awPid = (uint32_t)target.pid;
    strncpy(g_awName, target.name, 23); g_awName[23] = 0;
    g_awReadIdx = 0; g_awSeen = 0; g_awLost = 0; g_awShown = 0;
    InterlockedExchange(&g_awInstalled, 1);
    proStateSave();

    printf("[pro] VM devam ediyor — izleme CANLI (askisiz): pro poll / pro watch\n");
    awResumeCycle("pro", 3000);
    uiReinitMode(false);
    // v2.9.19: CANLI KANIT — callback gercekten atesleniyor mu? writeIdx artmali
    {
        uint8_t probe[16]; int tries = 0;
        for (; tries < 20; tries++) { if (rdV(dtb, 0x7FFE0000, probe, 16)) break; Sleep(200); }
        AwHdr h2; ZeroMemory(&h2, sizeof(h2));
        if (rdV(dtb, hdrVa, &h2, sizeof(h2)) && h2.magic == AW_MAGIC)
            printf("[pro] CANLI KANIT: writeIdx=%u (%s)\n", h2.writeIdx,
                   h2.writeIdx ? "CALLBACK ATESLENIYOR — akis doluyor!" : "henuz 0 — callback ateslenmiyor");
        else printf("[pro] not: hdr canli okunamadi\n");
    }
    printf("[pro] KURULDU: %s (pid %d) — pro poll ile oku (askı YOK)\n",
           target.name, target.pid);
    return 0;
}

// ============================================================================
// install2 (v2.9.26 — 02.12 tarifi, 03.12 kodlandi) — HEDEF THREAD GEREKMEZ.
// ----------------------------------------------------------------------------
// Dersler: (a) 21:35 saha: KPROCESS+0x2D0'ye dogrudan isaretci yazimi
// isaretcinin kendisini koyuyor (pread fiziksel kanit) ama callback
// tetiklenmiyor (writeIdx=0) → kernel baska bayrak/ofset istiyor; (b) Test_64
// (pid 2868) hijack edilemez durumda (tek frame kendi kodunda, rip-2=00 00);
// (c) konsol parklari kendinden uyanmaz. COZUM: kurulumun TAMAMI API uzerinden,
// kendinden-uyanan bir YARDIMCI surecin (explorer — MsgWait parki) uzerinden:
//   tur0: probe (Sleep) + data magarasi (dataNeed=0x380)  → cave
//   turB: OpenProcess(0x638, 0, hedefPid)                → handle  @cave+0x40 (v2.9.52 minimal maske)
//   turC: VirtualAllocEx(handle, 0, 64K, 0x3000, 0x40)   → sayfa   @cave+0x48
//         + sayfa icerigi parcalari magaraya (wrV, dosya modu)
//   turD: WriteProcessMemory(handle, sayfa,     cave+0x100, 0x100)  → hdr kismi
//   turE: WriteProcessMemory(handle, sayfa+0x1000, cave+0x280, 80)  → stub
//   turF: NtSetInformationProcess(handle, 0x28, info, 16) → NTSTATUS @cave+0x60
//         (KERNEL dogru ofset+bayragi kendisi kurar — 0x2D0 tahmini olmaz;
//          16 basarisizsa 24 ve 8'lik duzenler denenir)
// Tur basi: aski → dosya modu → hijack → resume(8sn, yardimci kendinden uyanir)
// → aski → sonucu oku. Konsol/mesgul/cokmus hedef fark etmez.
// ============================================================================
static int proLaunch(int pid, const char* cmd);   // ileri bildirim (v2.9.42 otonom zincir)
static char g_pro2LastName[40] = "";   // kurtarma sonrasi isimle yeniden bulmak icin
static int proInstall2(int pid, const char* nameAny = NULL)
{
    printf("[pro2] kurulucu: pid %d%s%s (hedef thread GEREKMEZ)\n", pid,
           nameAny ? " isim=" : "", nameAny ? nameAny : "");
    if (!proBoot()) {
        // v2.9.42: VM olyse otomatik kurtarma (temiz disk boot) — main'deki
        // tekrar dongusu bayrakla tetiklenir
        if (uiVmxProcessCount() == 0) {
            printf("[pro2] VM olmus — otomatik kurtarma baslatiliyor...\n");
            awRecoverDeadVm("pro2");
        }
        return 1;
    }
    if (!cmEnsureProcesses()) { printf("[HATA] surec taramasi yok\n"); return 1; }
    VgProcess* p = proFindPid(pid);
    // v2.9.42: pid listede yoksa ISIMLE ara (kurtarma sonrasi taze dunyada pid
    // degismis olabilir — install2 mspaint gibi isim de kabul eder)
    if (!p && nameAny)
        for (uint32_t i = 0; i < (uint32_t)g_nProcs; i++)
            if (!_stricmp(g_procs[i].name, nameAny)) { p = &g_procs[i]; break; }
    // v2.9.42: hedef hala yoksa EXPLORER uzerinden BASLAT (WinExec akisi) +
    // taramayi yenile + isimle tekrar ara — tam otonom zincir
    if (!p && nameAny) {
        uint32_t expid = 0;
        for (uint32_t i = 0; i < (uint32_t)g_nProcs; i++)
            if (!_stricmp(g_procs[i].name, "explorer.exe")) { expid = g_procs[i].pid; break; }
        if (expid) {
            printf("[pro2] hedef listede yok — %s explorer(%u) uzerinden baslatiliyor...\n",
                   nameAny, expid);
            proLaunch((int)expid, (char*)nameAny);
            printf("[pro2] launch tamam — surec taramasi yenileniyor...\n");
            // v2.9.64 (15:1x saha: TAZE dunyalarda notepad olmus → LAUNCH hijack'i
            // EXPLORER uzerinden yapiliyor → explorer'in parkli cerceveleri dagiliyor
            // (tarama "0 aday") + sihost NULL → "hicbir aday handle acamadi";
            // notepad zaten kosarken (launch yok) ayni makine kilit aliyordu
            // (13:1x: explorer 0x408). YERLEŞME: konuk 60 sn serbest — explorer'in
            // thread'leri yeniden park eder + notepad oturur — SONRA aday turlari.
            awResumeCycle("pro2", 60000);
            if (!awSuspendCycle("pro2")) { printf("[HATA] launch sonrasi yerlesme askisi\n"); awResumeCycle("pro2", 2000); uiReinitMode(false); return 1; }
            if (!uiReinitMode(true)) { printf("[HATA] launch sonrasi yerlesme dosya modu\n"); awResumeCycle("pro2", 2000); uiReinitMode(false); return 1; }
            printf("[pro2] yerlesme: 60 sn konuk serbest — aday cerceveleri park eder\n");
            if (cmEnsureProcesses())
                for (uint32_t i = 0; i < (uint32_t)g_nProcs; i++)
                    if (!_stricmp(g_procs[i].name, nameAny)) { p = &g_procs[i]; break; }
        }
    }
    if (!p) { printf("[HATA] pid %d / isim %s listede yok\n", pid, nameAny ? nameAny : "-"); return 1; }
    VgProcess target = *p; uint64_t dtb = target.dtb;
    _snprintf(g_pro2LastName, sizeof(g_pro2LastName), "%s", target.name);
    printf("[pro2] hedef: %s pid=%d dtb=0x%llX eproc=0x%llX\n",
           target.name, target.pid, (unsigned long long)dtb,
           (unsigned long long)target.eprocessPhys);

    // yardimci: kendinden-uyanan parklari olan surec (sirayla dene)
    VgProcess helper; bool haveHelper = false;
    // v2.9.34 (07:07 saha): explorer->mspaint OpenProcess NULL; 06:41 kaniti:
    // sihost->explorer handle=0x1408 OK → SIHOST once (kanitli token/ kombinasyon)
    static const char* wakers[] = { "sihost.exe", "explorer.exe", "dwm.exe", NULL };
    for (int w = 0; wakers[w] && !haveHelper; w++)
        for (uint32_t i = 0; i < (uint32_t)g_nProcs; i++)
            if (!_stricmp(g_procs[i].name, wakers[w]) && g_procs[i].pid != target.pid) {
                helper = g_procs[i]; haveHelper = true; break;
            }
    if (!haveHelper) { printf("[HATA] yardimci surec yok\n"); return 1; }
    printf("[pro2] yardimci: %s pid=%d dtb=0x%llX\n",
           helper.name, helper.pid, (unsigned long long)helper.dtb);
    // v2.9.41 (10:0x saha: DIAG g_nProcs=0!): aski/devam dongusundeki
    // uiReinitMode motorun surec taramasini SIFIRLIYOR — g_procs suspend
    // dongulerinden SONRA guvenilmez. ADAYLAR ONCE yerel listeye toplanir
    // (sihost/explorer(lar)/dwm, tekil), dongu bu listeden kosar.
    VgProcess cand[16]; int nCand = 0;
    for (int w = 0; wakers[w]; w++)
        for (uint32_t i = 0; i < (uint32_t)g_nProcs && nCand < 16; i++)
            if (!_stricmp(g_procs[i].name, wakers[w]) && g_procs[i].pid != target.pid) {
                bool dup = false;
                for (int d = 0; d < nCand; d++) if (cand[d].pid == g_procs[i].pid) { dup = true; break; }
                if (!dup) cand[nCand++] = g_procs[i];
            }
    printf("[pro2] aday listesi (%d):", nCand);
    for (int c = 0; c < nCand; c++) printf(" %s/%d", cand[c].name, (int)cand[c].pid);
    printf("\n");

    // (v2.9.40: modul/SSN kurulumu ASAGIDAKI yardimci aday dongusune tasindi —
    //  her adayin kendi modul listesi + SSN haritasi o an kurulur)
    CuModule hmods[96]; int hnMods = 0; char hfrom[40] = ""; uint64_t hpeb = 0;

    // exportlar (paylasik sayfa multi-dtb yedegi + v2.9.39 tur bazli yeniden deneme)
    // 08:5x saha: taze dunyada "exportlar cozulemedi" YENIDEN URETULEBILIR — SSN
    // haritasi ayni turda 463 stub buldu (modul listesi OK) ama EAT okumasi
    // dtb'lerin hepsinde dustu (soguk sayfa). Konuk 5 sn kosturulunca EAT
    // sayfalari geri gelir. Ayrica HANGI export'un dustugu artik yaziliyor.
    uint64_t fnOpen = 0, fnVallocex = 0, fnWpm = 0, fnNsip = 0, fnSleep = 0, fnGetLE = 0; uint32_t rr = 0;
    bool okExp = false;
    for (int attempt = 0; attempt < 3 && !okExp; attempt++) {
        if (attempt) {
            printf("[pro2] not: export denemesi %d — konuk 5 sn kosturuluyor (EAT sayfalari tazelensin)...\n", attempt + 1);
            awResumeCycle("pro2", 5000);
            if (!awSuspendCycle("pro2")) { printf("[HATA] export askisi\n"); return 1; }
            if (!uiReinitMode(true)) { printf("[HATA] export dosya modu\n"); return 1; }
            VgProcess* h3 = proFindPid((int)helper.pid);
            if (h3) helper = *h3;
        }
        struct { const char* dll; const char* fn; uint64_t* out; const char* tag; } exps[] = {
            { "kernel32.dll", "Sleep",                  &fnSleep,   "Sleep" },
            { "kernel32.dll", "OpenProcess",            &fnOpen,    "OpenProcess" },
            { "kernel32.dll", "VirtualAllocEx",         &fnVallocex, "VirtualAllocEx" },
            { "kernel32.dll", "WriteProcessMemory",     &fnWpm,     "WPM" },
            { "ntdll.dll",    "NtSetInformationProcess", &fnNsip,   "NtSIP" },
            { "kernel32.dll", "GetLastError",            &fnGetLE,  "GetLastError" },
        };
        okExp = true;
        for (int e = 0; e < 6 && okExp; e++) {
            if (proFindExportAny(&helper, exps[e].dll, exps[e].fn, exps[e].out, &rr)) continue;
            printf("[pro2] not: export %s!%s cozulemedi (deneme %d) — EAT sayfasi soguk\n",
                   exps[e].dll, exps[e].tag, attempt + 1);
            okExp = false;
        }
    }
    if (!okExp) { printf("[HATA] exportlar 3 denemede cozulemedi\n"); awResumeCycle("pro2", 2000); uiReinitMode(false); return 1; }
    printf("[pro2] exportlar OK (Sleep/OpenProcess/VirtualAllocEx/WPM/NtSIP)\n");

    // v2.9.27 TUR YAPISI (05:55 saha dersi: giris askisi IKI KERE calisinca
    // "not powered on" hatasi): her tur GIRIŞTE VM askida varsayar (onceki tur
    // sonunda birakildi), cikista da askida + dosya modunda birakir:
    //   [askida] dosya-modu init → hijack → resume(8sn) → aski → dosya-modu
    // Ilk turden ONCE tek seferlik baslangic askisi yapilir.
    uint64_t cave = 0;   // v2.9.32: lambda cave'e referans verir — burada tanimli
    // v2.9.32: UYANMA FLAKY (06:50 saha: WinExec turu sihirle kaldi — secilen
    // park girdi bekleyen GetMessage olabilir; 8 sn'de uyanmaz). Her tur EN FAZLA
    // 3 deneme: sonuc slotu sihirde kaldikca YENI cerceve sec (taze hjRun) +
    // tekrar resume. Timer/DelayExecution parklari milisaniyelerde uyanir.
    // checkOff = sonuc slotunun cave ici ofseti (-1: kontrol yok — tur0).
    auto pro2Round = [&](HjArgs* H, uint64_t needCave, uint64_t* dcOut, int checkOff) -> bool {
        if (!uiReinitMode(true)) { printf("[HATA] dosya modu\n"); return false; }
        const uint64_t MAGIC2 = 0x600DF00D600DF00Dull;
        // v2.9.35 (07:38 saha: 3. turda "trap frame bulunamadi" — aski/devam
        // donguleri konuk budamasini hizlandiriyor; parkli thread'lerin yigitlari
        // sogur). FRAME KURUMASI DA yeniden denenebilir: devam penceresinde
        // zamanlayici thread'leri donguye girer (yigitlerine dokunur) → taze
        // cerceveler geri gelir. hjRun rc!=0 artik abort DEGIL; denemeler arasi
        // kisa (5 sn) devam + aski + yeniden tarama. Toplam 5 deneme.
        for (int attempt = 0; attempt < 5; attempt++) {
            uint64_t dc = 0;
            int rc = hjRun(&helper, hmods, hnMods, "kernel32.dll", H,
                          (attempt == 0) ? needCave : 0, &dc, 0, 0);
            if (rc != 0) {
                printf("[pro2] not: hjRun rc=%d (deneme %d) — cerceve kurudu, konuk 5 sn kosturuluyor...\n", rc, attempt + 1);
                proLogTail();
                if (attempt == 4) break;
                awResumeCycle("pro2", 5000);
                if (!awSuspendCycle("pro2")) { printf("[HATA] tur sonu aski\n"); return false; }
                if (!uiReinitMode(true)) { printf("[HATA] tur sonu dosya modu\n"); return false; }
                continue;
            }
            if (attempt == 0 && dcOut) *dcOut = dc;
            printf("[pro2] VM devam (5 sn, yardimci uyanir — deneme %d)...\n", attempt + 1);
            awResumeCycle("pro2", 5000);
            if (!awSuspendCycle("pro2")) { printf("[HATA] tur sonu aski\n"); return false; }
            if (!uiReinitMode(true)) { printf("[HATA] tur sonu dosya modu\n"); return false; }
            if (checkOff < 0) return true;
            uint64_t v = 1;
            rdV(helper.dtb, cave + checkOff, &v, 8);   // cave closure'lar sonrasi tanimli
            if (v != MAGIC2) return true;               // shellcode COSTU — sonuc yazildi
            printf("[pro2] not: deneme %d uyanmadi — yeni cerceve seciliyor...\n", attempt + 1);
        }
        printf("[HATA] 5 denemede tur tamamlanamadi (cerceve/uyanma)\n");
        return false;
    };

    // ---- v2.9.40 YARDIMCI ADAY DONGUSU (09:3x saha: sihost->mspaint OpenProcess
    // NULL; dun sihost->mspaint OK, oncesinde explorer->mspaint NULL — kombinasyon
    // oturuma gore degisiyor). Adaylar SIRAYLA: sihost → explorer(lar) → dwm.
    // Her aday icin modul/SSN kurulur, tur0 (data magarasi ADAYIN yigidinda) +
    // turB koşar; handle veren ilk aday turC-F icin KILITLENIR. ----
    uint64_t handle = 0;
    bool helperLocked = false;
    printf("[pro2] VM durumu normalize ediliyor (askidaysa devam) + baslangic askisi...\n");
    awResumeCycle("pro2", 1500);   // askidaysa devam; calisiyorsa zararsiz not
    if (!awSuspendCycle("pro2")) { printf("[HATA] baslangic aski\n"); return 1; }
    for (int ci = 0; ci < nCand && !helperLocked; ci++) {
        {
            helper = cand[ci];
            printf("[pro2] yardimci aday[%d/%d]: %s pid=%d dtb=0x%llX\n",
                   ci + 1, nCand, helper.name, helper.pid, (unsigned long long)helper.dtb);
            if (!cuGetModules(g_procs, g_nProcs, &helper, hmods, 96, &hnMods, hfrom, &hpeb)) {
                printf("[pro2] not: adayin modul listesi okunamadi — sonraki aday\n");
                continue;
            }
            if (!g_awNSsn || g_awSsnDtb != helper.dtb) {
                int n = awBuildSsnMap(helper.dtb, hmods, hnMods);
                printf("[pro2] SSN haritasi: %d stub\n", n);
                if (n < 200) { g_awNSsn = 0; g_awSsnDtb = 0; continue; }
            }
            // tur0: probe (Sleep 30ms) + data magarasi (bu adayin yigidi)
            HjArgs H0; ZeroMemory(&H0, sizeof(H0));
            H0.fnVa = fnSleep; H0.callFull = true; H0.yes = true; H0.rcxV = 30;
            if (!pro2Round(&H0, 0x380, &cave, -1)) continue;
            if (!cave || !isUserPtr(cave)) { printf("[pro2] not: data magarasi yok — sonraki aday\n"); continue; }
            printf("[pro2] tur0 OK: data magarasi 0x%llX (0x380 B)\n", (unsigned long long)cave);
            // v2.9.29: sonuc slotlarini SIHIR degerle on-doldur ("uyanmadi" ile
            // "calisti ve NULL dondu" ayirti). Sihir bozulmadiysa KOSMADI.
            {
                uint64_t magic = 0x600DF00D600DF00Dull;
                for (int o = 0x40; o <= 0x60; o += 8)
                    wrV(helper.dtb, cave + o, &magic, 8);
                printf("[pro2] sonuc slotlari sihirle on-dolduruldu (0x600DF00D)\n");
            }
            // turB: OpenProcess(0x638, 0, hedefPid) → handle @ cave+0x40
            // v2.9.52 (19:2x saha: taze dunyada HICBIR aday handle acamadi —
            // mspaint VE notepad ikisi de 0x0; 0x1FFFFF PROCESS_ALL_ACCESS bu
            // dunyada reddediliyor olabilir → MINIMAL maske: QUERY(0x400)|
            // SET(0x200)|VM_OPERATION(0x8)|VM_READ(0x10)|VM_WRITE(0x20) = 0x638
            // (zincirin ihtiyaci tam bu — turC/D/E/F hepsi bununla karsilanir)
            uint64_t hTry = 0;
            {
                uint8_t sc[160];
                uint32_t scn = awEmitDualCall(sc, false, 0,0,0,0,0,
                    fnOpen, 0x638, 0, (uint64_t)(uint32_t)target.pid, 0, 0, 0,
                    cave + 0x40);
                HjArgs HB; ZeroMemory(&HB, sizeof(HB));
                HB.custom = sc; HB.customLen = scn; HB.yes = true;
                if (!pro2Round(&HB, 0, NULL, 0x40)) continue;
                rdV(helper.dtb, cave + 0x40, &hTry, 8);
                printf("[pro2] turB: %s -> OpenProcess handle = 0x%llX\n",
                       helper.name, (unsigned long long)hTry);
            }
            if (hTry == 0x600DF00D600DF00Dull) {
                printf("[pro2] not: shellcode kosmadi (uyanmadi) — sonraki aday\n");
                continue;
            }
            if (!hTry || hTry > 0xFFFFFFFFull) {
                // v2.9.52: NULL — AYNI frame'de cift cagriyla GetLastError
                // tanisi (fn1=OpenProcess + fn2=GetLastError — thread'in
                // son hatasi boylece gercek cagrininkidir)
                uint8_t scg[160];
                uint32_t scgn = awEmitDualCall(scg, true, fnOpen, 0x638, 0,
                    (uint64_t)(uint32_t)target.pid, 0,
                    fnGetLE, 0, 0, 0, 0, 0, 0, cave + 0x48);
                HjArgs HG; ZeroMemory(&HG, sizeof(HG));
                HG.custom = scg; HG.customLen = scgn; HG.yes = true;
                uint64_t gle = 0x600DF00D600DF00Dull;
                if (pro2Round(&HG, 0, NULL, 0x48))
                    rdV(helper.dtb, cave + 0x48, &gle, 8);
                printf("[pro2] tani: OpenProcess(0x638) GetLastError=%llu "
                       "(5=ERISIM_RED 87=PARAM 0=OK)\n", (unsigned long long)gle);
                if (gle == 0) {
                    // ikinci denemede acilmis olabilir — handle'i kaptur
                    uint8_t sc2[160];
                    uint32_t sc2n = awEmitDualCall(sc2, false, 0,0,0,0,0,
                        fnOpen, 0x638, 0, (uint64_t)(uint32_t)target.pid, 0, 0, 0,
                        cave + 0x40);
                    HjArgs HB2; ZeroMemory(&HB2, sizeof(HB2));
                    HB2.custom = sc2; HB2.customLen = sc2n; HB2.yes = true;
                    uint64_t h2 = 0;
                    if (pro2Round(&HB2, 0, NULL, 0x40))
                        rdV(helper.dtb, cave + 0x40, &h2, 8);
                    if (h2 && h2 <= 0xFFFFFFFFull) { hTry = h2; }
                }
                if (!hTry || hTry > 0xFFFFFFFFull) {
                    printf("[pro2] not: %s handle acamadi (NULL) — sonraki aday\n", helper.name);
                    continue;
                }
            }
            handle = hTry;
            helperLocked = true;
            printf("[pro2] YARDIMCI KILITLENDI: %s pid=%d handle=0x%llX\n",
                   helper.name, helper.pid, (unsigned long long)handle);
        }
    }
    if (!helperLocked) {
        printf("[HATA] hicbir aday handle acamadi (sihost/explorer/dwm — hepsi NULL/kosmadi)\n");
        awResumeCycle("pro2", 2000); uiReinitMode(false); return 1;
    }


    // ---- turC: VirtualAllocEx(handle, 0, 64K, COMMIT|RESERVE, RWX) → sayfa ----
    uint64_t page = 0;
    {
        // v2.9.65 (15:4x saha: sihost-4804 dunyasi TURBULANST — turC sonuc
        // slotta COPLAMA (0x0 okundu; v2.9.61'in NtSIP dersi — RSP-0x400 veri
        // magarasi bolgesi yigitin derin cagrilariyla copleniyor). Ayni
        // denemede 3 tur: her tur TAZE cerceve + taze okuma sansi. Gercek
        // basarisizsa (handle bayat/notepad oldu) 3 tur de NULL okur.
        for (int tcTry = 0; tcTry < 3 && !page; tcTry++) {
            if (tcTry) printf("[pro2] not: turC tekrar %d — slotta cop olabilir, taze cerceveyle yeniden...\n", tcTry + 1);
            uint8_t sc[160];
            uint32_t scn = awEmitDualCall(sc, false, 0,0,0,0,0,
                fnVallocex, handle, 0, AW_PAGE_SIZE, 0x3000, 0x40, 0,
                cave + 0x48);
            HjArgs H; ZeroMemory(&H, sizeof(H));
            H.custom = sc; H.customLen = scn; H.yes = true;
            if (!pro2Round(&H, 0, NULL, 0x48)) return 1;
            rdV(helper.dtb, cave + 0x48, &page, 8);
            printf("[pro2] turC: VirtualAllocEx sayfa = 0x%llX (tur %d)\n",
                   (unsigned long long)page, tcTry + 1);
            if (page && !isUserPtr(page)) page = 0;
        }
        if (!page) { printf("[HATA] uzak sayfa yok (3 tur — slotta cop / gercek basarisiz)\n"); awResumeCycle("pro2", 2000); uiReinitMode(false); return 1; }
    }

    // ---- sayfa icerigi: turD penceresinde magaraya yaz (dosya modu) ----
    uint8_t pg[AW_STUB_OFF + 0x100];
    ZeroMemory(pg, sizeof(pg));
    uint64_t hdrVa = page, stubVa = page + AW_STUB_OFF, ringVa = page + AW_RING_OFF;
    {
        AwHdr* h = (AwHdr*)pg;
        h->magic = AW_MAGIC; h->stubVa = stubVa; h->ringVa = ringVa;
        h->ringEnts = AW_ENTS; h->entrySize = 32; h->writeIdx = 0;
        uint32_t sn = awEmitStub(pg + AW_STUB_OFF, hdrVa, ringVa);
        *(uint64_t*)(pg + AW_CBINFO_OFF) = 0;                 // 1903 bilgisi {0,0,cb} — cb +0x48'da
        *(uint64_t*)(pg + 0x210) = 0x600DCAFE;                // aktivasyon kosma-izigi
        *(uint64_t*)(pg + AW_CBINFO_OFF + 8) = stubVa;        // Callback (+0x48)
        printf("[pro2] sayfa icerigi: stub %u B (hdr 0x%llX stub 0x%llX ring 0x%llX)\n",
               sn, (unsigned long long)hdrVa, (unsigned long long)stubVa,
               (unsigned long long)ringVa);
        // (pg yaln yerel — magaraya turD oncesi yazilacak; sn/VA'lar yukarida)
    }

    // ---- turD: WPM(handle, sayfa, cave+0x100, 0x100) — hdr kismi + ----
    //           (ayni pencerede icerik parcalarini magaraya yaz)
    {
        if (!uiReinitMode(true)) return 1;      // VM zaten askida (onceki tur sonu)
        bool w1 = wrV(helper.dtb, cave + 0x100, pg, 0x100);                 // hdr kismi
        bool w2 = wrV(helper.dtb, cave + 0x280, pg + AW_STUB_OFF, 80);      // stub
        // NtSIP bilgi duzenleri: 16B {u32v,u32r,cb} / 24B {u64v,u64r,cb} / 8B {cb}
        uint8_t info3[0x40]; ZeroMemory(info3, sizeof(info3));
        memcpy(info3 + 8, &stubVa, 8);                   // 16B duzeni: cb @+8
        memcpy(info3 + 0x20 + 16, &stubVa, 8);           // 24B duzeni: cb @+0x20+16
        memcpy(info3 + 0x40 - 8, &stubVa, 8);            // 8B duzeni: cb @son
        bool w3 = wrV(helper.dtb, cave + 0x300, info3, 0x40);
        printf("[pro2] magara yazimi: hdr=%s stub=%s info=%s\n",
               w1 ? "OK" : "HATA", w2 ? "OK" : "HATA", w3 ? "OK" : "HATA");
        if (!w1 || !w2 || !w3) { printf("[HATA] magaraya yazilamadi\n"); awResumeCycle("pro2", 2000); uiReinitMode(false); return 1; }

        // v2.9.57 (22:0x saha: turD turu aski-asilmasinda oldu [kilit+turC
        // sonrasi] + ayri turE turu WPM'i flaky yapti). IKI WPM TEK TURDA
        // (dual-call): fn1=WPM(hdr) [emitter fn1 5.arg slotunu sifirlar —
        // lpNumberOfBytesWritten=NULL] + fn2=WPM(stub) → fn2 RAX @cave+0x58.
        // Askı cevrimi yariya iner (asilma maruziyeti azalir); KANIT HER IKİ
        // YAZMA ICIN ICERIK: hdr+stub hedef sayfasindan geri okunur.
        const uint64_t MAGIC2 = 0x600DF00D600DF00Dull;
        bool yazildi = false;
        for (int attempt = 0; attempt < 3 && !yazildi; attempt++) {
            uint8_t sc[160];
            // v2.9.59 (03:4x saha: cift-WPM deneme 1'de fn2 args kaymis — bas
            // 'handle' dusmus! WPM(stubVa-as-handle, ..., lpBuffer=0x50) →
            // cekirdek ici erisim ihlali → thread fn2 icinde olu (sonuc slotu
            // sihirde kaldi + cerceveler kurudu). fn2 args = eski turE ile
            // BIREBIR: handle, stubVa, buf, 80, 0, 0.
            uint32_t scn = awEmitDualCall(sc, true, fnWpm, handle, page, cave + 0x100, 0x100,
                fnWpm, handle, stubVa, cave + 0x280, 80, 0, 0, cave + 0x58);
            HjArgs H; ZeroMemory(&H, sizeof(H));
            H.custom = sc; H.customLen = scn; H.yes = true;
            if (!pro2Round(&H, 0, NULL, 0x58)) return 1;
            uint64_t ok2 = MAGIC2;
            rdV(helper.dtb, cave + 0x58, &ok2, 8);
            printf("[pro2] turD+E: cift-WPM sonuc = %llu (deneme %d)\n", (unsigned long long)ok2, attempt + 1);
            uint8_t gotH[0x100]; ZeroMemory(gotH, sizeof(gotH));
            uint8_t gotS[80];    ZeroMemory(gotS, sizeof(gotS));
            bool hdrOk  = rdV(target.dtb, page, gotH, 0x100) && memcmp(gotH, pg, 0x100) == 0;
            bool stubOk = rdV(target.dtb, stubVa, gotS, 80) && memcmp(gotS, pg + AW_STUB_OFF, 80) == 0;
            if (hdrOk && stubOk) { yazildi = true; break; }
            printf("[pro2] not: turD+E deneme %d — hdr %s / stub %s — tekrar\n",
                   attempt + 1, hdrOk ? "OK" : "YOK", stubOk ? "OK" : "YOK");
        }
        if (!yazildi) { printf("[HATA] WPM hdr/stub yazilamadi (3 deneme — icerik yok)\n"); awResumeCycle("pro2", 2000); uiReinitMode(false); return 1; }
        printf("[pro2] turD+E: hdr+stub ICERIK DOGRULANDI (hedef sayfada)\n");
    }

    // ---- turF: NtSIP — SYSTEM YARDIMCIDA (services.exe) (v2.9.63) ----
    // 04:4x saha KANITI (kesin): kullanici yardimcilarinin (sihost/explorer)
    // FILTRELI token'i SeDebug ALAMIYOR (AdjustTokenPrivileges BOOL=0 — LUID
    // 20 token'da yok) + NtSIP(0x28) baska surece GERCEKTEN ayriyeten onu
    // istiyor (writeIdx 10x2sn=0 — kurulamadigini poll kanitladi).
    // services.exe = SYSTEM hesabi: SeDebugPrivilege TOKEN'DA VAR +
    // varsayilan ETKIN → OPT/Adjust GEREKMEZ; dogrudan OpenProcess+NtSIP
    // yeter. Modul tabanlari ayni boot'ta surecler arasi ortak.
    // pro2Round closure'i helper/hmods/hnMods/cave'i REFERANSLA yakalar →
    // gecici takasla AYNI makine services'te koşar; blok sonunda geri
    // koyulur (writeIdx poll blogu hedef dtb kullanir — bagimsiz).
    {
        // v2.9.66 (15:3x saha TERS KANIT: 'PRO ps' ayni dunyada services.exe
        // pid=668'i LISTELIYOR ama akisin aramasi bulamadi — tarama aninin
        // mod/kapsamansi fark ediyor). COZUM: (1) ZORLA YENIDEN TARA (g_nProcs=0
        // — cmEnsureProcesses'in onbellegi as; taze an, taze liste), (2) DUSME
        // ZINCIRI: services → winlogon → csrss (ucu de SYSTEM + SeDebug tutar —
        // 'PRO ps' winlogon 624 + csrss 440/532'yi de gordu). Ucunun birden
        // listeye girmemesi pratikte imkansiz.
        VgProcess* svcP = NULL;
        // v2.9.68 (16:0x saha: csrss + winlogon turlarinda DE ayni handle=0+NTP=0
        // +writeIdx=0 — TEORI: PPL surecler (csrss/winlogon) HVCI/VBS ile yigin-
        // yurutme shellcode'unu SESSIZCE engeller (ilk talimatta olum, hicbir
        // sonuc yazilmaz). services.exe = KORUNMAYAN tek SYSTEM surec — dogru
        // secim! Eksikligi: akisin DOSYA-MOD taramasi onu gormez (canli modda
        // 'PRO ps' pid 668'i GORUYOR — 15:31 saha kaniti). COZUM: CANLI MOD
        // taramasi: konuk 3 sn devam → aski → LIVE init → taze tarama →
        // dosya moduna don. Siralama: services → csrss → winlogon (PPL riski
        // ile son ikisi).
        {
            awResumeCycle("pro2", 3000);
            if (!awSuspendCycle("pro2")) { printf("[HATA] SVC tarama askisi\n"); awResumeCycle("pro2", 2000); uiReinitMode(false); return 1; }
            if (uiReinitMode(false)) {
                g_nProcs = 0;
                if (!cmEnsureProcesses()) printf("[pro2] not: canli mod taramasi yok (dosya listesi kullanilacak)\n");
                else printf("[pro2] SVC canli-mod taramasi: %u surec\n", (unsigned)g_nProcs);
            }
            if (!uiReinitMode(true)) { printf("[HATA] SVC tarama sonrasi dosya modu\n"); awResumeCycle("pro2", 2000); uiReinitMode(false); return 1; }
        }
        static const char* sysProcs[] = { "services.exe", "csrss.exe", "winlogon.exe", NULL };
        for (int sp = 0; sysProcs[sp] && !svcP; sp++)
            for (uint32_t i = 0; i < (uint32_t)g_nProcs; i++)
                if (!_stricmp(g_procs[i].name, sysProcs[sp])) { svcP = &g_procs[i]; break; }
        if (!svcP) {
            printf("[HATA] services/winlogon/csrss hicbiri listede yok (%u surec tarandi) — NtSIP kurulamaz\n",
                   (unsigned)g_nProcs);
            awResumeCycle("pro2", 2000); uiReinitMode(false); return 1;
        }
        printf("[pro2] turF-SVC: %s pid=%d dtb=0x%llX (SYSTEM — SeDebug varsayilan tutar)\n",
               svcP->name, svcP->pid, (unsigned long long)svcP->dtb);
        // --- yardimci takasi → services ---
        VgProcess oldHelper = helper; uint64_t oldCave = cave;
        CuModule oldMods[96]; int oldNMods = hnMods;
        memcpy(oldMods, hmods, sizeof(CuModule) * (hnMods < 96 ? hnMods : 96));
        helper = *svcP; hnMods = 0;
        char svcFrom[40] = ""; uint64_t svcPeb = 0;
        bool modsOkS = cuGetModules(g_procs, g_nProcs, svcP, hmods, 96, &hnMods, svcFrom, &svcPeb);
        if (!modsOkS) printf("[pro2] not: services modul listesi okunamadi (devam — export dene)\n");
        if (modsOkS && (!g_awNSsn || g_awSsnDtb != svcP->dtb)) {
            int nSsn = awBuildSsnMap(svcP->dtb, hmods, hnMods);
            printf("[pro2] SVC SSN haritasi: %d stub\n", nSsn);
        }
        // exportlar: OpenProcess (kernel32) + NtSIP (ntdll) — soguk EAT icin
        // 3-deneme isinma deseni (ana blok ile ayni).
        uint64_t fnOprS = 0, fnNsipS = 0;
        bool okExpS = modsOkS;
        for (int attempt = 0; attempt < 3 && okExpS && (!fnOprS || !fnNsipS); attempt++) {
            if (attempt) {
                printf("[pro2] not: SVC export denemesi %d — konuk 5 sn kosturuluyor (EAT isinsin)...\n", attempt + 1);
                awResumeCycle("pro2", 5000);
                if (!awSuspendCycle("pro2")) { okExpS = false; break; }
                if (!uiReinitMode(true)) { okExpS = false; break; }
                VgProcess* s2 = proFindPid((int)helper.pid);
                if (s2) helper = *s2;
            }
            okExpS = proFindExportAny(&helper, "kernel32.dll", "OpenProcess", &fnOprS, &rr) &&
                     proFindExportAny(&helper, "ntdll.dll", "NtSetInformationProcess", &fnNsipS, &rr);
        }
        bool svcOk = okExpS;
        if (!svcOk) printf("[HATA] services exportlari cozulemedi (3 deneme)\n");
        else {
            // tur0-SVC: probe + TAZE data magarasi (services yigidi)
            HjArgs H0; ZeroMemory(&H0, sizeof(H0));
            H0.fnVa = fnSleep; H0.callFull = true; H0.yes = true; H0.rcxV = 30;
            cave = 0;
            if (!pro2Round(&H0, 0x380, &cave, -1) || !cave || !isUserPtr(cave)) {
                printf("[HATA] SVC data magarasi yok\n");
                svcOk = false;
            } else {
                printf("[pro2] SVC tur0 OK: data magarasi 0x%llX\n", (unsigned long long)cave);
                // staging: info16 {ver=0, rez=0, cb=stubVa} @+0x300 (cb @+8)
                uint8_t info16[16]; ZeroMemory(info16, sizeof(info16));
                memcpy(info16 + 8, &stubVa, 8);
                bool wS = wrV(helper.dtb, cave + 0x300, info16, 16);
                printf("[pro2] SVC magara info16=%s (cb=0x%llX)\n", wS ? "OK" : "HATA",
                       (unsigned long long)stubVa);
                if (!wS) svcOk = false;
                else {
                    // 2-cagiri shellcode (v2.9.63):
                    //   OpenProcess(0x638, 0, hedef_pid) → handle @cave+0x50
                    //   NtSIP([+0x50], 0x28, cave+0x300, 16) → NTSTATUS @cave+0x60
                    uint8_t sc[192]; uint32_t n = 0;
                    #define P8(b)  do { sc[n++] = (uint8_t)(b); } while (0)
                    #define P64(v) do { uint64_t _v = (uint64_t)(v); for (int _i = 0; _i < 8; _i++) sc[n++] = (uint8_t)(_v >> (8 * _i)); } while (0)
                    P8(0x48); P8(0xC7); P8(0xC1); P8(0x38); P8(0x06); P8(0x00); P8(0x00);   // mov rcx, 0x638
                    P8(0x48); P8(0x31); P8(0xD2);                                          // xor rdx, rdx
                    P8(0x41); P8(0xB8); P8((uint32_t)target.pid & 0xFF);
                    P8(((uint32_t)target.pid >> 8) & 0xFF); P8(((uint32_t)target.pid >> 16) & 0xFF);
                    P8(((uint32_t)target.pid >> 24) & 0xFF);                              // mov r8d, pid
                    P8(0x48); P8(0x83); P8(0xEC); P8(0x28);                               // sub rsp, 0x28
                    P8(0x48); P8(0xB8); P64(fnOprS); P8(0xFF); P8(0xD0);                 // mov rax,OPR; call rax
                    P8(0x48); P8(0xB9); P64(cave + 0x50); P8(0x48); P8(0x89); P8(0x01);  // mov rcx,+0x50; mov [rcx],rax
                    P8(0x48); P8(0x89); P8(0xC1);                                         // mov rcx, rax (handle)
                    P8(0x48); P8(0xC7); P8(0xC2); P8(0x28); P8(0x00); P8(0x00); P8(0x00);// mov rdx, 0x28
                    P8(0x49); P8(0xB8); P64(cave + 0x300);                                // mov r8, info16
                    P8(0x49); P8(0xC7); P8(0xC1); P8(0x10); P8(0x00); P8(0x00); P8(0x00);// mov r9, 16
                    P8(0x48); P8(0xB8); P64(fnNsipS); P8(0xFF); P8(0xD0);                // mov rax,NtSIP; call rax
                    P8(0x48); P8(0xB9); P64(cave + 0x60); P8(0x48); P8(0x89); P8(0x01);  // mov rcx,+0x60; mov [rcx],rax
                    P8(0x48); P8(0x83); P8(0xC4); P8(0x28); P8(0xC3);                     // add rsp,0x28; ret
                    #undef P8
                    #undef P64
                    printf("[pro2] SVC turF: 2-cagiri shellcode (%u B): OpenProcess(0x638) -> NtSIP(0x28,16B)\n", n);
                    HjArgs H; ZeroMemory(&H, sizeof(H));
                    H.custom = sc; H.customLen = n; H.yes = true;
                    if (!pro2Round(&H, 0, NULL, 0x60)) svcOk = false;
                    else {
                        uint64_t stS = 1, hS = 0;
                        rdV(helper.dtb, cave + 0x60, &stS, 8);
                        rdV(helper.dtb, cave + 0x50, &hS, 8);
                        printf("[pro2] SVC turF: handle=0x%llX, NtSIP NTSTATUS=0x%llX\n",
                               (unsigned long long)hS, (unsigned long long)stS);
                        if (stS != 0)
                            printf("[pro2] not: NTSTATUS slotu 0x%llX (coplanmis olabilir) — GERCEK kanit writeIdx poll'unda\n",
                                   (unsigned long long)stS);
                    }
                }
            }
        }
        // --- yardimci geri koy (writeIdx poll blogu hedef dtb kullanir) ---
        helper = oldHelper; cave = oldCave;
        memcpy(hmods, oldMods, sizeof(CuModule) * (oldNMods < 96 ? oldNMods : 96)); hnMods = oldNMods;
        if (!svcOk) { printf("[HATA] SVC NtSIP turu basarisiz\n"); awResumeCycle("pro2", 2000); uiReinitMode(false); return 1; }
    }


    // ---- durum + CANLI KANIT (writeIdx) ----
    g_awPage = page; g_awStub = stubVa; g_awRing = ringVa; g_awHdr = hdrVa;
    g_awDtb = dtb; g_awPid = (uint32_t)target.pid;
    strncpy(g_awName, target.name, 23); g_awName[23] = 0;
    g_awReadIdx = 0; g_awSeen = 0; g_awLost = 0; g_awShown = 0;
    InterlockedExchange(&g_awInstalled, 1);
    proStateSave();
    printf("[pro2] VM devam — izleme CANLI (askisiz): pro poll / pro watch\n");
    awResumeCycle("pro2", 3000);
    uiReinitMode(false);
    {
        // v2.9.61: writeIdx POLL DONGUSU (tek okuma degil — NtSIP slotu
        // coplanmissa bile kurulup kurulmadigini BURASI kanitlar). 10 x 2sn:
        // notepad timer/boya syscall'lari akisi tetikler.
        uint8_t probe[16]; int tries = 0;
        for (; tries < 20; tries++) { if (rdV(dtb, 0x7FFE0000, probe, 16)) break; Sleep(200); }
        if (tries >= 25) uiReinitMode(false);
        uint32_t widx = 0; bool hdrOk2 = false;
        for (int t2 = 0; t2 < 10; t2++) {
            Sleep(2000);
            AwHdr h2; ZeroMemory(&h2, sizeof(h2));
            if (rdV(dtb, hdrVa, &h2, sizeof(h2)) && h2.magic == AW_MAGIC) {
                hdrOk2 = true;
                if (h2.writeIdx > 0) { widx = h2.writeIdx; break; }
            }
        }
        if (widx > 0) {
            printf("[pro2] CANLI KANIT: writeIdx=%u — CALLBACK ATESLENIYOR, akis doluyor!\n", widx);
            printf("[pro2] KURULDU: %s (pid %d) — pro poll ile oku (aski YOK)\n",
                   target.name, target.pid);
            return 0;
        }
        if (hdrOk2) printf("[HATA] hdr OK ama writeIdx 10x2sn boyunca 0 — kurulum yok (NtSIP gercekten basarisiz olabilir)\n");
        else printf("[HATA] hdr canli okunamadi (kurulum kanitlanamadi)\n");
        awResumeCycle("pro2", 2000); uiReinitMode(false);
        return 1;
    }
    return 0;
}

// ---- v2.9.30: konukta uygulama BASLAT (yardimci hijack + WinExec) ----
// Amaç: ACG'siz normal hedef (notepad vb.) — explorer'da ACG var (06:41 saha:
// OpenProcess=0x1408 OK ama VirtualAllocEx(RWX)=NULL). Yardimcinin kendi
// hijack'i (mevcut .text mağarası) ACG'den etkilenmez — yalnız YENİ yürütülebilir
// sayfa tahsisi engelli.
static int proLaunch(int helperPid, const char* cmdline)
{
    printf("[pro] launch: yardimci pid %d, komut: %s\n", helperPid, cmdline);
    if (strlen(cmdline) > 200) { printf("[HATA] komut cok uzun (max 200)\n"); return 1; }
    if (!proBoot()) return 1;
    if (!cmEnsureProcesses()) { printf("[HATA] surec taramasi yok\n"); return 1; }
    VgProcess* hp = proFindPid(helperPid);
    if (!hp) { printf("[HATA] yardimci pid %d listede yok\n", helperPid); return 1; }
    VgProcess helper = *hp;
    CuModule hmods[96]; int hnMods = 0; char hfrom[40] = ""; uint64_t hpeb = 0;
    if (!cuGetModules(g_procs, g_nProcs, &helper, hmods, 96, &hnMods, hfrom, &hpeb)) {
        printf("[HATA] yardimci modul listesi yok\n"); return 1;
    }
    uint64_t fnWinExec = 0; uint32_t rr = 0;
    if (!proFindExportAny(&helper, "kernel32.dll", "WinExec", &fnWinExec, &rr)) {
        printf("[HATA] kernel32!WinExec yok\n"); return 1;
    }
    if (!awSuspendCycle("pro")) return 1;
    if (!uiReinitMode(true)) return 1;
    // tur: probe (data magarasi) + komut satirini mağaraya yaz
    uint64_t cave = 0;
    {
        HjArgs H; ZeroMemory(&H, sizeof(H));
        H.fnVa = 0; H.useCallSeq = false; H.yes = true;
        H.custom = NULL; H.customLen = 0;
        // trivial shellcode: ret + nop dolgusu (8 B — hj7 dogrulamasi 8 bayt
        // karsilastirir; 1 bayt vermek memcmp'i tasirip yanlis-negatif uretiyor)
        static const uint8_t retSc[8] = { 0xC3, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90 };
        H.custom = (uint8_t*)retSc; H.customLen = 8;
        int rc = hjRun(&helper, hmods, hnMods, "kernel32.dll", &H, 0x300, &cave, 0, 0);
        if (rc != 0) { printf("[HATA] yardimci hijack rc=%d\n", rc); proLogTail(); awResumeCycle("pro", 2000); uiReinitMode(false); return 1; }
        if (!cave || !isUserPtr(cave)) { printf("[HATA] data magarasi yok\n"); awResumeCycle("pro", 2000); uiReinitMode(false); return 1; }
    }
    char cmdbuf[224]; ZeroMemory(cmdbuf, sizeof(cmdbuf));
    strcpy(cmdbuf, cmdline); cmdbuf[strlen(cmdline)] = 0;
    if (!wrV(helper.dtb, cave + 0x200, cmdbuf, (uint32_t)strlen(cmdline) + 1)) {
        printf("[HATA] komut satiri magaraya yazilamadi\n"); awResumeCycle("pro", 2000); uiReinitMode(false); return 1;
    }
    uint64_t magic = 0x600DF00D600DF00Dull;
    wrV(helper.dtb, cave + 0x40, &magic, 8);
    uint8_t sc[160];
    uint32_t scn = awEmitDualCall(sc, false, 0,0,0,0,0,
        fnWinExec, cave + 0x200, 1 /*SW_SHOWNORMAL*/, 0, 0, 0, 0, cave + 0x40);
    HjArgs H2; ZeroMemory(&H2, sizeof(H2));
    H2.custom = sc; H2.customLen = scn; H2.yes = true;
    uint64_t dc2 = 0;
    int rc2 = hjRun(&helper, hmods, hnMods, "kernel32.dll", &H2, 0, &dc2, 0, 0);
    if (rc2 != 0) { printf("[HATA] WinExec hijack rc=%d\n", rc2); proLogTail(); awResumeCycle("pro", 2000); uiReinitMode(false); return 1; }
    printf("[pro] VM devam (8 sn) — uygulama baslatiliyor...\n");
    awResumeCycle("pro", 8000);
    uiReinitMode(false);
    {   // canli kanit: slot sihri bozuldu mu? (WinExec sonucu >31 = basarili)
        uint8_t pr[16]; int t = 0;
        for (; t < 20; t++) { if (rdV(helper.dtb, 0x7FFE0000, pr, 16)) break; Sleep(200); }
        uint64_t res = 0;
        if (rdV(helper.dtb, cave + 0x40, &res, 8))
            printf("[pro] WinExec sonuc = %llu (%s)\n", (unsigned long long)res,
                   res == 0x600DF00D600DF00Dull ? "KOSMADI" :
                   (res > 31 ? "BASARILI (uygulama acildi)" : "hata kodu"));
        else printf("[pro] not: sonuc okunamadi\n");
    }
    return 0;
}

// ---- arka planda API çağır (full kontrol: ss alma, tıklama, ... api'si) ----
static int proCall(int pid, const char* dllFn, const char* a1, const char* a2,
                   const char* a3, const char* a4)
{
    char dll[64] = ""; const char* fn = strstr(dllFn, "!");
    if (!fn) { printf("[HATA] bicim: dll!fonksiyon\n"); return 1; }
    int n = (int)(fn - dllFn); if (n > 63) n = 63;
    strncpy(dll, dllFn, n); dll[n] = 0; fn++;
    if (!proBoot()) return 1;
    if (!cmEnsureProcesses()) { printf("[HATA] surec taramasi yok\n"); return 1; }
    VgProcess* p = proFindPid(pid);
    if (!p) { printf("[HATA] pid %d listede yok\n", pid); return 1; }
    VgProcess target = *p; uint64_t dtb = target.dtb;
    CuModule mods[96]; int nMods = 0; char from[40] = ""; uint64_t peb = 0;
    if (!cuGetModules(g_procs, g_nProcs, &target, mods, 96, &nMods, from, &peb)) return 1;
    const CuModule* m = NULL;
    for (int i = 0; i < nMods; i++) if (!_stricmp(mods[i].name, dll)) m = &mods[i];
    if (!m) { printf("[HATA] %s modulu yok\n", dll); return 1; }
    uint64_t fnVa = 0; uint32_t rr = 0;
    if (!cuFindExport(dtb, m->base, fn, &fnVa, &rr)) { printf("[HATA] %s!%s yok\n", dll, fn); return 1; }
    printf("[pro] cagri: %s!%s @ 0x%llX rcx=%s rdx=%s\n", dll, fn,
           (unsigned long long)fnVa, a1 ? a1 : "0", a2 ? a2 : "0");

    if (!awSuspendCycle("pro")) return 1;
    if (!uiReinitMode(true)) return 1;
    HjArgs H; ZeroMemory(&H, sizeof(H));
    H.fnVa = fnVa; H.callFull = true; H.storeRax = true; H.yes = true;
    H.rcxV = a1 ? _strtoui64(a1, NULL, 0) : 0;
    H.rdxV = a2 ? _strtoui64(a2, NULL, 0) : 0;
    H.r8V  = a3 ? _strtoui64(a3, NULL, 0) : 0;
    H.r9V  = a4 ? _strtoui64(a4, NULL, 0) : 0;
    uint64_t dataCave = 0;
    int rc = hjRun(&target, mods, nMods, "kernel32.dll", &H, 64, &dataCave, 0, 0);
    if (rc != 0) { printf("[HATA] hijack rc=%d\n", rc); proLogTail(); return 1; }
    awResumeCycle("pro", 8000);
    if (!awSuspendCycle("pro")) return 1;
    if (!uiReinitMode(true)) return 1;
    uint64_t rax = 0, mk = 0;
    rdV(dtb, dataCave + 0x40, &rax, 8);
    rdV(dtb, dataCave + 0x48, &mk, 8);
    printf("[pro] SONUC: rax = 0x%llX (imza 0x%llX)\n",
           (unsigned long long)rax, (unsigned long long)mk);
    awResumeCycle("pro", 1500);
    uiReinitMode(false);
    return 0;
}

// ---- izlemeyi kaldır (KPROCESS+0x2D0 = 0) ----
static int proRemove(void)
{
    uint32_t pid = 0;
    if (!proStateLoad(&pid)) return 1;
    printf("[pro] kaldiriliyor: pid %u ...\n", pid);
    if (!proBoot()) return 1;
    if (!cmEnsureProcesses()) return 1;
    VgProcess* p = proFindPid((int)pid);
    if (!p) { printf("[HATA] pid %u listede yok\n", pid); return 1; }
    VgProcess target = *p;
    if (!awSuspendCycle("pro")) return 1;
    if (!uiReinitMode(true)) return 1;
    bool ok = awKprocWrite(&target, 0);
    printf("[pro] KPROCESS+0x2D0 = 0: %s\n", ok ? "OK" : "OLMADI");
    awResumeCycle("pro", 1500);
    uiReinitMode(false);
    if (ok) {
        InterlockedExchange(&g_awInstalled, 0);
        char sp[MAX_PATH + 32]; proStatePath(sp, sizeof(sp));
        DeleteFileA(sp);
        printf("[pro] KALDIRILDI\n");
    }
    return ok ? 0 : 1;
}

// ============================================================================
int main(int argc, char** argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);   // v2.9.36: tamponsuz stdout — yonlendirilince
    setvbuf(stderr, NULL, _IONBF, 0);   // cikis HANGI SATIRDA duruyorsa canli gorunur
    if (argc < 2) {
        printf("ControlManagerPRO — UI'siz/OP'suz API izleme (02.12)\n");
        printf("  pro vm | pro ps | pro kinfo | pro mods <pid>\n");
        printf("  pro read <pid> <va> [len] | pro write <pid> <va> <hex...>\n");
        printf("  pro aob <pid> <aob> [mod:isim] | pro ssncache <pid>\n");
        printf("  pro install <pid> | pro install2 <pid> (threadsiz) | pro poll [tekrar [ms]] | pro watch [ms]\n");
        printf("  pro call <pid> <dll>!<fn> [rcx] [rdx] [r8] [r9] | pro remove\n");
        return 1;
    }
    const char* cmd = argv[1];

    if (!strcmp(cmd, "vm")) {
        if (!proBoot()) return 1;
        VGInfo info;
        if (vgGetInfo && vgGetInfo(&info) == 0) {
            printf("RAM: %llu MB | GPA bolge: %u | sdtb=0x%llX | ofset seti: %s\n",
                   (unsigned long long)(info.guestRamSize >> 20), info.gpaRangeCount,
                   (unsigned long long)info.systemDtb, info.offsetSetName);
        }
        printf("CANLI motor OK\n");
        return 0;
    }
    if (!strcmp(cmd, "ps")) {
        if (!proBoot()) return 1;
        if (!cmEnsureProcesses()) { printf("[HATA] tarama yok\n"); return 1; }
        for (int i = 0; i < g_nProcs; i++)
            printf("%7d %-16s dtb=0x%llX %s\n", g_procs[i].pid, g_procs[i].name,
                   (unsigned long long)g_procs[i].dtb, g_procs[i].active ? "" : "(cikmis)");
        printf("[%d surec]\n", g_nProcs);
        return 0;
    }
    if (!strcmp(cmd, "kinfo")) {
        if (!proBoot()) return 1;
        uint64_t sdtb = vgGetSystemDtb ? vgGetSystemDtb() : 0;
        if (!sdtb) { printf("[HATA] sdtb yok\n"); return 1; }
        VgKernelInfo ki; ZeroMemory(&ki, sizeof(ki));
        if (vgGetKernelInfo && vgGetKernelInfo(&ki) == 0)
            printf("sdtb=0x%llX ntBase=0x%llX (vgGetKernelInfo)\n",
                   (unsigned long long)sdtb, (unsigned long long)ki.ntBase);
        else if (cmInitKernel())
            printf("sdtb=0x%llX ntBase=0x%llX (cmInitKernel)\n",
                   (unsigned long long)sdtb, (unsigned long long)g_kinfo.ntBase);
        return 0;
    }
    if (!strcmp(cmd, "mods")) {
        if (argc < 3) { printf("pro mods <pid>\n"); return 1; }
        if (!proBoot()) return 1;
        if (!cmEnsureProcesses()) return 1;
        VgProcess* p = proFindPid(atoi(argv[2]));
        if (!p) { printf("[HATA] pid yok\n"); return 1; }
        CuModule mods[96]; int nMods = 0; char from[40] = ""; uint64_t peb = 0;
        if (!cuGetModules(g_procs, g_nProcs, p, mods, 96, &nMods, from, &peb)) return 1;
        printf("peb=0x%llX (%s)\n", (unsigned long long)peb, from);
        for (int i = 0; i < nMods; i++)
            printf("  0x%llX %8X  %s\n", (unsigned long long)mods[i].base,
                   mods[i].size, mods[i].name);
        printf("[%d modul]\n", nMods);
        return 0;
    }
    if (!strcmp(cmd, "pread")) {
        // fiziksel okuma (GPA) — KPROCESS/EPROCESS dogrulamalari icin
        if (argc < 3) { printf("pro pread <gpa-hex> [len]\n"); return 1; }
        if (!proBoot()) return 1;
        uint64_t gpa = _strtoui64(argv[2], NULL, 16);
        uint32_t len = argc > 3 ? (uint32_t)strtoul(argv[3], NULL, 0) : 64;
        if (len > 4096) len = 4096;
        uint8_t buf[4096];
        if (!rdP(gpa, buf, len)) { printf("[HATA] fiziksel okunamadi\n"); return 1; }
        for (uint32_t i = 0; i < len; i += 16) {
            printf("%012llX  ", (unsigned long long)(gpa + i));
            for (uint32_t j = 0; j < 16 && i + j < len; j++) printf("%02X ", buf[i+j]);
            printf("\n");
        }
        return 0;
    }
    if (!strcmp(cmd, "read")) {
        if (argc < 4) { printf("pro read <pid> <va> [len]\n"); return 1; }
        if (!proBoot()) return 1;
        if (!cmEnsureProcesses()) return 1;
        VgProcess* p = proFindPid(atoi(argv[2]));
        if (!p) { printf("[HATA] pid yok\n"); return 1; }
        uint64_t va = _strtoui64(argv[3], NULL, 16);
        uint32_t len = argc > 4 ? (uint32_t)strtoul(argv[4], NULL, 0) : 64;
        if (len > 4096) len = 4096;
        uint8_t buf[4096];
        if (!rdV(p->dtb, va, buf, len)) { printf("[HATA] okunamadi\n"); return 1; }
        for (uint32_t i = 0; i < len; i += 16) {
            printf("%012llX  ", (unsigned long long)(va + i));
            for (uint32_t j = 0; j < 16 && i + j < len; j++) printf("%02X ", buf[i+j]);
            printf("\n");
        }
        return 0;
    }
    if (!strcmp(cmd, "write")) {
        if (argc < 5) { printf("pro write <pid> <va> <hexbayt...>\n"); return 1; }
        if (!proBoot()) return 1;
        if (!cmEnsureProcesses()) return 1;
        VgProcess* p = proFindPid(atoi(argv[2]));
        if (!p) { printf("[HATA] pid yok\n"); return 1; }
        uint64_t va = _strtoui64(argv[3], NULL, 16);
        uint8_t buf[4096]; int n = 0;
        for (int i = 4; i < argc && n < 4096; i++) buf[n++] = (uint8_t)strtoul(argv[i], NULL, 16);
        if (!wrV(p->dtb, va, buf, n)) { printf("[HATA] yazilamadi\n"); return 1; }
        uint8_t chk[4096] = {0};
        bool ok = rdV(p->dtb, va, chk, n) && memcmp(chk, buf, n) == 0;
        printf("%s (%d bayt @ 0x%llX)\n", ok ? "[OK] yazildi+dogrulandi" : "[HATA] dogrulama dustu",
               n, (unsigned long long)va);
        return ok ? 0 : 1;
    }
    if (!strcmp(cmd, "aob")) {
        if (argc < 4) { printf("pro aob <pid> <aob> [mod:isim]\n"); return 1; }
        if (!proBoot()) return 1;
        if (!cmEnsureProcesses()) return 1;
        VgProcess* p = proFindPid(atoi(argv[2]));
        if (!p) { printf("[HATA] pid yok\n"); return 1; }
        const char* reg = argc > 4 ? argv[4] : "all";
        int rcS = uiScanFirst(p, SC_AOB, argv[3], reg);
        if (rcS != 0) { printf("[HATA] tarama rc=%d\n", rcS); return 1; }
        for (int i = 0; i < g_nHits; i++)
            printf("  0x%llX  %s\n", (unsigned long long)g_hits[i].addr, g_hits[i].val);
        printf("[%d isabet]\n", g_nHits);
        return 0;
    }
    if (!strcmp(cmd, "ssncache")) {
        if (argc < 3) { printf("pro ssncache <pid>\n"); return 1; }
        if (!proBoot()) return 1;
        if (!cmEnsureProcesses()) return 1;
        VgProcess* p = proFindPid(atoi(argv[2]));
        if (!p) { printf("[HATA] pid yok\n"); return 1; }
        CuModule mods[96]; int nMods = 0; char from[40] = ""; uint64_t peb = 0;
        if (!cuGetModules(g_procs, g_nProcs, p, mods, 96, &nMods, from, &peb)) return 1;
        int n = awBuildSsnMap(p->dtb, mods, nMods);
        printf("[pro] SSN haritasi: %d stub\n", n);
        for (int i = 0; i < n && i < 5; i++)
            printf("  ssn=0x%-4X stub=0x%llX %s\n", g_awSsn[i].ssn,
                   (unsigned long long)g_awSsn[i].stubVa, g_awSsn[i].name);
        if (n > 5) printf("  ... +%d\n", n - 5);
        return n > 0 ? 0 : 1;
    }
    if (!strcmp(cmd, "install")) {
        if (argc < 3) { printf("pro install <pid>\n"); return 1; }
        return proInstall(atoi(argv[2]));
    }
    if (!strcmp(cmd, "install2")) {
        if (argc < 3) { printf("pro install2 <pid | isim.exe>  (hedef thread gerekmez)\n"); return 1; }
        // v2.9.42: VM kurtarma (otomatik temiz-disk-boot) olduysa kurulum BASTAN
        // denenir (taze dunyada hedefin pid'i degismis olabilir → isimle aranir:
        // pid verildiyse ilk denemede ogrenilen isim, isim verildiyse o isim).
        int pid = atoi(argv[2]);
        const char* tname = (pid > 0) ? NULL : argv[2];
        int r = 1;
        // v2.9.57 (21:5x saha: deneme-2 cerceve kurumasindan oldu AMA kurtarma
        // YOKTU → deneme 3 HIC KOSMADI! Basarisizlik NE olursa olsun (kurtarma
        // gerekmeyen dunyada cerceve/EAT olgunlasir) yeniden dene — kurtarma
        // gerektiren turda zaten temiz dunya gelir).
        // v2.9.58 (03:0x saha: 4 deneme yetmedi — her deneme FARKLI rastgele
        // engel yaktı: askı asılması ×3, notepad listeye gelmedi, EPROCESS
        // taraması, taze-dünya çerçeve kuruması. Aynı-dünya denemeleri ucuz
        // (~4dk) → 8 denemeye çıkar; istatistik kazanır.
        // v2.9.62 (04:3x saha: ayni dunyada cerceve HAVUZU TUKENIYOR — saatlerdir
        // ayni sihost'a onlarca hijack: turlanan cerceveler olu, scan bos donuyor;
        // taze dunyada taze cerceveler geliyor). 2 bos ayni-dunya basarisizligi
        // sonrasi dunyayi ZORLA yenile (kurtarma = taze cerceve havuzu).
        int bosDeneme = 0;
        for (int t = 0; t < 8; t++) {
            g_awVmRecovered = false;
            r = proInstall2(pid, tname);
            if (r == 0) break;
            if (g_awVmRecovered) bosDeneme = 0;
            else if (++bosDeneme >= 2 && t + 1 < 8) {
                printf("[pro2] not: ayni dunyada %d basarisizlik — cerceve havuzu tukenmis olabilir → TAZE DUNYA (kurtarma)...\n", bosDeneme);
                awRecoverDeadVm("pro2");
            }
            if (t + 1 < 8) {
                if (g_awVmRecovered)
                    printf("[pro2] VM KURTARILDI (temiz disk boot) — kurulum bastan deniyor (%d/8)...\n", t + 2);
                else {
                    printf("[pro2] not: kurulum basarisiz (kurtarma GEREKMEZ) — ayni dunyada bastan deniyor (%d/8)...\n", t + 2);
                    Sleep(5000);
                }
            }
            pid = 0; tname = g_pro2LastName[0] ? g_pro2LastName : argv[2];
        }
        return r;
    }
    if (!strcmp(cmd, "launch")) {
        if (argc < 4) { printf("pro launch <yardimciPid> <komut>\n"); return 1; }
        return proLaunch(atoi(argv[2]), argv[3]);
    }
    if (!strcmp(cmd, "poll")) {
        int reps = argc > 2 ? atoi(argv[2]) : 1;
        int ms = argc > 3 ? atoi(argv[3]) : 1000;
        uint32_t pid = 0;
        if (!proStateLoad(&pid)) return 1;
        if (!proBoot()) return 1;         // CANLI — askı YOK
        if (!cmEnsureProcesses()) { printf("[HATA] surec taramasi yok (motor bootstrap)\n"); return 1; }
        for (int i = 0; i < reps; i++) {
            if (proPollOnce(reps > 1) < 0) return 1;
            if (i + 1 < reps) Sleep(ms);
        }
        return 0;
    }
    if (!strcmp(cmd, "watch")) {
        int ms = argc > 2 ? atoi(argv[2]) : 1000;
        uint32_t pid = 0;
        if (!proStateLoad(&pid)) return 1;
        if (!proBoot()) return 1;
        if (!cmEnsureProcesses()) { printf("[HATA] surec taramasi yok (motor bootstrap)\n"); return 1; }
        printf("[pro] watch: %s pid=%u (her %d ms, canli — Ctrl+C ile durur)\n",
               g_awName, g_awPid, ms);
        for (;;) {
            proPollOnce(true);
            fflush(stdout);
            Sleep(ms);
        }
        return 0;
    }
    if (!strcmp(cmd, "call")) {
        if (argc < 4) { printf("pro call <pid> <dll>!<fn> [rcx] [rdx] [r8] [r9]\n"); return 1; }
        return proCall(atoi(argv[2]), argv[3],
                       argc > 4 ? argv[4] : NULL, argc > 5 ? argv[5] : NULL,
                       argc > 6 ? argv[6] : NULL, argc > 7 ? argv[7] : NULL);
    }
    if (!strcmp(cmd, "remove")) return proRemove();

    printf("[HATA] bilinmeyen komut: %s (help icin komutsuz calistir)\n", cmd);
    return 1;
}
