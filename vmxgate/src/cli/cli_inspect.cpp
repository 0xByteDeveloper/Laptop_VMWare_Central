// ============================================================================
//  vmxgate — cli/cli_inspect.cpp   (v1.5)
//  Derin inceleme komutları:
//    psfull   — süreç listesi TÜM değerlerle (x2: EPROCESS alanları + PEB
//               yolu + komut satırı + thread sayısı + oturum + token...)
//    threads  — süreç thread'leri (ETHREAD taraması; TID, durum, başlangıç
//               adresi, TEB, öncelik)
//    handles  — handle tablosu v2 (kalibre edilmiş çözücü + tip adları)
//    pe       — modül PE çözümlemesi: sectionlar, EXPORTLAR
//               (python27.dll -> python27.Py_None), importlar
//    vads/free— süreç VA uzayı haritası: eşlenmiş bölgeler + SERBEST
//               boşluklar (sayfa tablosundan)
//    search   — jokerli desen/dize/değer araması
//    peek     — adresin ilk N baytı (varsayılan 5, x2.1)
// ============================================================================
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include "cli_api.hpp"

extern bool cliParseHex64(const wchar_t* s, uint64_t* out);   // main.cpp (kullanilmadi — main cozumler)

// ---------------------------------------------------------------------------
// ortak yardımcılar
// ---------------------------------------------------------------------------
static bool insPickProcess(const VgProcess* list, uint32_t count,
                           const wchar_t* sel, VgProcess* out)
{
    if (sel[0] == L'*') {
        char name[64]; uint32_t n = 0;
        for (const wchar_t* p = sel + 1; *p && n < 63; p++) name[n++] = (char)*p;
        name[n] = 0;
        for (uint32_t i = 0; i < count; i++)
            if (_stricmp(list[i].name, name) == 0) { *out = list[i]; return true; }
        for (uint32_t i = 0; i < count; i++)
            if (strstr(list[i].name, name)) { *out = list[i]; return true; }
        printf("[INS] HATA: '%s' sureci yok\n", name);
        return false;
    }
    uint32_t pid = (uint32_t)wcstoul(sel, NULL, 10);
    for (uint32_t i = 0; i < count; i++)
        if ((uint32_t)list[i].pid == pid) { *out = list[i]; return true; }
    printf("[INS] HATA: PID %u yok\n", pid);
    return false;
}

static int insEnsureProcesses(VgProcess* list, uint32_t* count)
{
    uint32_t n = 0;
    if (A.scanProcs(list, VG_MAX_PROCESSES, &n) != VG_OK) return 1;
    *count = n;
    return 0;
}

static bool insIsUserPtr(uint64_t v)
{ return v >= 0x10000 && v < 0x00007FFFFFFFFFFFull; }
static bool insIsKernPtr(uint64_t v)
{ return v >= 0xFFFF800000000000ull && v < 0xFFFFFFFFFFFFFFF0ull; }

static bool insRdV(uint64_t dtb, uint64_t va, void* buf, uint32_t len)
{ return A.readVirt(dtb, va, buf, len) == VG_OK; }
static bool insRdP(uint64_t gpa, void* buf, uint32_t len)
{ return A.readPhys(gpa, buf, len) == VG_OK; }

static void insHexdump(uint64_t base, const uint8_t* buf, uint32_t len)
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

// ---------------------------------------------------------------------------
// PEB okuma (yol + komut satırı)
// ---------------------------------------------------------------------------
static bool insFindPeb(const VgProcess* p, uint64_t* pebOut)
{
    for (uint32_t off = 0x20; off < 0x600; off += 8) {
        uint64_t peb = 0;
        if (!insRdP(p->eprocessPhys + off, &peb, 8)) continue;
        if (!insIsUserPtr(peb)) continue;
        uint64_t ldr = 0;
        if (!insRdV(p->dtb, peb + 0x18, &ldr, 8)) continue;
        if (!insIsUserPtr(ldr)) continue;
        *pebOut = peb;
        return true;
    }
    return false;
}

static bool insReadWStr(uint64_t dtb, uint64_t usAddr, wchar_t* out, size_t cap)
{
    // UNICODE_STRING { Len(2), Max(2), pad(4), Buf(8) }
    uint8_t us[16];
    if (!insRdV(dtb, usAddr, us, 16)) return false;
    uint16_t len; uint64_t buf;
    memcpy(&len, us, 2); memcpy(&buf, us + 8, 8);
    if (!len || len > 1024 || !insIsUserPtr(buf)) return false;
    uint32_t rl = len < (cap - 1) * 2 ? len : (uint32_t)((cap - 1) * 2);
    if (!insRdV(dtb, buf, out, rl)) return false;
    out[rl / 2] = 0;
    return true;
}

// ---------------------------------------------------------------------------
// psfull — tüm değerler
// ---------------------------------------------------------------------------
static const char* stateName(int32_t st)
{
    switch (st) {
        case 0: return "Init";
        case 1: return "Ready";
        case 2: return "Running";
        case 3: return "Standby";
        case 4: return "Terminated";
        case 5: return "Waiting";
        case 6: return "Transition";
        case 7: return "DeferredReady";
        default: return "?";
    }
}
static const char* waitReasonName(int32_t wr)
{
    static const char* names[] = {
        "Executive", "FreePage", "PageIn", "PoolAllocation", "DelayExecution",
        "Suspended", "UserRequest", "WrExecutive", "WrFreePage", "WrPageIn",
        "WrPoolAllocation", "WrDelayExecution", "WrSuspended", "WrUserRequest",
        "WrEventPair", "WrQueue", "WrLpcReceive", "WrLpcReply", "WrVirtualMemory",
        "WrPageOut", "WrRendezvous", "WrKeyedEvent", "WrTerminated", "WrProcessInSwap",
        "WrCpuRateControl", "WrCalloutStack", "WrKernel", "WrResource", "WrPushLock",
        "WrMutex", "WrQuantumEnd", "WrDispatchInt", "WrPreempted", "WrYieldExecution",
        "WrFastMutex", "WrGuardedMutex", "WrRundown", "WrAlertByThreadId" };
    if (wr >= 0 && wr < 38) return names[wr];
    return "?";
}

int cmdPsFull(const wchar_t* sel)
{
    VgProcess list[VG_MAX_PROCESSES]; uint32_t n = 0;
    if (insEnsureProcesses(list, &n)) return 1;

    VgProcess single;
    bool one = false;
    if (sel) {
        if (!insPickProcess(list, n, sel, &single)) return 1;
        one = true;
    }

    // thread sayıları (ETHREAD taraması)
    static VgThreadInfo threads[VG_MAX_THREADS]; uint32_t nThr = 0;
    bool haveThr = (A.scanThreads(threads, VG_MAX_THREADS, &nThr) == VG_OK);

    // alan oylamaları (oturum, token, createTime) — tüm süreçlerle oybirliği
    uint32_t bestSess = 0, bestSessVotes = 0, bestSessUser = 0;
    uint32_t bestTok = 0, bestTokVotes = 0;
    uint32_t bestCt = 0, bestCtVotes = 0;
    for (uint32_t off = 0x100; off <= 0x800; off += 8) {
        uint32_t sVotes = 0, sUser = 0, tVotes = 0, cVotes = 0;
        for (uint32_t i = 0; i < n; i++) {
            uint64_t v = 0;
            if (!insRdP(list[i].eprocessPhys + off, &v, 8)) continue;
            if (v <= 4) sVotes++;                       // oturum küçük tam sayı
            if (v == 1) sUser++;                        // kullanıcı oturumu (explorer vs.)
            if (insIsKernPtr(v & ~0xFull)) tVotes++;    // EX_FAST_REF token
            if (v > 0x01D0000000000000ull && v < 0x01F0000000000000ull) cVotes++;
        }
        // oturum: çoğunluk küçük tam sayı VE en az 3 süreç oturum-1'de
        if (sVotes > bestSessVotes && sUser >= 3) { bestSessVotes = sVotes; bestSess = off; bestSessUser = sUser; }
        if (tVotes > bestTokVotes) { bestTokVotes = tVotes; bestTok = off; }
        if (cVotes > bestCtVotes) { bestCtVotes = cVotes; bestCt = off; }
    }
    // eşikler: yarından az oy → ofset güvenilmez, gösterme
    if (bestSessVotes < n / 2) bestSess = 0;
    if (bestTokVotes < n / 2) bestTok = 0;
    if (bestCtVotes < n / 2) bestCt = 0;

    VGInfo info;
    A.getInfo(&info);

    printf("\n%-6s %-6s %-16s %-6s %-6s %-7s %-18s %-18s %s\n",
           "PID", "PPID", "AD", "OTURUM", "THRD", "AKTIF", "EPROCESS(VA)", "TOKEN(EX_FAST_REF)", "OLUSTURULMA(UTC)");
    printf("-----------------------------------------------------------------------------------------------");
    printf("----------------\n");

    uint32_t shown = 0;
    for (uint32_t i = 0; i < (one ? 1 : n); i++) {
        const VgProcess* p = one ? &single : &list[i];

        uint64_t eprocVa = p->linksVa - info.offsLinks;

        uint32_t thrCount = 0;
        if (haveThr)
            for (uint32_t t = 0; t < nThr; t++)
                if (threads[t].ownerEprocVa == eprocVa) thrCount++;

        uint64_t sess = 0, tok = 0, ct = 0;
        insRdP(p->eprocessPhys + bestSess, &sess, 8);
        insRdP(p->eprocessPhys + bestTok, &tok, 8);
        insRdP(p->eprocessPhys + bestCt, &ct, 8);

        // FILETIME -> insan okurur (UTC)
        char ctBuf[40] = "-";
        if (ct > 0x01D0000000000000ull && ct < 0x01F0000000000000ull) {
            ULARGE_INTEGER ul; ul.QuadPart = ct;
            FILETIME ft; ft.dwLowDateTime = ul.LowPart; ft.dwHighDateTime = ul.HighPart;
            SYSTEMTIME st;
            if (FileTimeToSystemTime(&ft, &st))
                _snprintf(ctBuf, sizeof(ctBuf), "%04u-%02u-%02u %02u:%02u:%02u",
                          st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
        }

        printf("%-6d %-6d %-16s %-6llu %-6u %-7s 0x%016llX 0x%016llX %s\n",
               p->pid, p->ppid, p->name,
               (unsigned long long)sess, thrCount,
               p->active ? "evet" : "hayir",
               (unsigned long long)eprocVa,
               (unsigned long long)(tok & ~0xFull), ctBuf);
        shown++;

        // tekil mod: derin döküm
        if (one) {
            uint64_t peb = 0;
            printf("\n--- DERIN DOKUM (%s, PID %d) ---\n", p->name, p->pid);
            printf(" EPROCESS GPA      : 0x%016llX\n", (unsigned long long)p->eprocessPhys);
            printf(" EPROCESS VA       : 0x%016llX\n", (unsigned long long)eprocVa);
            printf(" DTB (CR3)         : 0x%016llX\n", (unsigned long long)p->dtb);
            printf(" ActiveProcessLinks: 0x%016llX\n", (unsigned long long)p->linksVa);
            if (insFindPeb(p, &peb)) {
                printf(" PEB               : 0x%016llX\n", (unsigned long long)peb);
                uint64_t pp = 0;
                if (insRdV(p->dtb, peb + 0x20, &pp, 8) && insIsUserPtr(pp)) {
                    wchar_t img[512] = L"", cmdl[1024] = L"";
                    if (insReadWStr(p->dtb, pp + 0x60, img, 512))
                        printf(" ImagePath         : %ls\n", img);
                    if (insReadWStr(p->dtb, pp + 0x70, cmdl, 1024))
                        printf(" CommandLine       : %ls\n", cmdl);
                }
            } else {
                printf(" PEB               : (cozulemedi — pagefile'da olabilir)\n");
            }
            printf(" Token (EX_FAST_REF): 0x%016llX\n", (unsigned long long)(tok & ~0xFull));
            printf(" Oturum            : %llu\n", (unsigned long long)sess);
            printf(" Olusturma (FILETIME): 0x%016llX (%s)\n", (unsigned long long)ct, ctBuf);
            printf(" Thread sayisi     : %u%s\n", thrCount,
                   haveThr ? "" : " (tarama basarisiz)");
            printf(" pslist aktif mi   : %s\n", p->active ? "EVET" : "hayir (psscan)");
        }
    }
    printf("\n %u surec listelendi. Alan ofsetleri canli oylamayla cozuldu"
           " (oturum=+0x%X token=+0x%X createTime=+0x%X)\n",
           shown, bestSess, bestTok, bestCt);
    return 0;
}

// ---------------------------------------------------------------------------
// threads — süreç thread'leri
// ---------------------------------------------------------------------------
int cmdThreads(const wchar_t* sel)
{
    VgProcess list[VG_MAX_PROCESSES]; uint32_t n = 0;
    if (insEnsureProcesses(list, &n)) return 1;
    VgProcess p;
    if (!insPickProcess(list, n, sel, &p)) return 1;

    static VgThreadInfo threads[VG_MAX_THREADS]; uint32_t nThr = 0;
    if (A.scanThreads(threads, VG_MAX_THREADS, &nThr) != VG_OK) {
        printf("[THR] thread taramasi basarisiz\n");
        return 1;
    }
    VGInfo info;
    uint64_t eprocVa = 0;
    if (A.getInfo(&info) == VG_OK) eprocVa = p.linksVa - info.offsLinks;

    printf("\n%s (PID %d) thread'leri — EPROCESS VA 0x%llX:\n", p.name, p.pid,
           (unsigned long long)eprocVa);
    printf("  %-8s %-11s %-13s %-18s %-18s %-18s %-4s %s\n",
           "TID", "DURUM", "BEKLEME", "StartAddress", "Win32Start", "TEB", "PRI", "KTHREAD(GPA)");
    printf("  -------------------------------------------------------------------------------------------------");
    printf("----------------\n");
    uint32_t shown = 0;
    for (uint32_t i = 0; i < nThr; i++) {
        if (threads[i].ownerEprocVa != eprocVa) continue;
        printf("  %-8d %-11s %-13s 0x%016llX 0x%016llX 0x%016llX %-4u 0x%llX\n",
               threads[i].tid, stateName(threads[i].state),
               waitReasonName(threads[i].waitReason),
               (unsigned long long)threads[i].startAddress,
               (unsigned long long)threads[i].win32StartAddress,
               (unsigned long long)threads[i].teb, threads[i].priority,
               (unsigned long long)threads[i].kthreadPhys);
        shown++;
    }
    printf("\n  %u thread (ETHREAD fiziksel taramasi + alan oylamasiyla cozumlendi)\n", shown);
    return 0;
}

// ---------------------------------------------------------------------------
// handles — v2
// ---------------------------------------------------------------------------
int cmdHandles2(const wchar_t* sel, uint32_t rawMode)
{
    VgProcess list[VG_MAX_PROCESSES]; uint32_t n = 0;
    if (insEnsureProcesses(list, &n)) return 1;
    VgProcess p;
    if (!insPickProcess(list, n, sel, &p)) return 1;

    // kernel bilgisi varsa tip adları zenginleşir (yoksa da çalışır)
    VgKernelInfo ki;
    bool haveKernel = (A.getKernelInfo(&ki) == VG_OK);
    if (!haveKernel) haveKernel = (A.initKernel(&ki) == VG_OK);

    static VgHandleInfo hs[VG_MAX_HANDLES]; uint32_t cnt = 0;
    printf("[HND] %s (PID %d) handle tablosu v2 cozumleniyor...\n", p.name, p.pid);
    if (A.dumpHandles2(&p, hs, VG_MAX_HANDLES, &cnt, rawMode) != VG_OK) {
        printf("[HND] cozumleme basarisiz\n");
        return 1;
    }

    // tip özetleri
    printf("\n  %-10s %-18s %-10s %-10s %-10s %s\n",
           "HANDLE", "NESNE (VA)", "ERISIM", "PTRCNT", "HDLCNT", "TIP");
    printf("  --------------------------------------------------------------------------\n");
    uint32_t shown = 0;
    for (uint32_t i = 0; i < cnt && shown < 400; i++) {
        printf("  0x%04llX     0x%016llX 0x%08X %-10u %-10u %s%s\n",
               (unsigned long long)hs[i].handle,
               (unsigned long long)hs[i].object,
               hs[i].grantedAccess,
               hs[i].pointerCount, hs[i].hdrHandleCount,
               hs[i].typeName[0] ? hs[i].typeName : (rawMode ? "-" : "?"),
               rawMode ? "" : "");
        shown++;
    }
    printf("\n  %u handle (ilk %u gosterildi) — kalibre edilmis cozucu v2%s\n",
           cnt, shown,
           haveKernel ? " + ObTypeIndexTable tip adlari" : "");
    return 0;
}

// ---------------------------------------------------------------------------
// pe — modül section/export/import çözümlemesi
// ---------------------------------------------------------------------------
struct InsModule { char name[64]; uint64_t base; uint32_t size; };

static bool insGetModules(const VgProcess* list, uint32_t n, const VgProcess* target,
                          InsModule* mods, int maxMods, int* nMods)
{
    // hedefin PEB'i pagefile'daysa başka süreçten çöz (sistem DLL'leri ortak)
    const VgProcess* tryList[8]; uint32_t nTry = 0;
    tryList[nTry++] = target;
    static const char* prefs[] = { "vmtoolsd.exe", "csrss.exe", "dwm.exe", "explorer.exe", NULL };
    for (int pr = 0; prefs[pr] && nTry < 8; pr++)
        for (uint32_t i = 0; i < n && nTry < 8; i++)
            if (_stricmp(list[i].name, prefs[pr]) == 0) { tryList[nTry++] = &list[i]; break; }

    for (uint32_t t = 0; t < nTry; t++) {
        const VgProcess* src = tryList[t];
        uint64_t peb = 0;
        if (!insFindPeb(src, &peb)) continue;
        uint64_t ldr = 0;
        if (!insRdV(src->dtb, peb + 0x18, &ldr, 8)) continue;
        uint64_t cur = 0, head = ldr + 0x10;
        if (!insRdV(src->dtb, head, &cur, 8)) continue;
        int nm = 0;
        for (int k = 0; k < 200 && insIsUserPtr(cur) && cur != head && nm < maxMods; k++) {
            uint64_t dllBase = 0, bbuf = 0; uint32_t sizeOfImage = 0; uint16_t blen = 0;
            if (!insRdV(src->dtb, cur + 0x30, &dllBase, 8)) break;
            if (!insRdV(src->dtb, cur + 0x40, &sizeOfImage, 4)) break;
            if (!insRdV(src->dtb, cur + 0x58, &blen, 2)) break;
            if (!insRdV(src->dtb, cur + 0x60, &bbuf, 8)) break;
            uint16_t mz = 0;
            if (insIsUserPtr(dllBase) && insRdV(target->dtb, dllBase, &mz, 2) && mz == 0x5A4D) {
                InsModule& m = mods[nm];
                ZeroMemory(&m, sizeof(m));
                m.base = dllBase; m.size = sizeOfImage;
                if (blen && blen < 120 && insIsUserPtr(bbuf)) {
                    wchar_t w[64] = {0};
                    uint32_t rl = blen < 120 ? blen : 120;
                    if (insRdV(src->dtb, bbuf, w, rl)) {
                        w[rl / 2] = 0;
                        for (int q = 0; q < 63 && w[q]; q++)
                            m.name[q] = (w[q] < 0x80) ? (char)w[q] : '?';
                    }
                }
                nm++;
            }
            uint64_t next = 0;
            if (!insRdV(src->dtb, cur, &next, 8) || next == cur) break;
            cur = next;
        }
        if (nm >= 3) { *nMods = nm; return true; }
    }
    return false;
}

int cmdPe(const wchar_t* sel, const wchar_t* modName,
          int showSections, int showExports, int showImports,
          const wchar_t* expFilter)
{
    VgProcess list[VG_MAX_PROCESSES]; uint32_t n = 0;
    if (insEnsureProcesses(list, &n)) return 1;
    VgProcess p;
    if (!insPickProcess(list, n, sel, &p)) return 1;

    static InsModule mods[256]; int nMods = 0;
    if (!insGetModules(list, n, &p, mods, 256, &nMods)) {
        printf("[PE] modul listesi cozulemedi\n");
        return 1;
    }

    char want[64]; uint32_t wn = 0;
    for (const wchar_t* q = modName; *q && wn < 63; q++) want[wn++] = (char)*q;
    want[wn] = 0;

    InsModule* m = NULL;
    for (int i = 0; i < nMods; i++)
        if (_stricmp(mods[i].name, want) == 0) { m = &mods[i]; break; }
    if (!m) {
        printf("[PE] modul bulunamadi: %s (once 'mods' ile listele)\n", want);
        return 1;
    }
    uint64_t base = m->base, dtb = p.dtb;
    printf("\n%s (PID %d) — modul %s  base=0x%llX end=0x%llX size=0x%X\n",
           p.name, p.pid, m->name, (unsigned long long)base,
           (unsigned long long)(base + m->size), m->size);

    int32_t e = 0;
    uint16_t mz = 0;
    if (!insRdV(dtb, base, &mz, 2) || mz != 0x5A4D) { printf("[PE] MZ yok\n"); return 1; }
    if (!insRdV(dtb, base + 0x3C, &e, 4) || e <= 0 || e > 0x400) { printf("[PE] e_lfanew bozuk\n"); return 1; }
    uint32_t sig = 0;
    if (!insRdV(dtb, base + e, &sig, 4) || sig != 0x4550) { printf("[PE] PE imzasi yok\n"); return 1; }
    uint16_t nSec = 0, szOpt = 0, machine = 0;
    insRdV(dtb, base + e + 4, &machine, 2);
    insRdV(dtb, base + e + 6, &nSec, 2);
    insRdV(dtb, base + e + 0x14, &szOpt, 2);
    printf(" machine=0x%04X (%s)  bolum=%u  optHeader=%u bayt\n",
           machine, machine == 0x8664 ? "x64" : "?", nSec, szOpt);

    // ---- sections
    if (showSections) {
        printf("\n SECTIONS:\n");
        printf("  %-9s %-10s %-10s %-10s %-10s %s\n",
               "AD", "VA", "VSIZe", "RAW", "RAWSIZe", "OZELLIK");
        printf("  ------------------------------------------------------------\n");
        uint64_t secTab = base + e + 0x18 + szOpt;
        for (uint16_t s = 0; s < nSec && s < 16; s++) {
            uint8_t sec[40];
            if (!insRdV(dtb, secTab + 40ull * s, sec, 40)) break;
            uint32_t vsize, vaddr, rawsz, rawptr, chars;
            memcpy(&vsize, sec + 8, 4);
            memcpy(&vaddr, sec + 12, 4);
            memcpy(&rawsz, sec + 16, 4);
            memcpy(&rawptr, sec + 20, 4);
            memcpy(&chars, sec + 36, 4);
            char nm[9]; memcpy(nm, sec, 8); nm[8] = 0;
            printf("  %-9s 0x%08X 0x%08X 0x%08X 0x%08X %s%s%s%s%s\n",
                   nm, vaddr, vsize, rawptr, rawsz,
                   (chars & 0x20000000) ? "X" : "-",
                   (chars & 0x40000000) ? "R" : "-",
                   (chars & 0x80000000) ? "W" : "-",
                   (chars & 0x00000020) ? "CODE" : "",
                   (chars & 0x00000040) ? "DATA" : "");
        }
    }

    // ---- exports (modul.Adi!Export — python27.dll!Py_None gibi)
    if (showExports) {
        uint64_t dataDir = base + e + 0x18 + 0x70;
        uint32_t expRva = 0, expSize = 0;
        insRdV(dtb, dataDir, &expRva, 4);
        insRdV(dtb, dataDir + 4, &expSize, 4);
        if (!expRva) {
            printf("\n EXPORTS: yok\n");
        } else {
            uint64_t exp = base + expRva;
            uint32_t nNames = 0, aFuncs = 0, aNames = 0, aOrds = 0;
            insRdV(dtb, exp + 0x18, &nNames, 4);
            insRdV(dtb, exp + 0x1C, &aFuncs, 4);
            insRdV(dtb, exp + 0x20, &aNames, 4);
            insRdV(dtb, exp + 0x24, &aOrds, 4);
            printf("\n EXPORTS (%u ad):\n", nNames);
            printf("  %-40s %-12s %s\n", "MODUL!ADI", "RVA", "VA");
            printf("  ------------------------------------------------------------\n");
            char filt[80]; uint32_t fl = 0;
            if (expFilter) for (const wchar_t* q = expFilter; *q && fl < 79; q++) filt[fl++] = (char)*q;
            filt[fl] = 0;
            uint32_t listed = 0;
            for (uint32_t i = 0; i < nNames && listed < 500; i++) {
                uint32_t nameRva = 0;
                if (!insRdV(dtb, base + aNames + 4ull * i, &nameRva, 4)) break;
                char nm[128] = {0};
                if (!insRdV(dtb, base + nameRva, nm, 100)) continue;
                nm[99] = 0;
                if (fl && !strstr(nm, filt)) continue;
                uint16_t ord = 0;
                uint32_t funcRva = 0;
                if (insRdV(dtb, base + aOrds + 2ull * i, &ord, 2))
                    insRdV(dtb, base + aFuncs + 4ull * ord, &funcRva, 4);
                printf("  %s!%-36s 0x%08X   0x%016llX\n",
                       m->name, nm, funcRva, (unsigned long long)(base + funcRva));
                listed++;
            }
            if (fl) printf("  (filtre: '%s' — %u ad)\n", filt, listed);
        }
    }

    // ---- imports
    if (showImports) {
        uint64_t dataDir = base + e + 0x18 + 0x70;
        uint32_t impRva = 0, impSize = 0;
        insRdV(dtb, dataDir + 0x08, &impRva, 4);
        insRdV(dtb, dataDir + 0x0C, &impSize, 4);
        if (!impRva) {
            printf("\n IMPORTS: yok\n");
        } else {
            printf("\n IMPORTS:\n");
            for (uint32_t d = 0; d < 256; d++) {
                uint32_t oft = 0, ts = 0, fc = 0, nameRva = 0, ft = 0;
                uint64_t desc = base + impRva + 20ull * d;
                if (!insRdV(dtb, desc, &oft, 4)) break;
                insRdV(dtb, desc + 4, &ts, 4);
                insRdV(dtb, desc + 8, &fc, 4);
                if (!insRdV(dtb, desc + 12, &nameRva, 4)) break;
                insRdV(dtb, desc + 16, &ft, 4);
                if (!oft && !nameRva) break;
                char dll[128] = {0};
                insRdV(dtb, base + nameRva, dll, 100);
                printf("  %s:\n", dll);
                uint64_t thunk = oft ? base + oft : base + ft;
                for (uint32_t k = 0; k < 4096; k++) {
                    uint64_t t = 0;
                    if (!insRdV(dtb, thunk + 8ull * k, &t, 8) || t == 0) break;
                    if (t & (1ull << 63)) {
                        printf("    ordinal #%llu\n", (unsigned long long)(t & 0xFFFF));
                    } else {
                        char fn[128] = {0};
                        if (insRdV(dtb, base + (uint32_t)t + 2, fn, 100))
                            printf("    %s\n", fn);
                    }
                }
            }
        }
    }
    return 0;
}

// ---------------------------------------------------------------------------
// vads / free — bölge haritası
// ---------------------------------------------------------------------------
int cmdVads(const wchar_t* sel, int onlyFree)
{
    VgProcess list[VG_MAX_PROCESSES]; uint32_t n = 0;
    if (insEnsureProcesses(list, &n)) return 1;
    VgProcess p;
    if (!insPickProcess(list, n, sel, &p)) return 1;

    static VgRegionInfo regs[VG_MAX_REGIONS]; uint32_t nR = 0;
    printf("[VAD] %s (PID %d) VA uzayi sayfa tablolarindan haritalaniyor...\n",
           p.name, p.pid);
    if (A.enumRegions(p.dtb, regs, VG_MAX_REGIONS, &nR) != VG_OK) {
        printf("[VAD] haritalama basarisiz\n");
        return 1;
    }

    static const char* kindName[] = { "FREE", "COMMIT", "STANDBY", "LARGE" };
    printf("\n%s (PID %d) VA uzayi:\n", p.name, p.pid);
    printf("  %-18s %-18s %-14s %-10s %s\n",
           "BASLANGIC", "BITIS", "BOYUT", "SAYFA", "TUR");
    printf("  ---------------------------------------------------------------------\n");
    uint64_t totMapped = 0, totFree = 0, totStandby = 0;
    uint32_t shown = 0;
    for (uint32_t i = 0; i < nR; i++) {
        uint64_t sz = regs[i].vaEnd - regs[i].vaStart;
        if (regs[i].kind == VG_REGION_COMMIT) totMapped += sz;
        else if (regs[i].kind == VG_REGION_STANDBY) totStandby += sz;
        else if (regs[i].kind == VG_REGION_LARGE) totMapped += sz;
        else totFree += sz;

        // FREE gösterimi: yalnız >= 64K boşluklar (onlyFree modunda hepsi)
        if (regs[i].kind == VG_REGION_FREE && !onlyFree && sz < 0x10000) continue;
        if (!onlyFree && regs[i].kind != VG_REGION_FREE && shown > 800) continue;

        printf("  0x%016llX 0x%016llX %-14llu %-10u %s\n",
               (unsigned long long)regs[i].vaStart,
               (unsigned long long)regs[i].vaEnd,
               (unsigned long long)sz, regs[i].pageCount,
               kindName[regs[i].kind & 3]);
        shown++;
    }
    printf("  ---------------------------------------------------------------------\n");
    printf("  TOPLAM: eslenmis=%.1f MB, standby=%.1f MB, SERBEST=%.1f MB"
           " (kullanici yarisi, sayfa tablosundan)\n",
           totMapped / 1048576.0, totStandby / 1048576.0, totFree / 1048576.0);
    if (onlyFree)
        printf("  (yalniz SERBEST bolgeler; hepsi tahsis edilebilir bos alandir)\n");
    return 0;
}

// ---------------------------------------------------------------------------
// search — jokerli desen + dize + değer arama
// ---------------------------------------------------------------------------
int cmdSearch(const wchar_t* sel, const wchar_t* pattern, const wchar_t* strPat,
              const wchar_t* valPat, uint32_t maxResults)
{
    VgProcess list[VG_MAX_PROCESSES]; uint32_t n = 0;
    if (insEnsureProcesses(list, &n)) return 1;
    VgProcess p;
    if (!insPickProcess(list, n, sel, &p)) return 1;

    uint8_t pat[64]; uint8_t mask[64]; uint32_t plen = 0;
    if (strPat) {
        for (const wchar_t* q = strPat; *q && plen < 60; q++) {
            pat[plen] = (uint8_t)*q; mask[plen] = 1; plen++;
        }
        printf("[SCH] dize aramasi: \"%ls\" (%u bayt)\n", strPat, plen);
    } else if (valPat) {
        // --u32=1234 / --u64=0x... / --f32=3.14 biçimi ana kelimede gelir
        wchar_t tmp[80]; wcsncpy_s(tmp, 80, valPat, _TRUNCATE);
        wchar_t* eq = wcschr(tmp, L'=');
        if (!eq) { printf("[SCH] deger bicimi: u32=..|u64=..|i32=..|i64=..\n"); return 1; }
        *eq = 0;
        wchar_t* endp = NULL;
        if (wcscmp(tmp, L"u32") == 0) {
            uint32_t v = (uint32_t)wcstoul(eq + 1, &endp, 0);
            memcpy(pat, &v, 4); plen = 4;
        } else if (wcscmp(tmp, L"i32") == 0) {
            int32_t v = (int32_t)wcstol(eq + 1, &endp, 0);
            memcpy(pat, &v, 4); plen = 4;
        } else if (wcscmp(tmp, L"u64") == 0 || wcscmp(tmp, L"i64") == 0) {
            uint64_t v = _wcstoui64(eq + 1, &endp, 0);
            memcpy(pat, &v, 8); plen = 8;
        } else {
            printf("[SCH] bilinmeyen tip: %ls\n", tmp); return 1;
        }
        for (uint32_t i = 0; i < plen; i++) mask[i] = 1;
        printf("[SCH] deger aramasi: %ls (%u bayt)\n", valPat, plen);
    } else {
        // hex desen: "48 8B ?? 00" — ?? joker
        const wchar_t* q = pattern;
        while (*q && plen < 60) {
            while (*q == L' ' || *q == L',') q++;
            if (!*q) break;
            if (q[0] == L'?' && (q[1] == L'?' || q[1] == L' ' || !q[1])) {
                pat[plen] = 0; mask[plen] = 0; plen++; q += 2;
            } else {
                int hi = -1, lo = -1;
                wchar_t c = *q;
                if (c >= L'0' && c <= L'9') hi = c - L'0';
                else if (c >= L'a' && c <= L'f') hi = c - L'a' + 10;
                else if (c >= L'A' && c <= L'F') hi = c - L'A' + 10;
                q++;
                if (*q && *q != L' ' && *q != L',') {
                    c = *q++;
                    if (c >= L'0' && c <= L'9') lo = c - L'0';
                    else if (c >= L'a' && c <= L'f') lo = c - L'a' + 10;
                    else if (c >= L'A' && c <= L'F') lo = c - L'A' + 10;
                } else lo = 0;
                if (hi < 0 || lo < 0) { printf("[SCH] hex bicim hatasi\n"); return 1; }
                pat[plen] = (uint8_t)((hi << 4) | lo); mask[plen] = 1; plen++;
            }
        }
        printf("[SCH] desen aramasi: %ls (%u bayt)\n", pattern, plen);
    }
    if (!plen) { printf("[SCH] desen bos\n"); return 1; }

    static uint64_t results[4096]; uint32_t found = 0;
    if (A.searchVirtEx(p.dtb, pat, mask, plen, maxResults < 4096 ? maxResults : 4096,
                       results, &found, 0) != VG_OK) {
        printf("[SCH] arama basarisiz\n");
        return 1;
    }
    printf("\n");
    for (uint32_t i = 0; i < found; i++) {
        uint8_t ctx[16] = {0};
        insRdV(p.dtb, results[i], ctx, 12);
        printf("  [%u] VA 0x%016llX  ctx: %02X %02X %02X %02X %02X ...\n", i,
               (unsigned long long)results[i],
               ctx[0], ctx[1], ctx[2], ctx[3], ctx[4]);
    }
    printf("\n  %u eslesme (%s)\n", found,
           found == maxResults ? "sonuc sinirina ulasildi" : "tarama tamam");
    return 0;
}

// ---------------------------------------------------------------------------
// peek — adresin ilk N baytı (varsayılan 5)
// ---------------------------------------------------------------------------
int cmdPeek(const wchar_t* sel, uint64_t va, uint32_t len)
{
    VgProcess list[VG_MAX_PROCESSES]; uint32_t n = 0;
    if (insEnsureProcesses(list, &n)) return 1;
    VgProcess p;
    if (!insPickProcess(list, n, sel, &p)) return 1;

    uint8_t buf[256];
    if (len > 256) len = 256;
    if (A.readVirt(p.dtb, va, buf, len) != VG_OK) {
        printf("[PK] okuma basarisiz (sayfa ekli degil / transition disi?)\n");
        return 1;
    }
    printf("\n%s (PID %d) @ 0x%llX ilk %u bayt:\n", p.name, p.pid,
           (unsigned long long)va, len);
    insHexdump(va, buf, len);
    printf("  heks: ");
    for (uint32_t i = 0; i < len && i < 16; i++) printf("%02X", buf[i]);
    printf("\n");
    if (buf[0] == 'M' && buf[1] == 'Z') printf("  => MZ (PE imaj baslangici!)\n");
    return 0;
}
