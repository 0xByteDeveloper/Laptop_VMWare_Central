// ============================================================================
//  vmxgate — cli/calluser.cpp
//  YÜRÜTME DÜZLEMİ (deneysel): konuğa HİÇBİR şey kurmadan, host tarafından
//  bir konuk sürecinin kullanıcı modunda (ring-3) fonksiyon çağrısı tetikler.
//  "Thread açmadan fonksiyon çağırma" sorusunun agentless yanıtı.
//
//  Yöntem — trap-frame hijack (VMI execution plane):
//    1) EPROCESS'ten PEB -> Ldr ile hedefin modül listesi çözülür
//       (PEB ofseti aday+doğrulamayla kalibre edilir)
//    2) Hedef DLL'in export tablosundan fonksiyonun VA'sı çözülür
//    3) Konuk RAM'i KTRAP_FRAME imzasıyla taranır:
//         [userRIP][CS=0x33][EFLAGS][userRSP][SS=0x2B]
//       RSP'si hedefin DTB'si altında çevrilen çerçeveler = hedefin
//       syscall'a inip bekleyen thread'leri. RIP-2'de "0F 05" (syscall)
//       doğrulaması: kesin bir stub içinde, çağrı sınırında park etmiş.
//    4) Exec bölüm sonu sıfır-dolgu boşluğuna (code cave) shellcode yazılır
//    5) Askılı VM'de çerçevenin RIP/RSP'si shellcode'a yönlendirilir
//    6) Resume: thread user mode'a dönerken shellcode çalışır, hedef
//       fonksiyon çağrılır, dönüşte thread orijinal akışına kaldığı yerden
//       KALDIĞI YERDEN devam eder (yığın dibine değil).
//
//  UYANDIRMA (v1.4 belgesi — en çok gözden kaçan adım):
//    Yamalı thread syscall'da PARK halindeyse (ör. konsol uygulamasının
//    ana thread'i fgets -> ntdll!NtReadFile'da girdi bekliyorsa), yama
//    ancak thread UYANINCA çalışır. Sadece resume etmek yetmez:
//      a) hedef pencereyi konukta odakla (konsol BAŞLIK ÇUBUĞU'na tıkla —
//         gövdeye tıklamak QuickEdit seçim modunu tetikler),
//      b) VMware'de girdiyi konuğa ver (Ctrl+G),
//      c) TEK ENTER gönder (fgets için zararsız boş satır),
//      d) RAM'den sonucu doğrula (hedef global'ler değişti mi?),
//      e) DEĞİŞMEDİYSE TEKRAR ENTER SPAMLAMA — calluser --probe
//         --checkslot <ripSlot GPA> ile yamanın tüketilip tüketilmediğini
//         kontrol et: slotta mağara adresi duruyorsa ENTER konsola
//         ulaşmamıştır (odak kırılmıştır); koordinatları YENİDEN çöz.
//    Kendi kendine tamamlanan syscall'lerde (NtWriteFile, kısa Sleep,
//    MsgWait timeout) resume yeterlidir — harici girdi gerekmez.
//    Yordamın tamamı: sandbox_scripts/move_v2.py
//
//  Gereksinim: VM askıya alınmış (suspend) olmalı — SystemTime donukluğu
//  otomatik denetlenir.
// ============================================================================
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "cli_api.hpp"

// ---------------------------------------------------------------------------
// küçük sarmalayıcılar
// ---------------------------------------------------------------------------
static bool rdV(uint64_t dtb, uint64_t va, void* buf, uint32_t len)
{ return A.readVirt(dtb, va, buf, len) == VG_OK; }
static bool wrV(uint64_t dtb, uint64_t va, const void* buf, uint32_t len)
{ return A.writeVirt(dtb, va, buf, len) == VG_OK; }
static bool rdP(uint64_t gpa, void* buf, uint32_t len)
{ return A.readPhys(gpa, buf, len) == VG_OK; }
static bool wrP(uint64_t gpa, const void* buf, uint32_t len)
{ return A.writePhys(gpa, buf, len) == VG_OK; }
static bool v2pOK(uint64_t dtb, uint64_t va)
{ uint64_t g; return A.virt2phys(dtb, va, &g) == VG_OK; }

static bool isUserPtr(uint64_t v)
{ return v >= 0x10000 && v < 0x00007FFFFFFFFFFFull; }

static void cuHexdump(uint64_t base, const uint8_t* buf, uint32_t len)
{
    for (uint32_t i = 0; i < len; i += 16) {
        printf("    %016llX  ", (unsigned long long)(base + i));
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
// süreç yardımcıları (main.cpp'tekilerin sade kopyaları)
// ---------------------------------------------------------------------------
static bool cuPickProcess(const VgProcess* list, uint32_t count, const wchar_t* sel, VgProcess* out)
{
    if (sel[0] == L'*') {
        char name[64]; uint32_t n = 0;
        for (const wchar_t* p = sel + 1; *p && n < 63; p++) name[n++] = (char)*p;
        name[n] = 0;
        for (uint32_t i = 0; i < count; i++)
            if (_stricmp(list[i].name, name) == 0) { *out = list[i]; return true; }
        for (uint32_t i = 0; i < count; i++)
            if (strstr(list[i].name, name)) { *out = list[i]; return true; }
        printf("[CU] HATA: '%s' adli surec bulunamadi\n", name);
        return false;
    }
    uint32_t pid = (uint32_t)wcstoul(sel, NULL, 10);
    for (uint32_t i = 0; i < count; i++)
        if ((uint32_t)list[i].pid == pid) { *out = list[i]; return true; }
    printf("[CU] HATA: PID %u konukta bulunamadi\n", pid);
    return false;
}

static int cuEnsureProcesses(VgProcess* list, uint32_t* count)
{
    uint32_t n = 0;
    int32_t rc = A.scanProcs(list, VG_MAX_PROCESSES, &n);
    if (rc != VG_OK) { printf("[CU] HATA: surec taramasi basarisiz (kod %d)\n", rc); return 1; }
    *count = n;
    return 0;
}

// ---------------------------------------------------------------------------
// PEB -> Ldr -> modül listesi (PEB ofseti kalibrasyonlu)
// ---------------------------------------------------------------------------
struct CuModule { char name[40]; uint64_t base; uint32_t size; };

static bool cuFindPebAndModules(uint64_t eprocGpa, uint64_t dtb,
                                CuModule* mods, int maxMods, int* nMods,
                                uint64_t* pebOut, uint32_t* pebOffOut)
{
    // PEB ofseti DERLEMELER ARASI değişir — tahmin yerine KEŞİF:
    // EPROCESS'in 0x20..0x600 aralığındaki her qword adayıdır; kullanıcı
    // işaretçisi olan her değeri PEB olarak dene, PEB->Ldr->InLoadOrder
    // yürüyüşü (>=3 geçerli MZ modülü) doğrular. Yanlış aday güvenle elenir.
    for (uint32_t off = 0x20; off < 0x600; off += 8) {
        uint64_t peb = 0;
        if (!rdP(eprocGpa + off, &peb, 8)) continue;
        if (!isUserPtr(peb)) continue;

        uint64_t ldr = 0;
        if (!rdV(dtb, peb + 0x18, &ldr, 8)) continue;      // sayfa RAM'de değilse atla
        if (!isUserPtr(ldr)) continue;

        uint64_t head = ldr + 0x10;                 // &InLoadOrderModuleList
        uint64_t cur = 0;
        if (!rdV(dtb, head, &cur, 8)) continue;

        CuModule tmp[96]; int n = 0, valid = 0;
        for (int k = 0; k < 96 && isUserPtr(cur) && cur != head; k++) {
            uint64_t dllBase = 0; uint32_t sizeOfImage = 0;
            uint16_t blen = 0; uint64_t bbuf = 0;
            if (!rdV(dtb, cur + 0x30, &dllBase, 8)) break;    // DllBase
            if (!rdV(dtb, cur + 0x40, &sizeOfImage, 4)) break;// SizeOfImage
            if (!rdV(dtb, cur + 0x58, &blen, 2)) break;       // BaseDllName.Length
            if (!rdV(dtb, cur + 0x60, &bbuf, 8)) break;       // BaseDllName.Buffer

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
            if (!rdV(dtb, cur, &next, 8)) break;              // Flink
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
    return false;
}

// ---------------------------------------------------------------------------
// Modül listesi çözümü — TIER 2: hedefin PEB'i konuk pagefile'a taşınmışsa
// (2 GB konukta olur) başka bir sürecin PEB'ini kullan. Sistem DLL'leri
// (ntdll/kernel32/user32) aynı boot'ta TÜM süreçlerde aynı VA'ya yüklenir;
// bu yüzden başka süreçten çözülen base'ler hedefte de geçerlidir.
// ---------------------------------------------------------------------------
static int moduleTier2Preference(const char* name)
{
    // sıcak ve PEB'i RAM'de kalma olasılığı yüksek süreçler önde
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
    // 1) hedefin kendisi
    if (cuFindPebAndModules(target->eprocessPhys, target->dtb, mods, maxMods, nMods, pebOut, &pebOff)) {
        if (resolvedFrom) { strncpy(resolvedFrom, target->name, 39); resolvedFrom[39] = 0; }
        return true;
    }
    // 2) tercih sıralaması: rank'ı en iyi aktif süreci bul, onunla dene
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
    // 3) olmadiysa tüm aktifleri sırayla dene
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

// ---------------------------------------------------------------------------
// PE export çözümü
// ---------------------------------------------------------------------------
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
    if (!rdV(dtb, base + e + 0x18, &magic, 2) || magic != 0x20B) return false; // PE32+
    *lfanewOut = e;
    return true;
}

static bool cuFindExport(uint64_t dtb, uint64_t base, const char* func,
                         uint64_t* vaOut, uint32_t* rvaOut)
{
    int32_t e = 0;
    if (!cuReadNtHeaders(dtb, base, &e)) return false;
    uint64_t dataDir = base + e + 0x18 + 0x70;      // PE32+ DataDirectory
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

// seçilen frame'in RIP'ini ntdll export adına çöz (anlatım için)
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

// ---------------------------------------------------------------------------
// exec bölüm sonu sıfır-dolgu mağarası (code cave)
// v1.3: kendi bıraktığımız shellcode kalıntısı da (48 B9..FF E0 imzası)
// yeniden kullanılabilir mağara sayılır — art arda çağrılarda tıkanma olmaz.
// ---------------------------------------------------------------------------
static bool cuIsDeadFill(const uint8_t* b, uint32_t n)
{
    for (uint32_t i = 0; i < n; i++)
        if (b[i] != 0x00 && b[i] != 0xCC) return false;
    return true;
}

static bool cuIsOurShellcode(const uint8_t* b)
{
    // mov rcx,imm64 / mov rdx,imm64 / mov r8,imm64 / mov r9,imm64 /
    // mov rax,imm64 / jmp rax — calluser'un bıraktığı 52 baytlık imza
    return b[0]==0x48 && b[1]==0xB9  &&  b[10]==0x48 && b[11]==0xBA &&
           b[20]==0x49 && b[21]==0xB8 &&  b[30]==0x49 && b[31]==0xB9 &&
           b[40]==0x48 && b[41]==0xB8 &&  b[50]==0xFF && b[51]==0xE0;
}

static bool cuFindCave(uint64_t dtb, const CuModule* mods, int nMods, const char* prefer,
                       uint64_t* caveOut, uint32_t* caveLenOut, char* ownerOut,
                       uint64_t caveForce = 0)
{
    if (caveForce) {
        // v1.3 --cave: elle zorlanan mağara adresi — içerik yine doğrulanır
        // (ölü dolgu ya da kendi kalıntımız olmalı; canlı koda yazmayı önler)
        uint8_t chk[64] = {0};
        if (!rdV(dtb, caveForce, chk, 64)) {
            printf("[CU] --cave 0x%llX okunamadi\n", (unsigned long long)caveForce);
            return false;
        }
        if (!cuIsDeadFill(chk, 64) && !cuIsOurShellcode(chk)) {
            printf("[CU] --cave 0x%llX icerigi olum dolgu/kalinti degil — reddedildi\n",
                   (unsigned long long)caveForce);
            return false;
        }
        *caveOut = caveForce;
        *caveLenOut = 0x260;
        if (ownerOut) { strncpy(ownerOut, "--cave (elle)", 39); ownerOut[39] = 0; }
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
                if (!(chars & 0x20000000)) continue;               // exec değil
                if (vaddr + vsize > mod.size) continue;            // taşma guard
                uint32_t slack = (0x1000 - (vsize & 0xFFF)) & 0xFFF;
                if (slack < 0x260) continue;                       // mağara küçük
                uint64_t slackVa = mod.base + vaddr + vsize;
                uint64_t cave = (slackVa + 15) & ~15ull;
                if (cave + 0x250 > slackVa + slack) continue;
                // içerik tamamı 00/CC olmalı (ölü dolgu) — v1.3: ya da
                // önceki calluser kalıntımız (üzerine yazılabilir)
                uint8_t* chk = (uint8_t*)HeapAlloc(GetProcessHeap(), 0, slack);
                if (!chk) continue;
                bool dead = rdV(dtb, slackVa, chk, slack);
                if (dead && !cuIsDeadFill(chk, slack)) {
                    // hizalı mağara ofsetinde kendi 52 baytlık imzamız mı?
                    // (shellcode (slackVa+15)&~15 adresine yazılır — slackVa değil)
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

// ---------------------------------------------------------------------------
// KTRAP_FRAME fiziksel taraması
// ---------------------------------------------------------------------------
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
    if (A.getInfo(&info) != VG_OK) return -1;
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

    int n = 0;
    uint64_t total = 0;
    printf("[CU] Konuk RAM'i KTRAP_FRAME imzasiyla taraniyor ([RIP][CS=33][FL][RSP][SS=2B])...\n");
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
    printf("[CU] Tarama: %llu MB, %d aday cerceve (hedef DTB filtresiyle)\n",
           (unsigned long long)(total >> 20), n);
    return n;
}

// ---------------------------------------------------------------------------
// mods komutu: hedef sürecin modül listesi
// ---------------------------------------------------------------------------
int cmdMods(const wchar_t* sel)
{
    VgProcess list[VG_MAX_PROCESSES]; uint32_t n = 0;
    if (cuEnsureProcesses(list, &n)) return 1;
    VgProcess p;
    if (!cuPickProcess(list, n, sel, &p)) return 1;

    printf("[CU] %s (PID %d, DTB 0x%llX) modul listesi cozumluyor (PEB -> Ldr)...\n",
           p.name, p.pid, (unsigned long long)p.dtb);

    CuModule mods[96]; int nMods = 0; uint64_t peb = 0; uint32_t pebOff = 0;
    if (!cuFindPebAndModules(p.eprocessPhys, p.dtb, mods, 96, &nMods, &peb, &pebOff)) {
        printf("[CU] HATA: PEB/modul listesi cozumlenemedi\n");
        return 1;
    }
    printf("[CU] PEB @VA 0x%llX (EPROCESS+0x%X) — %d modul:\n\n",
           (unsigned long long)peb, pebOff, nMods);
    printf("  %-6s %-18s %-12s %s\n", "#", "BASE", "SIZE", "MODUL");
    printf("  ----------------------------------------------------------\n");
    for (int i = 0; i < nMods; i++)
        printf("  %-6d 0x%016llX 0x%-10X %s\n", i,
               (unsigned long long)mods[i].base, mods[i].size, mods[i].name);
    return 0;
}

// ---------------------------------------------------------------------------
// calluser komutu
// ---------------------------------------------------------------------------
int cmdCallUser(int argc, wchar_t** argv, int argi)
{
    if (argi >= argc) { printf("[CU] kullanim: calluser <pid|*ad> [secenekler]\n"); return 1; }
    const wchar_t* sel = argv[argi++];

    // varsayılanlar
    wchar_t dll[64] = L"user32.dll";
    wchar_t func[80] = L"MessageBoxW";
    wchar_t text[160], caption[96];
    wcscpy(text,    L"vmxgate calluser: RAM uzerinden tetiklenen usermode cagri "
                    L"(thread acilmadan, konuga hicbir sey kurulmadan)");
    wcscpy(caption, L"ZaiBridge - yurutme duzlemi kaniti");
    uint64_t rcxV = 0, rdxV = 0, r8V = 0, r9V = 0, mtype = 0x50040; // MB_ICONINFO|SETFG|TOPMOST
    uint64_t checkSlot = 0;
    bool dry = false, yes = false, rawArgs = false, probe = false;

    // v1.3: string argümanlar (--rcxs..--r9s ANSI, --rcxw..--r9w UTF-16)
    //        ve export edilmemiş fonksiyon için ham adres modu (--addr / --rva)
    wchar_t sArg[4][96] = {{0}};      // kayıtçı başına string payload
    bool    haveStr[4] = {false,false,false,false};
    bool    sIsWide[4] = {false,false,false,false};
    uint64_t addrV = 0;  bool rawAddr = false;
    uint64_t rvaV  = 0;  bool rawRva  = false;
    uint64_t caveV = 0;  bool caveForce = false;

    for (; argi < argc; argi++) {
        const wchar_t* a = argv[argi];
        if (!wcscmp(a, L"--dll") && argi + 1 < argc) { wcsncpy_s(dll, 64, argv[++argi], _TRUNCATE); }
        else if (!wcscmp(a, L"--func") && argi + 1 < argc) { wcsncpy_s(func, 80, argv[++argi], _TRUNCATE); }
        else if (!wcscmp(a, L"--text") && argi + 1 < argc) { wcsncpy_s(text, 160, argv[++argi], _TRUNCATE); }
        else if (!wcscmp(a, L"--caption") && argi + 1 < argc) { wcsncpy_s(caption, 96, argv[++argi], _TRUNCATE); }
        else if (!wcscmp(a, L"--type") && argi + 1 < argc) { mtype = _wcstoui64(argv[++argi], NULL, 16); }
        else if (!wcscmp(a, L"--rcx") && argi + 1 < argc) { rcxV = _wcstoui64(argv[++argi], NULL, 16); rawArgs = true; }
        else if (!wcscmp(a, L"--rdx") && argi + 1 < argc) { rdxV = _wcstoui64(argv[++argi], NULL, 16); rawArgs = true; }
        else if (!wcscmp(a, L"--r8")  && argi + 1 < argc) { r8V  = _wcstoui64(argv[++argi], NULL, 16); rawArgs = true; }
        else if (!wcscmp(a, L"--r9")  && argi + 1 < argc) { r9V  = _wcstoui64(argv[++argi], NULL, 16); rawArgs = true; }
        else if (!wcscmp(a, L"--rcxs") && argi + 1 < argc) { wcsncpy_s(sArg[0], 96, argv[++argi], _TRUNCATE); haveStr[0]=true; sIsWide[0]=false; rawArgs = true; }
        else if (!wcscmp(a, L"--rdxs") && argi + 1 < argc) { wcsncpy_s(sArg[1], 96, argv[++argi], _TRUNCATE); haveStr[1]=true; sIsWide[1]=false; rawArgs = true; }
        else if (!wcscmp(a, L"--r8s")  && argi + 1 < argc) { wcsncpy_s(sArg[2], 96, argv[++argi], _TRUNCATE); haveStr[2]=true; sIsWide[2]=false; rawArgs = true; }
        else if (!wcscmp(a, L"--r9s")  && argi + 1 < argc) { wcsncpy_s(sArg[3], 96, argv[++argi], _TRUNCATE); haveStr[3]=true; sIsWide[3]=false; rawArgs = true; }
        else if (!wcscmp(a, L"--rcxw") && argi + 1 < argc) { wcsncpy_s(sArg[0], 96, argv[++argi], _TRUNCATE); haveStr[0]=true; sIsWide[0]=true;  rawArgs = true; }
        else if (!wcscmp(a, L"--rdxw") && argi + 1 < argc) { wcsncpy_s(sArg[1], 96, argv[++argi], _TRUNCATE); haveStr[1]=true; sIsWide[1]=true;  rawArgs = true; }
        else if (!wcscmp(a, L"--r8w")  && argi + 1 < argc) { wcsncpy_s(sArg[2], 96, argv[++argi], _TRUNCATE); haveStr[2]=true; sIsWide[2]=true;  rawArgs = true; }
        else if (!wcscmp(a, L"--r9w")  && argi + 1 < argc) { wcsncpy_s(sArg[3], 96, argv[++argi], _TRUNCATE); haveStr[3]=true; sIsWide[3]=true;  rawArgs = true; }
        else if (!wcscmp(a, L"--addr") && argi + 1 < argc) { addrV = _wcstoui64(argv[++argi], NULL, 16); rawAddr = true; }
        else if (!wcscmp(a, L"--rva")  && argi + 1 < argc) { rvaV  = _wcstoui64(argv[++argi], NULL, 16); rawRva  = true; }
        else if (!wcscmp(a, L"--cave") && argi + 1 < argc) { caveV = _wcstoui64(argv[++argi], NULL, 16); caveForce = true; }
        else if (!wcscmp(a, L"--dry")) { dry = true; }
        else if (!wcscmp(a, L"--probe")) { probe = true; dry = true; }   // canlı VM'de teşhis: yazar AMA yamaz, frame listeler
        else if (!wcscmp(a, L"--checkslot") && argi + 1 < argc) { checkSlot = _wcstoui64(argv[++argi], NULL, 16); }
        else if (!wcscmp(a, L"--yes") || !wcscmp(a, L"-y")) { yes = true; }
        else { printf("[CU] bilinmeyen secenek: %ls\n", a); return 1; }
    }

    char dllA[64] = {0}, funcA[80] = {0};
    for (int i = 0; dll[i] && i < 63; i++)  dllA[i]  = (char)((dll[i]  >= L'A' && dll[i]  <= L'Z') ? dll[i] + 32 : dll[i]);
    for (int i = 0; func[i] && i < 79; i++) funcA[i] = (char)func[i];   // export adı HARFE DUYARLI — aynen geçir

    printf("==============================================================\n");
    printf(" vmxgate calluser — KONUK USERMODE CAGRISI (yurutme duzlemi)\n");
    printf(" hedef : %ls\n dll   : %ls\n fonk. : %ls%ls\n", sel, dll, func, dry ? L"  [KURU CALISTIRMA]" : L"");
    printf("==============================================================\n");

    // 1) hedef süreç --------------------------------------------------------
    VgProcess list[VG_MAX_PROCESSES]; uint32_t n = 0;
    if (cuEnsureProcesses(list, &n)) return 1;
    VgProcess p;
    if (!cuPickProcess(list, n, sel, &p)) return 1;
    printf("[1] HEDEF: %s (PID %d)  EPROCESS GPA 0x%llX  DTB 0x%llX\n",
           p.name, p.pid, (unsigned long long)p.eprocessPhys, (unsigned long long)p.dtb);

    // 2) VM donmuş mu? (probe modunda atlanır — canlı teşhis amaçlı)
    if (!probe) {
        uint64_t t1 = 0, t2 = 0;
        rdV(p.dtb, 0x7FFE0014, &t1, 8);
        Sleep(600);
        rdV(p.dtb, 0x7FFE0014, &t2, 8);
        if (t1 != t2) {
            printf("[2] HATA: konuk SystemTime ilerliyor — VM CALISIYOR.\n");
            printf("    Once askiya alin:  zbx vm suspend 0   (veya vmrun suspend)\n");
            printf("    Yaris kosullarinda trap-frame yamasi bozuk olur.\n");
            printf("    (Canlı teşhis için: --probe)\n");
            return 1;
        }
        printf("[2] Konuk donmus (SystemTime @0x7FFE0014 sabit: 0x%llX) — guvenli\n",
               (unsigned long long)t1);
    } else {
        printf("[2] --probe: donukluk kontrolu atlandi (canlı teşhis modu)\n");
    }

    // 3) PEB + modüller -----------------------------------------------------
    CuModule mods[96]; int nMods = 0; uint64_t peb = 0;
    char modsFrom[40] = {0};
    if (!cuGetModules(list, n, &p, mods, 96, &nMods, modsFrom, &peb)) {
        printf("[3] HATA: HICBIR surecte PEB/modul listesi cozumlenemedi (hepsi pagefile'da mi?)\n");
        return 1;
    }
    printf("[3] PEB @0x%llX, %d modul", (unsigned long long)peb, nMods);
    if (_stricmp(modsFrom, p.name) != 0)
        printf("  (hedefin PEB'i pagefile'daydi; %s uzerinden cozuldu —\n"
               "     sistem DLL'leri tum sureclerde ayni VA'da yukludur)", modsFrom);
    printf("\n");

    uint64_t dllBase = 0, ntdllBase = 0, win32uBase = 0;
    for (int i = 0; i < nMods; i++) {
        if (!_stricmp(mods[i].name, dllA)) dllBase = mods[i].base;
        if (!_stricmp(mods[i].name, "ntdll.dll")) ntdllBase = mods[i].base;
        if (!_stricmp(mods[i].name, "win32u.dll")) win32uBase = mods[i].base;
    }
    if (!dllBase) { printf("[3] HATA: %s hedefte yuklu degil\n", dllA); return 1; }
    printf("    %s @0x%llX%s\n", dllA, (unsigned long long)dllBase,
           ntdllBase ? "" : "  (ntdll bulunamadi!)");

    // 4) fonksiyon VA -------------------------------------------------------
    // v1.3: --addr (mutlak VA) veya --rva (DLL/exe base + RVA) ile export
    // edilmemiş fonksiyonlar da çağrılabilir (ör. Test_64.exe!MovePlayer).
    uint64_t fnVa = 0; uint32_t fnRva = 0;
    if (rawAddr) {
        fnVa = addrV;
        if (!isUserPtr(fnVa)) { printf("[4] HATA: --addr gecersiz usermode VA (0x%llX)\n", (unsigned long long)fnVa); return 1; }
        printf("[4] HAM ADRES modu: VA 0x%llX (export cozumleme atlandi)\n", (unsigned long long)fnVa);
    } else if (rawRva) {
        fnVa = dllBase + rvaV; fnRva = (uint32_t)rvaV;
        printf("[4] RVA modu: %s + 0x%llX = 0x%llX\n", dllA, (unsigned long long)rvaV, (unsigned long long)fnVa);
    } else if (!cuFindExport(p.dtb, dllBase, funcA, &fnVa, &fnRva)) {
        printf("[4] HATA: %s!%s exporttablosunda bulunamadi\n", dllA, funcA);
        printf("    (export edilmemis fonksiyon icin: --rva 0x.. veya --addr 0x..)\n");
        return 1;
    } else {
        printf("[4] %s!%s = 0x%llX (RVA 0x%X)\n", dllA, funcA, (unsigned long long)fnVa, fnRva);
    }

    // 4b) bilgi: ntdll syscall stub baytları (usermode->kernel kapısı) ------
    if (ntdllBase) {
        uint64_t stubVa = 0; uint32_t stubRva = 0;
        if (cuFindExport(p.dtb, ntdllBase, "NtDelayExecution", &stubVa, &stubRva)) {
            uint8_t sb[16] = {0};
            if (rdV(p.dtb, stubVa, sb, 16)) {
                printf("    [bilgi] ntdll!NtDelayExecution stub'u (syscall kapisi):\n");
                cuHexdump(stubVa, sb, 16);
            }
        }
    }

    // eski yamamızın slotu (varsa) oku — tüketilmiş mi?
    if (checkSlot) {
        uint64_t ripNow = 0, rspNow = 0;
        rdP(checkSlot, &ripNow, 8);
        rdP(checkSlot + 24, &rspNow, 8);
        // v1.4: sabit kodlanmış mağara adresi karşılaştırması kaldırıldı —
        // kullanılan mağara çağrıdan çağrıya değişir. RIP'i yorumlamak
        // operatöre kalır: [9]'da yazdığınız mağara adresi hâlâ duruyorsa
        // frame tüketilmemiş (thread hâlâ syscall'da parkta demektir).
        bool slotUserVa = isUserPtr(ripNow) && ripNow != 0;
        printf("[P] eski yama slotu GPA 0x%llX: RIP=%llX RSP=%llX %s\n",
               (unsigned long long)checkSlot,
               (unsigned long long)ripNow, (unsigned long long)rspNow,
               slotUserVa ? "(yama duruyor — frame henuz turulmedi? mağara adresiyle karsilastir)"
                          : "(degismis — frame turuldu/yigin yeniden kullanildi)");
    }

    // 5) trap frame taraması -------------------------------------------------
    CuFrame frames[64];
    int nf = cuScanFrames(&p, mods, nMods, frames, 64);
    if (nf <= 0) { printf("[5] HATA: hedefe ait trap frame bulunamadi\n"); return 1; }

    // PROBE: tüm çerçeveleri listele; RIP hedef fonksiyonun içinde mi?
    if (probe) {
        printf("[P] %d cerceve — hedef fonksiyon araligi [0x%llX .. +0x3000):\n",
               nf, (unsigned long long)fnVa);
        int hits = 0;
        for (int i = 0; i < nf; i++) {
            uint64_t modBase = frames[i].ripInNtdll ? ntdllBase :
                               frames[i].ripInWin32u ? win32uBase : 0;
            char nm[80] = {0};
            if (modBase && frames[i].syscallVerified)
                cuResolveNtName(p.dtb, modBase, frames[i].rip, nm, sizeof(nm));
            bool inFunc = frames[i].rip >= fnVa && frames[i].rip < fnVa + 0x3000;
            if (inFunc) hits++;
            printf("  [%2d] RIP=%016llX RSP=%016llX %-40s%s%s\n", i,
                   (unsigned long long)frames[i].rip,
                   (unsigned long long)frames[i].rsp,
                   nm[0] ? nm : "-",
                   frames[i].syscallVerified ? "" : " (stub degil)",
                   inFunc ? "   <<< HEDEF FONKSIYON ICINDE (CALISIYOR!)" : "");
        }
        printf("[P] SONUC: %d cerceve hedef fonksiyon icinde\n", hits);
        // mağara içeriğini de göster
        uint64_t cave2 = 0; uint32_t caveLen2 = 0; char owner2[40] = {0};
        if (cuFindCave(p.dtb, mods, nMods, dllA, &cave2, &caveLen2, owner2, 0)) {
            uint8_t cb[16] = {0};
            if (rdV(p.dtb, cave2, cb, 16)) {
                printf("[P] mağara 0x%llX (%s) ilk 16 bayt: ", (unsigned long long)cave2, owner2);
                for (int k = 0; k < 16; k++) printf("%02X ", cb[k]);
                printf("%s\n", (cb[0] == 0x48 && cb[1] == 0xB9) ? " <- SHELLCODE DURUYOR" : "");
            }
        }
        printf("[P] probe bitti (yazma yok)\n");
        return 0;
    }

    // seçim: syscall-doğrulanmış çerçeveler arasından
    //   tier 0: MsgWait/GetMessage/DelayExecution tarzı — resume'da HIZLI uyanır
    //   tier 1: herhangi syscall-doğrulanmış + ntdll/win32u içinde
    //   tier 2: herhangi syscall-doğrulanmış
    int pick = -1;
    for (int tier = 0; tier < 3 && pick < 0; tier++) {
        for (int i = 0; i < nf && pick < 0; i++) {
            if (!frames[i].syscallVerified) continue;
            uint64_t modBase = frames[i].ripInNtdll ? ntdllBase :
                               frames[i].ripInWin32u ? win32uBase : 0;
            if (tier < 2 && !modBase) continue;
            char nm[80] = {0};
            if (modBase && !frames[i].ntName[0]) {
                if (cuResolveNtName(p.dtb, modBase, frames[i].rip, nm, sizeof(nm)))
                    strncpy(frames[i].ntName, nm, 79);
            }
            if (tier == 0 && frames[i].ntName[0]) {
                const char* fast[] = { "MsgWait", "GetMessage", "PeekMessage",
                                       "DelayExecution", "QueryPerformanceCounter", NULL };
                bool hit = false;
                for (int k = 0; fast[k]; k++) if (strstr(frames[i].ntName, fast[k])) { hit = true; break; }
                if (!hit) continue;
            }
            pick = i;
        }
    }
    if (pick < 0) { printf("[5] HATA: syscall-stub dogrulamali cerceve yok\n"); return 1; }
    CuFrame& F = frames[pick];

    printf("[5] SECILEN CERCEVE (aday %d/%d): ripSlot GPA 0x%llX\n",
           pick + 1, nf, (unsigned long long)F.ripSlotGpa);
    printf("    userRIP=0x%llX  userRSP=0x%llX  EFLAGS=0x%llX  syscall-dogrulama=%s\n",
           (unsigned long long)F.rip, (unsigned long long)F.rsp,
           (unsigned long long)F.eflags, F.syscallVerified ? "OK (RIP-2 = 0F 05)" : "yok");
    if (F.ntName[0])
        printf("    thread bu anda %s icinde bekliyordu (resume'da uyanacak)\n", F.ntName);

    // 6) code cave -----------------------------------------------------------
    uint64_t cave = 0; uint32_t caveLen = 0; char caveOwner[40] = {0};
    if (!cuFindCave(p.dtb, mods, nMods, dllA, &cave, &caveLen, caveOwner, caveForce ? caveV : 0)) {
        printf("[6] HATA: exec bolum sonunda 0x260+ bayt olum dolgu bulunamadi\n");
        printf("    (onceki calluser kalintisi otomatik yeniden kullanilir;\n");
        printf("     elle secim icin --cave 0xADRES)\n");
        return 1;
    }
    printf("[6] CODE CAVE: 0x%llX (%u bayt%s, sahibi: %s .text sonu)\n",
           (unsigned long long)cave, caveLen, caveForce ? " (elle secildi)" : " olum dolgu", caveOwner);

    // 7) shellcode + diziler --------------------------------------------------
    // düzen (v1.3):
    //   cave+0x00 shellcode (52B) | cave+0x38 thunk(ret)
    //   MessageBox varsayılanı: +0x48 text (UTF-16) | +0x128 caption
    //   string arg modu:          +0x40 +0xA0 +0x100 +0x160 (her biri 0x60B)
    uint64_t textVa = cave + 0x48, capVa = cave + 0x128;
    uint64_t thunkVa = cave + 0x38;
    uint64_t strSlot[4] = { cave + 0x40, cave + 0xA0, cave + 0x100, cave + 0x160 };
    if (!rawArgs) {
        // varsayılan senaryo: MessageBoxW(0, text, caption, type)
        rcxV = 0; rdxV = textVa; r8V = capVa; r9V = mtype;
    } else {
        // v1.3: string argümanlı kayıtçılar -> mağaradaki slotu işaret eder
        for (int i = 0; i < 4; i++) if (haveStr[i]) {
            uint64_t v = strSlot[i];
            if      (i == 0) rcxV = v;
            else if (i == 1) rdxV = v;
            else if (i == 2) r8V  = v;
            else             r9V  = v;
        }
    }

    uint8_t sc[80]; uint32_t sn = 0;
    sc[sn++] = 0x48; sc[sn++] = 0xB9; memcpy(sc + sn, &rcxV, 8); sn += 8; // mov rcx, imm64
    sc[sn++] = 0x48; sc[sn++] = 0xBA; memcpy(sc + sn, &rdxV, 8); sn += 8; // mov rdx, imm64
    sc[sn++] = 0x49; sc[sn++] = 0xB8; memcpy(sc + sn, &r8V, 8);  sn += 8; // mov r8, imm64
    sc[sn++] = 0x49; sc[sn++] = 0xB9; memcpy(sc + sn, &r9V, 8);  sn += 8; // mov r9, imm64
    sc[sn++] = 0x48; sc[sn++] = 0xB8; memcpy(sc + sn, &fnVa, 8); sn += 8; // mov rax, imm64
    sc[sn++] = 0xFF; sc[sn++] = 0xE0;                                     // jmp rax
    uint8_t thunk = 0xC3;                                                 // ret

    printf("[7] SHELLCODE (%u bayt) mağaraya yaziliyor:\n    ", sn);
    for (uint32_t i = 0; i < sn; i++) printf("%02X ", sc[i]);
    printf("\n    rcx=0x%llX rdx=0x%llX r8=0x%llX r9=0x%llX -> 0x%llX\n",
           (unsigned long long)rcxV, (unsigned long long)rdxV,
           (unsigned long long)r8V, (unsigned long long)r9V, (unsigned long long)fnVa);

    if (dry) printf("[7] --dry: yazma atlaniyor\n");
    else {
        if (!wrV(p.dtb, cave, sc, sn) ||
            !wrV(p.dtb, thunkVa, &thunk, 1)) {
            printf("[7] HATA: mağaraya yazma basarisiz\n");
            return 1;
        }
        if (!rawArgs) {
            // MessageBox varsayılanı: UTF-16 metinler
            if (!wrV(p.dtb, textVa, text, (uint32_t)((wcslen(text) + 1) * 2)) ||
                !wrV(p.dtb, capVa, caption, (uint32_t)((wcslen(caption) + 1) * 2))) {
                printf("[7] HATA: metin yazma basarisiz\n");
                return 1;
            }
        }
        // v1.3: string arg payloadları (ANSI veya UTF-16, NUL sonlandırmalı)
        for (int i = 0; i < 4; i++) if (haveStr[i]) {
            if (sIsWide[i]) {
                if (!wrV(p.dtb, strSlot[i], sArg[i], (uint32_t)((wcslen(sArg[i]) + 1) * 2))) {
                    printf("[7] HATA: UTF-16 string (kayitci %d) yazilamadi\n", i + 1); return 1;
                }
            } else {
                char ab[96]; int k = 0;
                for (; sArg[i][k] && k < 94; k++) ab[k] = (char)sArg[i][k];
                ab[k] = 0;
                if (!wrV(p.dtb, strSlot[i], ab, (uint32_t)(k + 1))) {
                    printf("[7] HATA: ANSI string (kayitci %d) yazilamadi\n", i + 1); return 1;
                }
            }
        }
        // doğrulama
        uint8_t chk[16] = {0};
        if (!rdV(p.dtb, cave, chk, 8) || memcmp(chk, sc, 8) != 0) {
            printf("[7] HATA: shellcode geri okunamadi\n");
            return 1;
        }
        printf("[7] yazildi + geri okundu (dogrulandi)\n");
    }

    // 8) yığın paritesi + frame RSP ------------------------------------------
    // stub içindeki syscall noktasında RSP ≡ 8 (mod 16) ve [RSP] = geri dönüş adresi
    uint64_t frameRsp;
    bool needThunk = false;
    if ((F.rsp & 0xF) == 8) {
        frameRsp = F.rsp;                       // birebir: [rsp] zaten orijinal dönüş adresi
    } else {
        frameRsp = F.rsp - 8;
        needThunk = true;                       // [rsp-8]'e thunk koy, dönüş RSP'sini düzelt
    }
    printf("[8] userRSP 0x%llX paritesi: %s\n", (unsigned long long)F.rsp,
           needThunk ? "0 (thunk ile duzeltiliyor)" : "8 (temiz)");
    if (needThunk && !dry) {
        if (!wrV(p.dtb, F.rsp - 8, &thunkVa, 8)) {
            printf("[8] HATA: thunk adresi yazilamadi\n");
            return 1;
        }
        printf("    [rsp-8] <- thunk 0x%llX (ret duzeltici)\n", (unsigned long long)thunkVa);
    }

    // 9) TRAP FRAME YAMASI ----------------------------------------------------
    printf("[9] TRAP FRAME YAMASI: RIP slot <- shellcode, RSP slot <- frameRsp%s\n",
           dry ? "  [KURU: atlandi]" : "");
    if (!dry) {
        if (!yes) {
            printf("    EMIN MISINIZ? Konukta kalici olmayan ama GERCEK bir usermode\n");
            printf("    yurutme tetiklenecek. (y/N): ");
            int c = getchar();
            if (c != 'y' && c != 'Y') { printf("    iptal edildi\n"); return 1; }
        }
        // yamadan önce slotların hâlâ taramadaki değerleri taşıdığını doğrula
        uint64_t ripNow = 0, rspNow = 0;
        rdP(F.ripSlotGpa, &ripNow, 8);
        rdP(F.rspSlotGpa, &rspNow, 8);
        if (ripNow != F.rip || rspNow != F.rsp) {
            printf("[9] HATA: slot degerleri degismis (0x%llX/0x%llX) — VM gercekten donuk mu?\n",
                   (unsigned long long)ripNow, (unsigned long long)rspNow);
            return 1;
        }
        if (!wrP(F.ripSlotGpa, &cave, 8) || !wrP(F.rspSlotGpa, &frameRsp, 8)) {
            printf("[9] HATA: fiziksel yama yazilamadi\n");
            return 1;
        }
        uint64_t ripChk = 0, rspChk = 0;
        rdP(F.ripSlotGpa, &ripChk, 8);
        rdP(F.rspSlotGpa, &rspChk, 8);
        printf("    RIP slot: 0x%llX -> 0x%llX %s\n", (unsigned long long)F.rip,
               (unsigned long long)ripChk, ripChk == cave ? "OK" : "!! BOZUK");
        printf("    RSP slot: 0x%llX -> 0x%llX %s\n", (unsigned long long)F.rsp,
               (unsigned long long)rspChk, rspChk == frameRsp ? "OK" : "!! BOZUK");
        if (ripChk != cave || rspChk != frameRsp) return 1;
    }

    printf("==============================================================\n");
    printf(" HAZIR. Simdi VM'i devam ettirin:  zbx vm start 0\n");
    printf(" Thread usermode'a dönerken shellcode -> %s!%s calisacak,\n", dllA, funcA);
    printf(" donuste orijinal akisina kaldigi yerden devam edecek.\n");
    if (F.ntName[0] && (strstr(F.ntName, "ReadFile") || strstr(F.ntName, "MsgWait")
                        || strstr(F.ntName, "GetMessage")))
        printf(" UYANDIRMA: thread %s parkinde -- resume SONRASI hedefi\n"
               "   konukta odaklayip TEK bir ENTER/girdi gonderin (bkz. dosya\n"
               "   basligindaki UYANDIRMA bolumu ve sandbox_scripts/move_v2.py).\n", F.ntName);

    printf(" (iz: mağaradaki %u bayt + tüketilen frame — reboot'ta yok olur)\n", sn);
    printf("==============================================================\n");
    return 0;
}
