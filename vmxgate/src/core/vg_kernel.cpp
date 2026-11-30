// ============================================================================
//  vmxgate — core/vg_kernel.cpp   (v1.5)
//  KONUK KERNEL KEŞFİ + CE-GUARD (NtOpenProcess yakala & engelle)
//
//  Tamamı agentless, tamamı canlı veriden — PDB/sembol YOK:
//
//   [K] 1. KPCR: fiziksel tarama — sayfa hizalı P için
//          *(P+0x30) = V (kernel VA) ve translate(V) == P ise KPCR bulundu
//          (NT_TIB.Sell self-göstergesi). CPU0 KPCR'i = gs tabanı.
//   [K] 2. gs:[0x188] doğrulaması: KPCR+0x188 = Prcb.CurrentThread;
//          (CurrentThread + procOff) == System EPROCESS VA olan procOff,
//          KTHREAD->Process ofsetini de verir (çift doğrulama).
//   [K] 3. SSDT: CurrentThread->ServiceTable adayları taranır;
//          _KSERVICE_TABLE_DESCRIPTOR {Base, Count, Limit, Number} biçimi
//          + Limit aralığıyla ayıklanır.
//   [K] 4. ntoskrnl tabanı: SSDT girdilerinden çözülen en düşük fonksiyon
//          VA'sından sayfa sayfa AŞAĞI yürünür, ilk MZ + PE32+ bulunur;
//          export tablosunda "NtOpenProcess"+"KeServiceDescriptorTable"
//          aranarak nt olduğu KANITLANIR (win32k shadow SSDT elenir).
//   [K] 5. ZwOpenProcess stub'ından SSN (mov eax, imm32) okunur;
//          SSDT[SSN] >> 4 + SSDT.Base == nt!NtOpenProcess çapraz doğrulanır.
//   [K] 6. Kernel mağarası: nt .text sonu ölü-dolgu slack'i.
//   [K] 7. ObTypeIndexTable: nt .data içinde PsProcessType işaretçisinin
//          bulunduğu slot geriye/ileriye genişletilerek tablo sınırlanır.
//
//   [G] CE-GUARD: yukarıdaki zincir + nt .text mağarasına stub yazımı +
//          SSDT[NtOpenProcess] tek qword yaması. Stub:
//            - çağıran EPROCESS adının ilk 4 karakteri "chea" ise
//              (küçük harf) denemeyi LOG'lar ve STATUS_ACCESS_DENIED döner
//            - değilse orijinal nt!NtOpenProcess'e atlar (sistem çalışır)
//          Telemetri: mağaradaki sayaç bloğu host'tan okunur.
// ============================================================================
#include "vg_internal.hpp"
#include <stdio.h>
#include <string.h>

#define KI_USER_SHARED_DATA_KVA  0xFFFFF78000000000ull
#define SSDT_ENTRY_DECODE(e)     (((e) >> 4))

// ---------------------------------------------------------------------------
// yardımcılar
// ---------------------------------------------------------------------------
static bool kkKernPtr(uint64_t v)
{ return v >= 0xFFFF800000000000ull && v < 0xFFFFFFFFFFFFFFF0ull; }

// kernel VA okuma (kernel CR3 — KPTI'da System+0x28 gölge tablodur!)
static uint64_t g_kernelCr3 = 0;
static uint64_t g_ntBaseVa = 0;
static bool krd8(uint64_t va, uint64_t* out)
{ return VgReadVirt(g_kernelCr3 ? g_kernelCr3 : g_vg.systemDtb, va, out, 8) == VG_OK; }
static bool krdv(uint64_t va, void* out, uint32_t len)
{ return VgReadVirt(g_kernelCr3 ? g_kernelCr3 : g_vg.systemDtb, va, out, len) == VG_OK; }

// DLL tarafı mini PEB/modül/export çözümleyici (ntbuild + SSN çapraz kontrolü)
static bool kkFindPeb(uint64_t eprocGpa, uint64_t dtb, uint64_t* pebOut)
{
    for (uint32_t off = 0x20; off < 0x600; off += 8) {
        uint64_t peb = 0;
        if (!VgReadPhys64(eprocGpa + off, &peb)) continue;
        if (peb < 0x10000 || peb >= 0x7FFFFFFFFFFFull) continue;
        uint64_t ldr = 0;
        if (VgReadVirt(dtb, peb + 0x18, &ldr, 8) != VG_OK) continue;
        if (ldr < 0x10000 || ldr >= 0x7FFFFFFFFFFFull) continue;
        uint64_t cur = 0;
        if (VgReadVirt(dtb, ldr + 0x10, &cur, 8) != VG_OK) continue;
        if (cur >= 0x10000 && cur < 0x7FFFFFFFFFFFull) { *pebOut = peb; return true; }
    }
    return false;
}

// PEB'den OSBuildNumber (+0x120)
static bool kkGetBuild(uint64_t peb, uint64_t dtb, uint32_t* buildOut)
{
    uint16_t major = 0, build = 0;
    if (VgReadVirt(dtb, peb + 0x118, &major, 2) != VG_OK) return false;
    if (VgReadVirt(dtb, peb + 0x120, &build, 2) != VG_OK) return false;
    if (major != 10 || build < 15000 || build > 30000) return false;
    *buildOut = build;
    return true;
}

// modül listesinde DLL tabanı bul (küçük harf adla)
static bool kkFindModuleBase(uint64_t eprocGpa, uint64_t dtb, const char* want,
                             uint64_t* baseOut)
{
    uint64_t peb = 0;
    if (!kkFindPeb(eprocGpa, dtb, &peb)) return false;
    uint64_t ldr = 0;
    if (VgReadVirt(dtb, peb + 0x18, &ldr, 8) != VG_OK) return false;
    uint64_t cur = 0;
    if (VgReadVirt(dtb, ldr + 0x10, &cur, 8) != VG_OK) return false;
    uint64_t head = ldr + 0x10;
    for (int k = 0; k < 128 && cur >= 0x10000 && cur < 0x7FFFFFFFFFFFull && cur != head; k++) {
        uint64_t dllBase = 0; uint16_t blen = 0; uint64_t bbuf = 0;
        if (VgReadVirt(dtb, cur + 0x30, &dllBase, 8) != VG_OK) break;
        if (VgReadVirt(dtb, cur + 0x58, &blen, 2) != VG_OK) break;
        if (VgReadVirt(dtb, cur + 0x60, &bbuf, 8) != VG_OK) break;
        if (dllBase >= 0x10000 && dllBase < 0x7FFFFFFFFFFFull && blen && blen < 78) {
            wchar_t wname[40] = {0};
            uint32_t rl = blen < 76 ? blen : 76;
            if (VgReadVirt(dtb, bbuf, wname, rl) == VG_OK) {
                wname[rl / 2] = 0;
                char nm[40] = {0};
                for (int i = 0; i < 39 && wname[i]; i++) {
                    wchar_t ch = wname[i];
                    if (ch >= L'A' && ch <= L'Z') ch += 32;
                    nm[i] = (char)ch;
                }
                if (strcmp(nm, want) == 0) { *baseOut = dllBase; return true; }
            }
        }
        uint64_t next = 0;
        if (VgReadVirt(dtb, cur, &next, 8) != VG_OK) break;
        if (next == cur) break;
        cur = next;
    }
    return false;
}

// PE export çözümleme (guest VA, verilen DTB)
static bool kkFindExportByBase(uint64_t dtb, uint64_t base, const char* func,
                               uint64_t* vaOut)
{
    uint16_t mz = 0;
    if (VgReadVirt(dtb, base, &mz, 2) != VG_OK || mz != 0x5A4D) return false;
    int32_t e = 0;
    if (VgReadVirt(dtb, base + 0x3C, &e, 4) != VG_OK || e <= 0 || e > 0x400) return false;
    uint32_t sig = 0;
    if (VgReadVirt(dtb, base + e, &sig, 4) != VG_OK || sig != 0x4550) return false;
    uint64_t dataDir = base + e + 0x18 + 0x70;
    uint32_t expRva = 0, expSize = 0;
    if (VgReadVirt(dtb, dataDir, &expRva, 4) != VG_OK) return false;
    if (VgReadVirt(dtb, dataDir + 4, &expSize, 4) != VG_OK) return false;
    if (!expRva || !expSize) return false;
    uint64_t exp = base + expRva;
    uint32_t nNames = 0, aFuncs = 0, aNames = 0, aOrds = 0;
    if (VgReadVirt(dtb, exp + 0x18, &nNames, 4) != VG_OK) return false;
    if (VgReadVirt(dtb, exp + 0x1C, &aFuncs, 4) != VG_OK) return false;
    if (VgReadVirt(dtb, exp + 0x20, &aNames, 4) != VG_OK) return false;
    if (VgReadVirt(dtb, exp + 0x24, &aOrds, 4) != VG_OK) return false;
    if (!nNames || nNames > 32768) return false;
    for (uint32_t i = 0; i < nNames; i++) {
        uint32_t nameRva = 0;
        if (VgReadVirt(dtb, base + aNames + 4ull * i, &nameRva, 4) != VG_OK) return false;
        char nm[80] = {0};
        if (VgReadVirt(dtb, base + nameRva, nm, 64) != VG_OK) continue;
        nm[63] = 0;
        if (strcmp(nm, func) != 0) continue;
        uint16_t ord = 0;
        if (VgReadVirt(dtb, base + aOrds + 2ull * i, &ord, 2) != VG_OK) return false;
        uint32_t funcRva = 0;
        if (VgReadVirt(dtb, base + aFuncs + 4ull * ord, &funcRva, 4) != VG_OK) return false;
        if (funcRva >= expRva && funcRva < expRva + expSize) return false;
        *vaOut = base + funcRva;
        return true;
    }
    return false;
}

// nt PE'sinin section tablosunu oku; exec section bitişini ver
static bool kkNtTextRange(uint64_t ntBase, uint64_t* textStart, uint64_t* textEnd)
{
    int32_t e = 0;
    if (!krdv(ntBase + 0x3C, &e, 4)) return false;
    uint16_t nSec = 0, szOpt = 0;
    if (!krdv(ntBase + e + 6, &nSec, 2)) return false;
    if (!krdv(ntBase + e + 0x14, &szOpt, 2)) return false;
    if (!nSec || nSec > 64) return false;
    uint64_t secTab = ntBase + e + 0x18 + szOpt;
    for (uint16_t s = 0; s < nSec; s++) {
        uint8_t sec[40];
        if (!krdv(secTab + 40ull * s, sec, 40)) return false;
        if (memcmp(sec, ".text\0\0\0", 8) != 0) continue;
        uint32_t vsize, vaddr;
        memcpy(&vsize, sec + 8, 4);
        memcpy(&vaddr, sec + 12, 4);
        *textStart = ntBase + vaddr;
        *textEnd   = ntBase + vaddr + vsize;
        return true;
    }
    return false;
}

// ---------------------------------------------------------------------------
// [K0] KERNEL CR3 keşfi (KPTI!):
//   KPTI açık sistemlerde EPROCESS+0x28 = KULLANICI (gölge) CR3 — nt imajının
//   sayfalarını eşlemez! Gerçek kernel CR3: self-referans PML4 sayfaları
//   taranır; 0xFFFFF80132000000 ve 0xFFFFF80132F00000 sayfalarını İKİSİNİ de
//   eşleyen PML4 = kernel CR3 (gölge yalnız parçalı eşler).
// ---------------------------------------------------------------------------
static bool ptePresentFor(uint64_t dtb, uint64_t va)
{
    uint64_t pml4 = dtb & 0x000FFFFFFFFFF000ull;
    uint64_t e;
    if (!VgReadPhys64(pml4 + 8ull * ((va >> 39) & 0x1FF), &e) || !(e & 1)) return false;
    if (!VgReadPhys64((e & 0x000FFFFFFFFFF000ull) + 8ull * ((va >> 30) & 0x1FF), &e) || !(e & 1)) return false;
    if (e & 0x80) return true;
    if (!VgReadPhys64((e & 0x000FFFFFFFFFF000ull) + 8ull * ((va >> 21) & 0x1FF), &e) || !(e & 1)) return false;
    if (e & 0x80) return true;
    if (!VgReadPhys64((e & 0x000FFFFFFFFFF000ull) + 8ull * ((va >> 12) & 0x1FF), &e) || !(e & 1)) return false;
    return true;
}

// nt PE basligini FIZIKSEL tara (baslik sayfasi fiziksel olarak sureklidir):
// sayfa-hizali MZ + PE32+ + machine 0x8664 + SizeOfImage 4..32MB
// (kullanici DLL'leri de eser — ayrimi slot-esleme + export testi yapar)
#define KK_MAX_NT_CAND 8
static int kkFindNtHeaderPhys(uint64_t* ntGpas, uint32_t* sizes)
{
    const uint32_t CHUNK = 1u << 20;
    uint8_t* buf = (uint8_t*)HeapAlloc(GetProcessHeap(), 0, CHUNK);
    if (!buf) return 0;
    VGINF("KERN", "Buyuk PE imaj basliklari FIZIKSEL RAM'de taraniyor (4-32MB)...");
    int n = 0;
    for (uint32_t r = 0; r < g_vg.rangeCount; r++) {
        const VgGpaRange& rg = g_vg.ranges[r];
        uint64_t total = rg.gpaEnd - rg.gpaStart;
        for (uint64_t off = 0; off + 0x1000 <= total && n < KK_MAX_NT_CAND; off += CHUNK) {
            uint64_t n2 = total - off < CHUNK ? total - off : CHUNK;
            if (VgReadPhys(rg.gpaStart + off, buf, (uint32_t)n2) != VG_OK) continue;
            for (uint64_t po = 0; po + 0x200 <= n2 && n < KK_MAX_NT_CAND; po += 0x1000) {
                if (buf[po] != 'M' || buf[po + 1] != 'Z') continue;
                int32_t e;
                memcpy(&e, buf + po + 0x3C, 4);
                if (e <= 0 || e > 0x400 || po + e + 0x60 > n2) continue;
                uint32_t sig; memcpy(&sig, buf + po + e, 4);
                if (sig != 0x4550) continue;
                uint16_t mach; memcpy(&mach, buf + po + e + 4, 2);
                if (mach != 0x8664) continue;
                uint32_t soi; memcpy(&soi, buf + po + e + 0x18 + 0x38, 4);
                if (soi < 0x400000 || soi > 0x2000000) continue;
                // buyukluk sirasina gore ekle
                int pos = n;
                for (int q2 = 0; q2 < n; q2++) if (soi > sizes[q2]) { pos = q2; break; }
                if (pos >= KK_MAX_NT_CAND) continue;
                for (int q3 = n < KK_MAX_NT_CAND ? n - 1 : KK_MAX_NT_CAND - 2; q3 >= pos; q3--) {
                    ntGpas[q3 + 1] = ntGpas[q3]; sizes[q3 + 1] = sizes[q3];
                }
                ntGpas[pos] = rg.gpaStart + off + po;
                sizes[pos] = soi;
                if (n < KK_MAX_NT_CAND) n++;
            }
        }
    }
    HeapFree(GetProcessHeap(), 0, buf);
    for (int i = 0; i < n; i++)
        VGINF("KERN", "  aday %d: @GPA 0x%llX SizeOfImage=0x%X", i, ntGpas[i], sizes[i]);
    return n;
}

// verilen DTB'nin PML4[0x1F0] slotunda (kernel imaj bolgesi) hedef PFN'i ara
static bool kkPhysToVaKernel(uint64_t dtb, uint64_t wantPage, uint64_t* vaOut)
{
    static uint8_t tblD[0x1000], tblT[0x1000], tblL[0x1000];
    uint64_t pml4 = dtb & 0x000FFFFFFFFFF000ull;
    uint64_t pml4e = 0;
    if (!VgReadPhys64(pml4 + 8ull * 0x1F0, &pml4e) || !(pml4e & 1)) return false;
    uint64_t pdpt = pml4e & 0x000FFFFFFFFFF000ull;
    if (VgReadPhys(pdpt, tblD, 0x1000) != VG_OK) return false;
    for (uint32_t j = 0; j < 512; j++) {
        uint64_t pdpte;
        memcpy(&pdpte, tblD + 8ull * j, 8);
        if (!(pdpte & 1)) continue;
        uint64_t vaBase = 0xFFFF000000000000ull | (0x1F0ull << 39)
                          | ((uint64_t)j << 30);
        if (pdpte & 0x80) {
            if ((pdpte & 0x000FFFFFC0000000ull) == (wantPage & 0x000FFFFFC0000000ull)) {
                *vaOut = vaBase | (wantPage & 0x3FFFFFFF);
                return true;
            }
            continue;
        }
        uint64_t pd = pdpte & 0x000FFFFFFFFFF000ull;
        if (VgReadPhys(pd, tblT, 0x1000) != VG_OK) continue;
        for (uint32_t k = 0; k < 512; k++) {
            uint64_t pde;
            memcpy(&pde, tblT + 8ull * k, 8);
            if (!(pde & 1)) continue;
            uint64_t va2 = vaBase | ((uint64_t)k << 21);
            if (pde & 0x80) {
                if ((pde & 0x000FFFFFFFE00000ull) == (wantPage & 0x000FFFFFFFE00000ull)) {
                    *vaOut = va2 | (wantPage & 0x1FFFFF);
                    return true;
                }
                continue;
            }
            uint64_t pt = pde & 0x000FFFFFFFFFF000ull;
            if (VgReadPhys(pt, tblL, 0x1000) != VG_OK) continue;
            for (uint32_t t = 0; t < 512; t++) {
                uint64_t pte;
                memcpy(&pte, tblL + 8ull * t, 8);
                if (!(pte & 1)) continue;
                if ((pte & 0x000FFFFFFFFFF000ull) != wantPage) continue;
                *vaOut = va2 | ((uint64_t)t << 12);
                return true;
            }
        }
    }
    return false;
}

static bool kkFindKernelCr3(void)
{
    if (g_kernelCr3) return true;
    uint64_t ntGpas[KK_MAX_NT_CAND]; uint32_t sizes[KK_MAX_NT_CAND];
    int n = kkFindNtHeaderPhys(ntGpas, sizes);
    if (!n) { VGWRN("KERN", "buyuk PE imaj basligi bulunamadi"); return false; }

    // self-referans PML4 adaylarini ONCE topla (tek tarama)
    static uint64_t pml4s[256]; uint32_t nPml4 = 0;
    {
        const uint32_t CHUNK = 1u << 20;
        uint8_t* buf = (uint8_t*)HeapAlloc(GetProcessHeap(), 0, CHUNK);
        if (buf) {
            for (uint32_t r = 0; r < g_vg.rangeCount && nPml4 < 256; r++) {
                const VgGpaRange& rg = g_vg.ranges[r];
                uint64_t total = rg.gpaEnd - rg.gpaStart;
                for (uint64_t off = 0; off + 0x1000 <= total && nPml4 < 256; off += CHUNK) {
                    uint64_t n2 = total - off < CHUNK ? total - off : CHUNK;
                    if (VgReadPhys(rg.gpaStart + off, buf, (uint32_t)n2) != VG_OK) continue;
                    for (uint64_t po = 0; po + 0x1000 <= n2 && nPml4 < 256; po += 0x1000) {
                        uint64_t pagePa = rg.gpaStart + off + po;
                        const uint64_t* q = (const uint64_t*)(buf + po);
                        bool selfRef = false; uint32_t kern = 0;
                        for (uint32_t i = 0; i < 512; i++) {
                            if (!(q[i] & 1)) continue;
                            if (i >= 256) kern++;
                            if ((q[i] & 0x000FFFFFFFFFF000ull) == pagePa) selfRef = true;
                        }
                        if (selfRef && kern >= 8) pml4s[nPml4++] = pagePa;
                    }
                }
            }
            HeapFree(GetProcessHeap(), 0, buf);
        }
    }
    VGINF("KERN", "%u self-referans PML4 adayi — nt basligi esleniyor...", nPml4);

    // her nt adayi icin: once System DTB, sonra PML4 adaylari (slot 0x1F0)
    for (int c = 0; c < n && !g_kernelCr3; c++) {
        uint64_t wantPage = ntGpas[c] & ~0xFFFull;
        uint64_t ntVa = 0;
        if (kkPhysToVaKernel(g_vg.systemDtb, wantPage, &ntVa)) {
            g_kernelCr3 = g_vg.systemDtb;
            g_ntBaseVa = ntVa;
            break;
        }
        for (uint32_t i = 0; i < nPml4 && !g_kernelCr3; i++) {
            if (kkPhysToVaKernel(pml4s[i], wantPage, &ntVa)) {
                g_kernelCr3 = pml4s[i];
                g_ntBaseVa = ntVa;
            }
        }
    }
    if (g_kernelCr3) {
        VGINF("KERN", "KERNEL CR3 = 0x%llX — imaj tabani VA = 0x%llX",
              g_kernelCr3, g_ntBaseVa);
        // nt dogrulamasi: export'ta NtOpenProcess olmali
        uint64_t v1 = 0;
        if (kkFindExportByBase(g_kernelCr3, g_ntBaseVa, "NtOpenProcess", &v1)) {
            VGINF("KERN", "NtOpenProcess export DOGRULANDI: 0x%llX — bu ntoskrnl!", v1);
            return true;
        }
        VGWRN("KERN", "bu aday nt degildi (export yok) — devam");
        g_kernelCr3 = 0; g_ntBaseVa = 0;
        // kalan adaylari da dene
        for (int c = 0; c < n && !g_kernelCr3; c++) {
            uint64_t wantPage = ntGpas[c] & ~0xFFFull;
            uint64_t ntVa = 0;
            for (uint32_t i = 0; i < nPml4 && !g_kernelCr3; i++) {
                if (kkPhysToVaKernel(pml4s[i], wantPage, &ntVa)) {
                    uint64_t v2 = 0;
                    if (kkFindExportByBase(pml4s[i], ntVa, "NtOpenProcess", &v2)) {
                        g_kernelCr3 = pml4s[i];
                        g_ntBaseVa = ntVa;
                        VGINF("KERN", "KERNEL CR3 = 0x%llX (aday %d) — nt VA 0x%llX"
                              " NtOpenProcess=0x%llX", g_kernelCr3, c, ntVa, v2);
                    }
                }
            }
        }
        return g_kernelCr3 != 0;
    }
    VGWRN("KERN", "kernel CR3 bulunamadi");
    return false;
}

// ---------------------------------------------------------------------------
// [K1-2] KPCR + gs:188 + KTHREAD->Process keşfi
// ---------------------------------------------------------------------------
static bool kkFindKpcr(const VgProcess* procs, uint32_t nProcs,
                       uint64_t sysEprocVa, uint64_t* kpcrVaOut,
                       uint64_t* curThreadOut, uint32_t* procOffOut)
{
    const uint32_t CHUNK = 1u << 20;
    uint8_t* buf = (uint8_t*)HeapAlloc(GetProcessHeap(), 0, CHUNK + 0x40);
    if (!buf) return false;
    bool found = false;

    VGINF("KERN", "KPCR araniyor: sayfa-hizali P'de *(P+0x30)==translate^-1(P) self-gostergesi...");

    for (uint32_t r = 0; r < g_vg.rangeCount && !found; r++) {
        const VgGpaRange& rg = g_vg.ranges[r];
        uint64_t total = rg.gpaEnd - rg.gpaStart;
        for (uint64_t off = 0; off < total && !found; off += CHUNK) {
            uint64_t left = total - off;
            uint32_t n = (uint32_t)(CHUNK < left ? CHUNK : left);
            if (VgReadPhys(rg.gpaStart + off, buf, n) != VG_OK) continue;
            for (uint64_t p = 0; p + 0x1000 <= n && !found; p += 0x1000) {
                uint64_t pagePa = rg.gpaStart + off + p;
                // NT_TIB.Self +0x30 (birincil) / +0x18 (yedek) adayları
                static const uint32_t selfOffs[2] = { 0x30, 0x18 };
                for (int so = 0; so < 2 && !found; so++) {
                    uint64_t v;
                    memcpy(&v, buf + p + selfOffs[so], 8);
                    if (!kkKernPtr(v)) continue;
                    uint64_t g = 0;
                    if (!VgVirtToPhys(g_vg.systemDtb, v, &g, NULL)) continue;
                    if (g != pagePa) continue;

                    // KPCR adayı: +0x180/0x188/0x190 -> CurrentThread
                    // v1.5: askı anında ÇALIŞAN thread herhangi bir sürece ait
                    // olabilir (idle değil!) — doğrulama: owner BILINEN herhangi
                    // bir EPROCESS VA'sı olmalı (yalnız System değil)
                    static const uint32_t curOffs[3] = { 0x188, 0x180, 0x190 };
                    for (int co = 0; co < 3 && !found; co++) {
                        uint64_t cur = 0;
                        if (!krd8(v + curOffs[co], &cur) || !kkKernPtr(cur)) continue;
                        for (uint32_t po = 0x60; po <= 0x300 && !found; po += 8) {
                            uint64_t owner = 0;
                            if (!krd8(cur + po, &owner)) continue;
                            bool known = (owner == sysEprocVa);
                            for (uint32_t pi = 0; !known && pi < nProcs; pi++) {
                                uint64_t ev = procs[pi].linksVa
                                    ? (procs[pi].linksVa - g_vg.offsLinks) : 0;
                                if (ev && ev == owner) known = true;
                            }
                            if (!known) continue;
                            *kpcrVaOut = v;
                            *curThreadOut = cur;
                            *procOffOut = po;
                            found = true;
                        }
                    }
                }
            }
        }
    }
    HeapFree(GetProcessHeap(), 0, buf);
    if (found) {
        VGINF("KERN", "KPCR=0x%llX  gs:0x188 -> CurrentThread=0x%llX  KTHREAD->Process=+0x%X"
              " (System EPROCESS ile dogrulandi)",
              *kpcrVaOut, *curThreadOut, *procOffOut);
        (void)procs; (void)nProcs;
    }
    return found;
}

// ---------------------------------------------------------------------------
// [K3-4] SSDT + ntoskrnl tabanı
// ---------------------------------------------------------------------------
// thread gövdesi FİZİKSEL adreste olabilir (VgScanThreads çıktısı) —
// fiziksel okuma sarmalayıcı
static bool kkRd8Auto(uint64_t addr, uint64_t* out, int phys)
{
    if (phys) return VgReadPhys64(addr, out);
    return krd8(addr, out);
}

static bool kkFindSsdtAndNtEx(uint64_t curThread, int phys,
                              uint64_t* ssdtDescOut, uint64_t* ssdtArrayOut,
                              uint32_t* ssdtLimitOut, uint64_t* ntBaseOut)
{
    // CurrentThread üzerinde ServiceTable adayları: descriptor* olanlar
    // (Base kernel-ptr + Limit 0x100..0x2000)
    uint64_t candDesc[8]; uint32_t nCand = 0;
    for (uint32_t off = 0x00; off <= 0x780 && nCand < 8; off += 8) {
        uint64_t d = 0;
        if (!kkRd8Auto(curThread + off, &d, phys)) continue;
        if (!kkKernPtr(d)) continue;
        uint64_t base = 0; uint32_t limit = 0;
        if (!krd8(d, &base) || !kkKernPtr(base)) continue;
        if (!krdv(d + 0x0C, &limit, 4)) continue;
        if (limit < 0x100 || limit > 0x2000) continue;
        // SSDT[0] çözülebilir mi?
        uint64_t e0 = 0;
        if (!krd8(base, &e0)) continue;
        uint64_t f0 = base + SSDT_ENTRY_DECODE(e0);
        if (!kkKernPtr(f0)) continue;
        candDesc[nCand++] = d;
        VGDBG("KERN", "  SSDT adayi: thread+0x%X -> 0x%llX (Base=0x%llX Limit=%u)",
              off, d, base, limit);
    }
    if (!nCand) { VGWRN("KERN", "CurrentThread'te ServiceTable adayi yok"); return false; }

    // her aday için: en düşük çözülen fonksiyondan aşağı yürü, MZ bul,
    // export'ta NtOpenProcess + KeServiceDescriptorTable ara
    for (uint32_t ci = 0; ci < nCand; ci++) {
        uint64_t desc = candDesc[ci];
        uint64_t arr = 0; uint32_t limit = 0;
        if (!krd8(desc, &arr)) continue;
        if (!krdv(desc + 0x0C, &limit, 4)) continue;

        // fonksiyonlardan en düşüğü
        uint64_t loFunc = (uint64_t)-1;
        for (uint32_t i = 0; i < limit && i < 0x800; i++) {
            uint64_t e = 0;
            if (!krd8(arr + 8ull * i, &e)) continue;
            uint64_t f = arr + SSDT_ENTRY_DECODE(e);
            if (kkKernPtr(f) && f < loFunc) loFunc = f;
        }
        if (loFunc == (uint64_t)-1) continue;

        // aşağı sayfa yürüyüşü (maks 0x1000 sayfa = 16 MB)
        uint64_t page = loFunc & ~0xFFFull;
        bool mzFound = false;
        uint64_t ntBase = 0;
        for (uint32_t steps = 0; steps < 0x1000 && !mzFound; steps++, page -= 0x1000) {
            uint16_t mz = 0;
            if (!krdv(page, &mz, 2)) continue;
            if (mz != 0x5A4D) continue;
            int32_t e = 0;
            if (!krdv(page + 0x3C, &e, 4)) continue;
            if (e <= 0 || e > 0x400) continue;
            uint32_t sig = 0; uint16_t magic = 0;
            if (!krdv(page + e, &sig, 4)) continue;
            if (sig != 0x4550) continue;
            if (!krdv(page + e + 0x18, &magic, 2)) continue;
            if (magic != 0x20B) continue;

            // nt mi? export tablosunda NtOpenProcess + KeServiceDescriptorTable
            uint64_t v1 = 0, v2 = 0;
            if (kkFindExportByBase(g_vg.systemDtb, page, "NtOpenProcess", &v1) &&
                kkFindExportByBase(g_vg.systemDtb, page, "KeServiceDescriptorTable", &v2)) {
                // KeServiceDescriptorTable export'u aday desc'e eşit mi?
                // (win32k shadow tablosu burada elenir)
                if (v2 == desc) {
                    mzFound = true;
                    ntBase = page;
                    break;
                }
            }
            // başka modülün MZ'i — yürüyüşe devam (sayfa azalmaya)
        }
        if (!mzFound) continue;

        *ssdtDescOut = desc;
        *ssdtArrayOut = arr;
        *ssdtLimitOut = limit;
        *ntBaseOut = ntBase;
        return true;
    }
    return false;
}

static bool kkFindSsdtAndNt(uint64_t curThread, uint64_t* ssdtDescOut,
                            uint64_t* ssdtArrayOut, uint32_t* ssdtLimitOut,
                            uint64_t* ntBaseOut)
{
    return kkFindSsdtAndNtEx(curThread, 0, ssdtDescOut, ssdtArrayOut,
                             ssdtLimitOut, ntBaseOut);
}

// nt .text kod isaretcisinden (orn. RtlUserThreadStart) asagi sayfa yuruyusu
// ile ntoskrnl tabanini bul + export dogrulamasi
static bool kkNtFromCodePtr(uint64_t codeVa, uint64_t* ntBaseOut,
                            uint64_t* ksdOut, uint64_t* ntopOut, uint64_t* zwopOut)
{
    uint64_t page = codeVa & ~0xFFFull;
    for (uint32_t steps = 0; steps < 0x4000; steps++, page -= 0x1000) {
        uint16_t mz = 0;
        if (!krdv(page, &mz, 2)) continue;
        if ((steps & 0x3FF) == 0x3FF)
            VGDBG("KERN", "  asagi-yuruyus: 0x%llX (%u adim)", page, steps);
        if (mz != 0x5A4D) continue;
        int32_t e = 0;
        if (!krdv(page + 0x3C, &e, 4)) continue;
        if (e <= 0 || e > 0x400) continue;
        uint32_t sig = 0; uint16_t magic = 0;
        if (!krdv(page + e, &sig, 4) || sig != 0x4550) continue;
        if (!krdv(page + e + 0x18, &magic, 2) || magic != 0x20B) continue;
        uint64_t ksd = 0, ntop = 0, zwop = 0;
        if (!kkFindExportByBase(g_vg.systemDtb, page, "KeServiceDescriptorTable", &ksd)) continue;
        if (!kkFindExportByBase(g_vg.systemDtb, page, "NtOpenProcess", &ntop)) continue;
        if (!kkFindExportByBase(g_vg.systemDtb, page, "ZwOpenProcess", &zwop)) continue;
        *ntBaseOut = page; *ksdOut = ksd; *ntopOut = ntop; *zwopOut = zwop;
        return true;
    }
    return false;
}

// ---------------------------------------------------------------------------
// [K3-alt] KiSystemServiceRepeat imza taramasi (klasik SSDT bulma yolu):
//   nt!KiSystemServiceRepeat:
//     4C 8D 15 <disp32>   lea r10, [rip+X]   ; KeServiceDescriptorTable
//     4C 8D 1D <disp32>   lea r11, [rip+Y]   ; ...Shadow
// Fiziksel RAM'de bu imza bulunur, sonra kernel-uzay phys->VA haritasıyla
// komutun VA'si cozulur; RIP-goreli disp ile KSDT VA'si hesaplanir.
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// [K3] SSDT DESCRIPTOR fiziksel taramasi (en saglam yol):
//   _KSERVICE_TABLE_DESCRIPTOR { Base: PULONG64; Count: PULONG;
//                                Limit: ULONG; Number: ULONG }
//   Fiziksel RAM'de [kernel-ptr][kernel-ptr][u32 0x100..0x4000][u32 kucuk]
//   desenini ara; adaylarin Base'i (dizinin VA'si) uzerinden:
//     - SSDT girdileri kernel-VA cozumlenmeli
//     - diziden ASAGI yuruyus nt PE basligina ulasmali (export dogrulamali)
//   KSDT vs Shadow ayrimi: nt export tablosundaki KeServiceDescriptorTable
//   VA'si ile capraz dogrulanir.
// ---------------------------------------------------------------------------
static bool kkTryDescriptor(uint64_t descGpa, uint64_t* ssdtDescOut,
                            uint64_t* ssdtArrayOut, uint32_t* ssdtLimitOut,
                            uint64_t* ntBaseOut, uint64_t* ksdVaOut)
{
    uint64_t base = 0, count = 0; uint32_t limit = 0, number = 0;
    uint8_t d[24];
    if (VgReadPhys(descGpa, d, 24) != VG_OK) return false;
    memcpy(&base, d, 8); memcpy(&count, d + 8, 8);
    memcpy(&limit, d + 16, 4); memcpy(&number, d + 20, 4);
    if (!kkKernPtr(base)) return false;
    if (!kkKernPtr(count) && count != 0) return false;
    if (limit < 0x100 || limit > 0x4000) return false;
    // SSDT girdileri cozumlenmeli (ilk 4)
    for (uint32_t i = 0; i < 4; i++) {
        uint64_t e = 0;
        if (!krdv(base + 8ull * i, &e, 8)) {
            VGDBG("KERN", "    red: girdi okunamadi (Base=0x%llX)", base);
            return false;
        }
        uint64_t f = base + (e >> 4);
        if (!kkKernPtr(f)) { VGDBG("KERN", "    red: girdi kernel-VA degil (e=0x%llX)", e); return false; }
    }
    // diziden asagi: nt PE basligi + export dogrulamasi
    VGDBG("KERN", "  descriptor Base=0x%llX — asagi yuruyus basliyor", base);
    uint64_t page = base & ~0xFFFull;
        VGINF("KERN", "    aday Base=0x%llX — nt asagi yuruyusu", base);
    for (uint32_t steps = 0; steps < 0x4000; steps++, page -= 0x1000) {
        uint16_t mz = 0;
        if (!krdv(page, &mz, 2)) continue;
        if (mz != 0x5A4D) continue;
        VGDBG("KERN", "    MZ @0x%llX (%u adim) — export kontrolu", page, steps);
        int32_t e = 0;
        if (!krdv(page + 0x3C, &e, 4)) continue;
        if (e <= 0 || e > 0x400) continue;
        uint32_t sig = 0;
        if (!krdv(page + e, &sig, 4) || sig != 0x4550) continue;
        uint64_t ksd = 0, ntop = 0;
        if (!kkFindExportByBase(g_vg.systemDtb, page, "KeServiceDescriptorTable", &ksd)) continue;
        if (!kkFindExportByBase(g_vg.systemDtb, page, "NtOpenProcess", &ntop)) continue;
        // capraz: export VA'sindaki descriptor ile fiziksel aday ayni mi?
        uint64_t xb = 0; uint32_t xl = 0;
        if (krd8(ksd, &xb) && xb == base &&
            krdv(ksd + 0x0C, &xl, 4) && xl == limit) {
            *ssdtDescOut = ksd;
            *ssdtArrayOut = base;
            *ssdtLimitOut = limit;
            *ntBaseOut = page;
            *ksdVaOut = ksd;
            return true;
        }
        return false;   // baska bir modulun MZ'i — bu aday degil
    }
    return false;
}

static bool kkFindSsdtByPattern(uint64_t* ssdtDescOut, uint64_t* ssdtArrayOut,
                                uint32_t* ssdtLimitOut, uint64_t* ntBaseOut)
{
    const uint32_t CHUNK = 1u << 20;
    uint8_t* buf = (uint8_t*)HeapAlloc(GetProcessHeap(), 0, CHUNK + 32);
    if (!buf) return false;

    uint64_t cands[256]; uint32_t nC = 0;

    // ONCE: nt imaj biliniyorsa nt'nin BOLGELERINI (VA uzerinden) tara — kesin hedef
    if (g_ntBaseVa && g_kernelCr3) {
        VGINF("KERN", "nt imaj bolgeleri descriptor icin taraniyor (VA)...");
        int32_t e = 0;
        if (krdv(g_ntBaseVa + 0x3C, &e, 4) && e > 0 && e < 0x400) {
            uint16_t nSec = 0, szOpt = 0;
            krdv(g_ntBaseVa + e + 6, &nSec, 2);
            krdv(g_ntBaseVa + e + 0x14, &szOpt, 2);
            if (nSec && nSec <= 16) {
                for (uint16_t sec = 0; sec < nSec && nC < 200; sec++) {
                    uint8_t sh[40];
                    if (!krdv(g_ntBaseVa + e + 0x18 + szOpt + 40ull * sec, sh, 40)) break;
                    uint32_t vsize, vaddr;
                    memcpy(&vsize, sh + 8, 4);
                    memcpy(&vaddr, sh + 12, 4);
                    if (!vsize || vsize > 0x2000000) continue;
                    uint64_t start = g_ntBaseVa + vaddr;
                    uint64_t endS = start + ((vsize + 0xFFF) & ~0xFFFull);
                    static uint8_t page[0x1000];
                    for (uint64_t pg = start; pg < endS && nC < 200; pg += 0x1000) {
                        if (!krdv(pg, page, 0x1000)) continue;
                        for (uint32_t o = 0; o + 24 <= 0x1000 && nC < 200; o += 8) {
                            uint64_t b, c; uint32_t lim;
                            memcpy(&b, page + o, 8); memcpy(&c, page + o + 8, 8);
                            memcpy(&lim, page + o + 16, 4);
                            if (b < g_ntBaseVa || b >= g_ntBaseVa + 0x2000000ull) continue;
                            if (!kkKernPtr(c) && c != 0) continue;
                            if (lim < 0x100 || lim > 0x4000) continue;
                            uint64_t g = 0;
                            if (VgVirtToPhys(g_kernelCr3, pg + o, &g, NULL))
                                cands[nC++] = g;
                            VGINF("KERN", "  nt-icinde aday: VA=0x%llX Base=0x%llX"
                                  " Limit=0x%X (%u)", pg + o, b, lim, nC);
                        }
                    }
                }
            }
        }
    }

    VGINF("KERN", "SSDT descriptor yapisı fiziksel RAM'de taraniyor"
          " {[kptr][kptr][Limit][Number]}...");
    for (uint32_t r = 0; r < g_vg.rangeCount && nC < 250; r++) {
        if (nC > 0) break;          // nt-icinde aday bulundu — fiziksel taramaya gerek yok
        const VgGpaRange& rg = g_vg.ranges[r];
        uint64_t total = rg.gpaEnd - rg.gpaStart;
        for (uint64_t off = 0; off + 24 <= total && nC < 250; off += CHUNK) {
            uint64_t n = total - off < CHUNK ? total - off : CHUNK;
            if (VgReadPhys(rg.gpaStart + off, buf, (uint32_t)n) != VG_OK) continue;
            for (uint64_t i = 0; i + 24 <= n && nC < 250; i += 8) {
                uint64_t b, c; uint32_t lim, num;
                memcpy(&b, buf + i, 8); memcpy(&c, buf + i + 8, 8);
                memcpy(&lim, buf + i + 16, 4); memcpy(&num, buf + i + 20, 4);
                // nt tabani biliniyorsa: Base MUTLAKA nt imaji icinde olmali
                // (KiServiceTable nt .text'te yas!) — en guclu filtre
                if (g_ntBaseVa) {
                    if (b < g_ntBaseVa || b >= g_ntBaseVa + 0x2000000ull) continue;
                } else {
                    if (b < 0xFFFFF80000000000ull || b >= 0xFFFFFA0000000000ull) continue;
                }
                if (!kkKernPtr(c) && c != 0) continue;
                if (lim < 0x100 || lim > 0x4000) continue;
                (void)num;
                cands[nC++] = rg.gpaStart + off + i;
            }
        }
    }
    HeapFree(GetProcessHeap(), 0, buf);
    // komsu genisletmesi: nt ve shadow descriptor'lar 16 bayt arayla bitisik
    // dizilir — adayin +-0x10/0x20 komsulari da dene
    uint32_t base_n = nC;
    for (uint32_t i = 0; i < base_n && nC < 250; i++) {
        static const int32_t deltas[4] = { -0x10, +0x10, -0x20, +0x20 };
        for (int d = 0; d < 4 && nC < 250; d++) {
            uint64_t cand = (int64_t)cands[i] + deltas[d] > 0 ? cands[i] + deltas[d] : 0;
            bool dup = false;
            for (uint32_t j = 0; j < nC; j++) if (cands[j] == cand) { dup = true; break; }
            if (!dup) cands[nC++] = cand;
        }
    }
    VGINF("KERN", "%u descriptor adayi (+komsular) — dogrulaniyor", nC);
    for (uint32_t i = 0; i < nC; i++) {
        uint64_t dbgB = 0, dbgC = 0; uint32_t dbgL = 0, dbgN = 0;
        uint8_t dd[24];
        if (VgReadPhys(cands[i], dd, 24) == VG_OK) {
            memcpy(&dbgB, dd, 8); memcpy(&dbgC, dd + 8, 8);
            memcpy(&dbgL, dd + 16, 4); memcpy(&dbgN, dd + 20, 4);
            VGDBG("KERN", "  aday %u @0x%llX: Base=0x%llX Count=0x%llX Limit=0x%X Number=0x%X",
                  i, cands[i], dbgB, dbgC, dbgL, dbgN);
        }
        uint64_t ksd = 0;
        if (kkTryDescriptor(cands[i], ssdtDescOut, ssdtArrayOut, ssdtLimitOut,
                            ntBaseOut, &ksd)) {
            VGINF("KERN", "KABUL: descriptor @GPA 0x%llX -> KSDT VA=0x%llX"
                  " (nt export capraz dogrulamali)", cands[i], ksd);
            return true;
        }
    }
    VGWRN("KERN", "Gecerli SSDT descriptor adayi yok");
    return false;
}

// ---------------------------------------------------------------------------
// [K3-kesin] SSDT DIZISININ KENDisini imzayla bul:
//   KiServiceTable[i] = (func - tableBase) << 4 | stackArgCount
//   -> ~50 ardısik girdi, hepsi nt .text icine cozumlenmeli, lo4 <= 0xA
//   ALTIN DOGRULAMA: SSN(ZwOpenProcess) girdisi nt!NtOpenProcess export'una
//   denk gelmeli (ikisi de zaten biliniyor!)
// ---------------------------------------------------------------------------
static bool kkFindSsdtArrayBySignature(uint64_t ntBase, uint64_t ntOpenProcVa,
                                       uint32_t ssn, uint64_t* arrOut, uint32_t* limitOut,
                                       uint32_t* entrySizeOut)
{
    int32_t e = 0;
    if (!krdv(ntBase + 0x3C, &e, 4) || e <= 0 || e > 0x400) return false;
    uint16_t nSec = 0, szOpt = 0;
    if (!krdv(ntBase + e + 6, &nSec, 2) || !nSec || nSec > 64) return false;
    if (!krdv(ntBase + e + 0x14, &szOpt, 2)) return false;
    uint64_t ntEnd = ntBase;
    for (uint16_t sec = 0; sec < nSec; sec++) {
        uint8_t sh[40];
        if (!krdv(ntBase + e + 0x18 + szOpt + 40ull * sec, sh, 40)) break;
        uint32_t vsize, vaddr;
        memcpy(&vsize, sh + 8, 4); memcpy(&vaddr, sh + 12, 4);
        if (ntBase + vaddr + vsize > ntEnd) ntEnd = ntBase + vaddr + vsize;
    }
    VGINF("KERN", "SSDT dizi imzasi nt bolgelerinde taraniyor [0x%llX..0x%llX)"
          " — v1.6: 4 ve 8 bayt girdi genisligi deneniyor...", ntBase, ntEnd);

    // v1.6: Win10 x64 (1909 dâhil) SSDT girdileri 4 BAYT dword'dur
    // (KiSystemServiceRepeat: movsxd r11, dword [r10+rax*4]; sar r11,4; add r10,r11).
    // Eski derlemeler/yöntemler için 8 baytlık qword da denenir.
    const uint32_t strides[2] = { 4, 8 };
    const uint32_t WIN = 64;                    // deneme penceresi: 64 girdi
    static uint8_t buf[0x1000 + 0x200];
    for (int si = 0; si < 2; si++) {
        const uint32_t stride = strides[si];
        uint32_t carry = 0;
        for (uint64_t pg = ntBase & ~0xFFFull; pg < ntEnd; pg += 0x1000) {
            if (!krdv(pg, buf + carry, 0x1000)) { carry = 0; continue; }
            uint32_t blen = carry + 0x1000;
            for (uint64_t o = 0; o + WIN * stride + stride <= blen; o += stride) {
                uint64_t arrVa = pg - carry + o;
                // hizli on eleme: ilk girdi
                uint64_t f0 = 0;
                if (stride == 4) {
                    int32_t e0; memcpy(&e0, buf + o, 4);
                    if ((e0 & 0xF) > 0xA) continue;
                    f0 = arrVa + ((int64_t)e0 >> 4);
                } else {
                    uint64_t e0; memcpy(&e0, buf + o, 8);
                    if ((e0 & 0xF) > 0xA) continue;
                    f0 = arrVa + (e0 >> 4);
                }
                if (f0 < ntBase || f0 >= ntEnd) continue;
                // tam pencere testi
                uint32_t pass = 0;
                for (uint32_t i = 0; i < WIN; i++) {
                    uint64_t fi = 0; bool ok = false;
                    if (stride == 4) {
                        int32_t ei; memcpy(&ei, buf + o + 4ull * i, 4);
                        if ((ei & 0xF) <= 0xA) { fi = arrVa + ((int64_t)ei >> 4); ok = true; }
                    } else {
                        uint64_t ei; memcpy(&ei, buf + o + 8ull * i, 8);
                        if ((ei & 0xF) <= 0xA) { fi = arrVa + (ei >> 4); ok = true; }
                    }
                    if (ok && fi >= ntBase && fi < ntEnd) pass++;
                }
                if (pass < WIN - 4) continue;
                // ALTIN DOGRULAMA: SSN girdisi NtOpenProcess'e gitmeli
                if (ssn && ntOpenProcVa) {
                    if (o + (uint64_t)stride * ssn + stride > blen) continue;
                    uint64_t fs = 0;
                    if (stride == 4) {
                        int32_t es; memcpy(&es, buf + o + 4ull * ssn, 4);
                        fs = arrVa + ((int64_t)es >> 4);
                    } else {
                        uint64_t es; memcpy(&es, buf + o + 8ull * ssn, 8);
                        fs = arrVa + (es >> 4);
                    }
                    if (fs != ntOpenProcVa) {
                        VGDBG("KERN", "  aday dizi 0x%llX (%u B): SSN girdisi 0x%llX"
                              " != NtOpenProcess", arrVa, stride, fs);
                        continue;
                    }
                }
                *arrOut = arrVa;
                *limitOut = 0x400;               // sinir yaklasik; guard icin yeterli
                if (entrySizeOut) *entrySizeOut = stride;
                VGINF("KERN", "SSDT DIZISI BULUNDU: 0x%llX (girdi %u bayt, %u/%u gecerli,"
                      " SSN dogrulamali)", arrVa, stride, pass, WIN);
                return true;
            }
            memcpy(buf, buf + blen - 0x200, 0x200);   // sayfa sonunu tasi
            carry = 0x200;
        }
    }
    return false;
}

// ---------------------------------------------------------------------------
// ZwOpenProcess stub'ından SSN oku (B8 imm32 + yakın jmp)
// ---------------------------------------------------------------------------
static bool kkSsnFromZw(uint64_t zwVa, uint32_t* ssnOut)
{
    uint8_t b[0x30];
    if (!krdv(zwVa, b, sizeof(b))) {
        VGINF("KERN", "kkSsnFromZw: okuma BASARISIZ (0x%llX, dtb=0x%llX)",
              zwVa, g_kernelCr3 ? g_kernelCr3 : g_vg.systemDtb);
        return false;
    }
    {
        char dbgS[128]; int w = 0;
        for (uint32_t i = 0; i < 32; i++)
            w += snprintf(dbgS + w, sizeof(dbgS) - w, "%02X ", b[i]);
        VGINF("KERN", "kkSsnFromZw stub: %s", dbgS);
    }
    for (uint32_t i = 0; i + 6 < sizeof(b); i++) {
        if (b[i] != 0xB8) continue;
        uint32_t imm;
        memcpy(&imm, b + i + 1, 4);
        if (imm == 0 || imm > 0x1000) continue;
        bool jmpNear = (i + 6 < sizeof(b)) && (b[i + 5] == 0xE9 || b[i + 5] == 0xEB ||
                        (b[i + 5] == 0x48 && b[i + 6] == 0xB8));
        if (!jmpNear) continue;
        *ssnOut = imm;
        return true;
    }
    return false;
}

// ---------------------------------------------------------------------------
// kernel mağarası: .text sonu ölü-dolgu
// ---------------------------------------------------------------------------
static bool kkFindKernelCave(uint64_t ntBase, uint64_t* caveOut, uint32_t* caveLenOut)
{
    uint64_t ts = 0, te = 0;
    if (!kkNtTextRange(ntBase, &ts, &te)) return false;
    uint32_t slack = (0x1000 - (uint32_t)(te & 0xFFF)) & 0xFFF;
    if (slack < 0x140) { VGWRN("KERN", "nt .text sonunda yeterli slack yok (%u)", slack); return false; }
    uint64_t cave = (te + 15) & ~15ull;
    if (cave + 0x130 > te + slack) return false;
    // ölü dolgu mu? (00/CC) ya da eski guard kalıntımız mı?
    uint8_t chk[0x130];
    if (!krdv(te, chk, 0x130)) return false;
    bool dead = true;
    for (uint32_t i = 0; i < 0x130; i++)
        if (chk[i] != 0x00 && chk[i] != 0xCC && chk[i] != 0x90) { dead = false; break; }
    if (!dead) {
        // kendi kalıntımız olabilir: stub imzası 65 4C 8B 1C 25 88 01 00 00
        uint8_t sig[9];
        if (!krdv(cave, sig, 9)) return false;
        static const uint8_t ours[9] = { 0x65,0x4C,0x8B,0x1C,0x25,0x88,0x01,0x00,0x00 };
        if (memcmp(sig, ours, 9) != 0) {
            VGWRN("KERN", "nt .text sonu slack'i olum dolgu degil — mağara reddedildi");
            return false;
        }
        dead = true;
    }
    *caveOut = cave;
    *caveLenOut = (uint32_t)(te + slack - cave);
    VGINF("KERN", "Kernel magarasi: 0x%llX (%u bayt, nt .text sonu slack'i)",
          cave, *caveLenOut);
    return true;
}

// ---------------------------------------------------------------------------
// v5.1: telemetri için RW sayfa — nt .data son bölümünün VirtualSize sonu ile
// bölümün sayfa-hizalı sonu arasındaki slack (1909'da ~0xB8 bayt, hep yerleşik
// ama seyrek dokunulduğu için arada standby'a inebilir; konuk tarafı kernel
// fault ile geri sayfalar, sorun değil. 30.11.2026 saha kanıtıyla doğrulandı).
// ---------------------------------------------------------------------------
static bool kkFindDataSlack(uint64_t ntBase, uint64_t* slackOut)
{
    int32_t e = 0;
    if (!krdv(ntBase + 0x3C, &e, 4)) return false;
    uint16_t nSec = 0, szOpt = 0;
    if (!krdv(ntBase + e + 6, &nSec, 2)) return false;
    if (!krdv(ntBase + e + 0x14, &szOpt, 2)) return false;
    if (!nSec || nSec > 64) return false;
    uint64_t secTab = ntBase + e + 0x18 + szOpt;
    for (uint16_t s = 0; s < nSec; s++) {
        uint8_t sec[40];
        if (!krdv(secTab + 40ull * s, sec, 40)) return false;
        if (memcmp(sec, ".data\0\0\0", 8) != 0) continue;
        uint32_t vsize, vaddr;
        memcpy(&vsize, sec + 8, 4);
        memcpy(&vaddr, sec + 12, 4);
        uint64_t vsEnd  = ntBase + vaddr + vsize;       // gerçek veri sonu
        uint64_t pgEnd  = (vsEnd + 0xFFF) & ~0xFFFull;  // sayfa-hizalı bölüm sonu
        if (pgEnd - vsEnd < 0x20) continue;             // en az 32 bayt slack
        *slackOut = vsEnd;
        VGINF("KERN", ".data slack: 0x%llX (%llu bayt, RW telemetri alani)",
              *slackOut, (unsigned long long)(pgEnd - vsEnd));
        return true;
    }
    return false;
}


// ---------------------------------------------------------------------------
// [K] ana keşif
// ---------------------------------------------------------------------------
int VgInitKernel(const VgProcess* procs, uint32_t nProcs, VgKernelInfo* out)
{
    if (!g_vg.initialized) return g_vg.lastError = VG_ERR_NOT_INIT;
    if (g_vg.kernelInit) {
        if (out) { *out = g_vg.kernel; out->structSize = sizeof(VgKernelInfo); }
        return VG_OK;
    }

    static VgProcess plist[VG_MAX_PROCESSES];
    if (!procs || !nProcs) {
        uint32_t n = 0;
        if (VgScanProcesses(plist, VG_MAX_PROCESSES, &n) != VG_OK || !n)
            return g_vg.lastError = VG_ERR_NO_PROCESSES;
        procs = plist; nProcs = n;
    }

    // System süreci
    const VgProcess* sysp = NULL;
    for (uint32_t i = 0; i < nProcs; i++) if (procs[i].pid == 4) { sysp = &procs[i]; break; }
    if (!sysp) { VGERR("KERN", "System (PID 4) bulunamadi"); return g_vg.lastError = VG_ERR_NOT_FOUND; }
    if (!g_vg.systemDtb) g_vg.systemDtb = sysp->dtb;
    uint64_t sysEprocVa = sysp->linksVa - g_vg.offsLinks;

    VgKernelInfo K; ZeroMemory(&K, sizeof(K));
    K.structSize = sizeof(VgKernelInfo);
    K.eprocNameOff = g_vg.offsName;

    // 0) KERNEL CR3 (KPTI gölge tablosu ayrımı)
    kkFindKernelCr3();

    // 1-2) KPCR + thread/process ofsetleri
    uint64_t kpcr = 0, curThread = 0; uint32_t procOff = 0;
    if (!kkFindKpcr(procs, nProcs, sysEprocVa, &kpcr, &curThread, &procOff)) {
        VGERR("KERN", "KPCR bulunamadi — kernel keşfi basarisiz");
        return g_vg.lastError = VG_ERR_NOT_FOUND;
    }
    K.kpcrVa = kpcr;
    K.idleThreadVa = curThread;
    K.kthreadProcOff = procOff;

    // ntbuild (herhangi bir süreç PEB'inden)
    for (uint32_t i = 0; i < nProcs && !K.ntBuild; i++) {
        if (!procs[i].active || procs[i].dtb == sysp->dtb) continue;
        uint64_t peb = 0;
        if (kkFindPeb(procs[i].eprocessPhys, procs[i].dtb, &peb))
            kkGetBuild(peb, procs[i].dtb, &K.ntBuild);
    }

    // 3-4) SSDT + nt
    uint64_t ssdtDesc = 0, ssdtArr = 0, ntBase = 0; uint32_t ssdtLimit = 0;
    bool ssdtOk = false;
    K.ssdtEntrySize = 8;                 // v1.6: eski varsayım; yol -1 gerçek değeri yazar
    // yol -1 (EN KESIN): nt + NtOpenProcess + SSN biliniyorsa diziyi IMZAYLA bul
    if (g_ntBaseVa && g_kernelCr3) {
        uint64_t ntop = 0, zwop = 0;
        bool okN = kkFindExportByBase(g_kernelCr3, g_ntBaseVa, "NtOpenProcess", &ntop);
        bool okZ = kkFindExportByBase(g_kernelCr3, g_ntBaseVa, "ZwOpenProcess", &zwop);
        VGINF("KERN", "yol-1: NtOpenProcess=%s(0x%llX) ZwOpenProcess=%s(0x%llX)",
              okN ? "OK" : "YOK", ntop, okZ ? "OK" : "YOK", zwop);
        if (okN && okZ) {
            uint32_t ssn = 0;
            bool okS = kkSsnFromZw(zwop, &ssn);
            VGINF("KERN", "yol-1: SSN cozumleme=%s SSN=0x%X", okS ? "OK" : "YOK", ssn);
            if (okS) {
                uint64_t arr = 0; uint32_t lim = 0, esz = 8;
                if (kkFindSsdtArrayBySignature(g_ntBaseVa, ntop, ssn, &arr, &lim, &esz)) {
                    ssdtArr = arr; ssdtLimit = lim;
                    ssdtDesc = 0;                  // descriptor bulunamadi (gerek yok)
                    ntBase = g_ntBaseVa;
                    ssdtOk = true;
                    K.ssdtEntrySize = esz;         // v1.6: 4 (modern x64) veya 8
                    VGINF("KERN", "SSDT cozumledi: dizi imzasi + SSN capraz dogrulamasi"
                          " (yol -1, SSN=0x%X, girdi %u bayt)", ssn, esz);
                }
            }
        }
    }
    // yol 0 (eski): nt tabani zaten biliniyor -> EXPORT'tan coz!
    if (g_ntBaseVa && g_kernelCr3) {
        uint64_t ksd = 0;
        if (kkFindExportByBase(g_kernelCr3, g_ntBaseVa, "KeServiceDescriptorTable", &ksd)) {
            uint64_t base = 0; uint32_t limit = 0;
            bool okB = krd8(ksd, &base);
            bool okL = VgReadVirt(g_kernelCr3, ksd + 0x0C, &limit, 4) == VG_OK;
            VGINF("KERN", "KeServiceDescriptorTable export=0x%llX Base=0x%llX(%s)"
                  " Limit=0x%X(%s)", ksd, base, okB ? "ok" : "HATA", limit, okL ? "ok" : "HATA");
            if (okB && okL && kkKernPtr(base) && limit >= 0x80 && limit <= 0x4000) {
                ssdtDesc = ksd; ssdtArr = base; ssdtLimit = limit;
                ntBase = g_ntBaseVa;
                ssdtOk = true;
                VGINF("KERN", "SSDT cozumledi: nt EXPORT'undan (yol 0)");
            }
        } else {
            VGWRN("KERN", "KeServiceDescriptorTable export cozulemedi — ZwOpenProcess"
                  " stub -> KiSystemService -> lea r10,[KSDT] yolu deneniyor...");
            // klasik GetSSDT yontemi:
            //   ZwOpenProcess stub: ... B8 <SSN> ... E9 <rel32 -> KiSystemService>
            //   KiSystemServiceRepeat: 4C 8D 15 <rel32>  lea r10, [KeServiceDescriptorTable]
            uint64_t zw = 0;
            if (kkFindExportByBase(g_kernelCr3, g_ntBaseVa, "ZwOpenProcess", &zw)) {
                VGINF("KERN", "ZwOpenProcess = 0x%llX", zw);
                uint8_t stub[0x40];
                if (VgReadVirt(g_kernelCr3, zw, stub, sizeof(stub)) == VG_OK) {
                    char dbg[256]; int w = 0;
                    for (uint32_t i = 0; i < 32; i++)
                        w += snprintf(dbg + w, sizeof(dbg) - w, "%02X ", stub[i]);
                    VGINF("KERN", "stub: %s", dbg);
                    uint64_t tgt = 0;
                    for (uint32_t i = 4; i + 5 < sizeof(stub); i++) {
                        if (stub[i] != 0xE9) continue;
                        int32_t rel; memcpy(&rel, stub + i + 1, 4);
                        tgt = zw + i + 5 + rel;
                        break;
                    }
                    VGINF("KERN", "jmp hedefi: 0x%llX", tgt);
                    if (tgt) {
                        // lea rax,[rip+X] (48 8D 05) hedefini de bul (KiSystemService)
                        uint64_t leaTgt = 0;
                        for (uint32_t i = 0; i + 7 < 0x20; i++) {
                            if (stub[i] != 0x48 || stub[i+1] != 0x8D || stub[i+2] != 0x05) continue;
                            int32_t d0; memcpy(&d0, stub + i + 3, 4);
                            leaTgt = zw + i + 7 + d0;
                            break;
                        }
                        VGINF("KERN", "lea hedefi (KiSystemService): 0x%llX", leaTgt);
                        uint8_t ki[0x800];
                        uint64_t bases[3] = { tgt, leaTgt, 0 };
                        bool done = false;
                        for (int bi = 0; bi < 2 && !done; bi++) {
                            if (!bases[bi]) continue;
                            if (VgReadVirt(g_kernelCr3, bases[bi], ki, sizeof(ki)) != VG_OK) continue;
                            uint64_t base2 = bases[bi];
                            for (uint32_t i = 0; i + 7 < sizeof(ki); i++) {
                                if (ki[i] != 0x4C || ki[i+1] != 0x8D || ki[i+2] != 0x15) continue;
                                int32_t d; memcpy(&d, ki + i + 3, 4);
                                uint64_t ksd2 = base2 + i + 7 + d;
                                uint64_t base = 0; uint32_t limit = 0;
                                if (krd8(ksd2, &base) && kkKernPtr(base) &&
                                    VgReadVirt(g_kernelCr3, ksd2 + 0x0C, &limit, 4) == VG_OK &&
                                    limit >= 0x80 && limit <= 0x4000) {
                                    ssdtDesc = ksd2; ssdtArr = base; ssdtLimit = limit;
                                    ntBase = g_ntBaseVa;
                                    ssdtOk = true;
                                    VGINF("KERN", "SSDT cozumledi: GetSSDT yolu —"
                                          " ZwOpenProcess -> 0x%llX -> lea -> KSDT=0x%llX"
                                          " (Base=0x%llX Limit=0x%X)", zw, tgt, ksd2, base, limit);
                                }
                                done = true;
                                break;
                            }
                        }
                    }
                }
            }
        }
    }
    // yol A: fiziksel descriptor tarayici
    if (!ssdtOk) {
        ssdtOk = kkFindSsdtByPattern(&ssdtDesc, &ssdtArr, &ssdtLimit, &ntBase);
        if (ssdtOk) VGINF("KERN", "SSDT cozumledi: descriptor taramasiyla (yol A)");
    }
    if (!ssdtOk)
        ssdtOk = kkFindSsdtAndNt(curThread, &ssdtDesc, &ssdtArr, &ssdtLimit, &ntBase);
    if (!ssdtOk) {
        VGINF("KERN", "CurrentThread (idle) ServiceTable tasimiyor — konuk thread'leri taraniyor...");
        static VgThreadInfo thr[VG_MAX_THREADS]; uint32_t nThr = 0;
        if (VgScanThreads(procs, nProcs, thr, VG_MAX_THREADS, &nThr) == VG_OK) {
            // yol B: her kullanici thread'inin StartAddress'i nt!RtlUserThreadStart'tir
            // -> oradan sayfa sayfa ASAGI yuruyup ntoskrnl MZ'ine in
            uint32_t tried = 0;
            uint64_t ksd = 0, ntop = 0, zwop = 0;
            VGINF("KERN", "StartAddress asagi-yuruyusu: %u kullanci thread'i deneniyor", nThr);
            for (uint32_t i = 0; i < nThr && !ssdtOk && tried < 20; i++) {
                if (!thr[i].teb || !thr[i].startAddress) continue;
                tried++;
                VGDBG("KERN", "  deneniyor: TID %d StartAddress 0x%llX",
                      thr[i].tid, thr[i].startAddress);
                if (kkNtFromCodePtr(thr[i].startAddress, &ntBase, &ksd, &ntop, &zwop)) {
                    // descriptor: {Base(ptr), Count(ptr), Limit(u32), Number(u32)}
                    uint64_t base = 0; uint32_t limit = 0;
                    if (krd8(ksd, &base) && kkKernPtr(base) &&
                        krdv(ksd + 0x0C, &limit, 4) &&
                        limit >= 0x80 && limit <= 0x4000) {
                        ssdtDesc = ksd; ssdtArr = base; ssdtLimit = limit;
                        ssdtOk = true;
                        VGINF("KERN", "nt bulundu: thread StartAddress asagi-yuruyusu ile"
                              " (TID %d, nt=0x%llX)", thr[i].tid, ntBase);
                        (void)ntop; (void)zwop;
                    }
                }
            }
            // yol C kapatildi (v1.5: descriptor tarayici yol A'ya tasindi)
        }
    }
    if (!ssdtOk) {
        VGERR("KERN", "SSDT/ntoskrnl bulunamadi");
        return g_vg.lastError = VG_ERR_NOT_FOUND;
    }
    K.ssdtDescVa = ssdtDesc;
    K.ssdtArrayVa = ssdtArr;
    K.ssdtLimit = ssdtLimit;
    K.ntBase = ntBase;

    // nt ucu (son section'dan)
    {
        int32_t e = 0;
        if (krdv(ntBase + 0x3C, &e, 4)) {
            uint16_t nSec = 0, szOpt = 0;
            krdv(ntBase + e + 6, &nSec, 2);
            krdv(ntBase + e + 0x14, &szOpt, 2);
            uint64_t end = ntBase;
            for (uint16_t s = 0; s < nSec && nSec <= 64; s++) {
                uint8_t sec[40];
                if (!krdv(ntBase + e + 0x18 + szOpt + 40ull * s, sec, 40)) break;
                uint32_t vsize, vaddr;
                memcpy(&vsize, sec + 8, 4);
                memcpy(&vaddr, sec + 12, 4);
                if (ntBase + vaddr + vsize > end) end = ntBase + vaddr + vsize;
            }
            K.ntEnd = end;
        }
    }

    // 5) NtOpenProcess / ZwOpenProcess / SSN çapraz doğrulama
    if (!kkFindExportByBase(g_vg.systemDtb, ntBase, "NtOpenProcess", &K.ntOpenProcessVa) ||
        !kkFindExportByBase(g_vg.systemDtb, ntBase, "ZwOpenProcess", &K.zwOpenProcessVa)) {
        VGERR("KERN", "nt exportlari cozulemedi (NtOpenProcess/ZwOpenProcess)");
        return g_vg.lastError = VG_ERR_NOT_FOUND;
    }
    if (!kkSsnFromZw(K.zwOpenProcessVa, &K.openProcessIndex)) {
        VGERR("KERN", "ZwOpenProcess stub'indan SSN okunamadi");
        return g_vg.lastError = VG_ERR_NOT_FOUND;
    }
    {
        // v1.6: girdi genişliğine göre çözümle (4 bayt dword / 8 bayt qword)
        if (K.ssdtEntrySize == 4) {
            uint32_t e32 = 0;
            if (krdv(ssdtArr + 4ull * K.openProcessIndex, &e32, 4)) {
                K.ssdtOpenProcessVa = ssdtArr + ((int64_t)(int32_t)e32 >> 4);
                if (K.ssdtOpenProcessVa != K.ntOpenProcessVa) {
                    VGWRN("KERN", "SSDT[%u]=0x%llX != nt!NtOpenProcess=0x%llX (kodlama farkli olabilir)",
                          K.openProcessIndex, K.ssdtOpenProcessVa, K.ntOpenProcessVa);
                } else {
                    VGINF("KERN", "SSDT capraz dogrulandi: SSDT[%u] -> 0x%llX == nt!NtOpenProcess",
                          K.openProcessIndex, K.ssdtOpenProcessVa);
                }
            }
        } else {
            uint64_t entry = 0;
            if (krd8(ssdtArr + 8ull * K.openProcessIndex, &entry)) {
                K.ssdtOpenProcessVa = ssdtArr + SSDT_ENTRY_DECODE(entry);
                if (K.ssdtOpenProcessVa != K.ntOpenProcessVa) {
                    VGWRN("KERN", "SSDT[%u]=0x%llX != nt!NtOpenProcess=0x%llX (kodlama farkli olabilir)",
                          K.openProcessIndex, K.ssdtOpenProcessVa, K.ntOpenProcessVa);
                } else {
                    VGINF("KERN", "SSDT capraz dogrulandi: SSDT[%u] -> 0x%llX == nt!NtOpenProcess",
                          K.openProcessIndex, K.ssdtOpenProcessVa);
                }
            }
        }
    }

    // kullanıcı tarafı çapraz kontrol: ntdll!NtOpenProcess stub'ı
    for (uint32_t i = 0; i < nProcs; i++) {
        if (!procs[i].active) continue;
        uint64_t ntdll = 0;
        if (!kkFindModuleBase(procs[i].eprocessPhys, procs[i].dtb, "ntdll.dll", &ntdll)) continue;
        uint64_t ntStub = 0;
        if (!kkFindExportByBase(procs[i].dtb, ntdll, "NtOpenProcess", &ntStub)) break;
        uint8_t sb[8];
        if (VgReadVirt(procs[i].dtb, ntStub, sb, 8) == VG_OK &&
            sb[0] == 0x4C && sb[1] == 0x8B && sb[2] == 0xD1 && sb[3] == 0xB8) {
            uint32_t ssn = sb[4] | (sb[5] << 8) | (sb[6] << 16) | ((uint32_t)sb[7] << 24);
            VGINF("KERN", "ntdll!NtOpenProcess stub SSN=0x%X (%s ile capraz kontrol%s)",
                  ssn, procs[i].name, ssn == K.openProcessIndex ? " OK" : " FARKLI");
        }
        break;
    }

    // 6) PsProcessType + ObTypeIndexTable
    if (kkFindExportByBase(g_vg.systemDtb, ntBase, "PsProcessType", &K.psProcessTypeVa)) {
        // .data içinde PsProcessType'ı gösteren slot ara
        uint64_t ts = 0, te = 0;
        if (kkNtTextRange(ntBase, &ts, &te)) {
            const uint32_t CHUNK = 1u << 20;
            uint8_t* buf = (uint8_t*)HeapAlloc(GetProcessHeap(), 0, CHUNK);
            if (buf) {
                // .data başlangıcı: .text bitişinden itibaren tara (kabaca image sonu)
                for (uint64_t va = te; va < K.ntEnd && !K.obTypeIndexTableVa; va += CHUNK) {
                    uint64_t len = K.ntEnd - va < CHUNK ? K.ntEnd - va : CHUNK;
                    if (!krdv(va, buf, (uint32_t)len)) continue;
                    for (uint64_t p = 0; p + 8 <= len; p += 8) {
                        uint64_t v; memcpy(&v, buf + p, 8);
                        if (v == K.psProcessTypeVa) {
                            uint64_t slotVa = va + p;
                            // aşağı yukarı tablo sınırları
                            uint64_t start = slotVa, endS = slotVa;
                            for (int guard = 0; guard < 0x100; guard++) {
                                uint64_t q = 0;
                                if (!krd8(start - 8, &q) || !kkKernPtr(q)) break;
                                start -= 8;
                            }
                            for (int guard = 0; guard < 0x100; guard++) {
                                uint64_t q = 0;
                                if (!krd8(endS + 8, &q) || !kkKernPtr(q)) break;
                                endS += 8;
                            }
                            K.obTypeIndexTableVa = start;
                            K.obTypeCount = (uint32_t)((endS - start) / 8 + 1);
                            break;
                        }
                    }
                }
                HeapFree(GetProcessHeap(), 0, buf);
            }
        }
        if (K.obTypeIndexTableVa)
            VGINF("KERN", "ObTypeIndexTable=0x%llX (%u tip) — PsProcessType capasiyla",
                  K.obTypeIndexTableVa, K.obTypeCount);
    }

    // 7) kernel mağarası
    kkFindKernelCave(ntBase, &K.kernelCaveVa, &K.kernelCaveLen);

    g_vg.kernel = K;
    g_vg.kernelInit = true;
    if (out) *out = K;
    return VG_OK;
}

int VgGetKernelInfo(VgKernelInfo* out)
{
    if (!out) return VG_ERR_INVALID_PARAM;
    if (!g_vg.kernelInit) return g_vg.lastError = VG_ERR_NOT_INIT;
    *out = g_vg.kernel;
    return VG_OK;
}

// ---------------------------------------------------------------------------
// SystemTime canlılık denetimi (guard kurulumu öncesi VM ASKIDA olmalı)
// ---------------------------------------------------------------------------
static bool vmIsFrozen(void)
{
    uint64_t t1 = 0, t2 = 0;
    if (!krd8(KI_USER_SHARED_DATA_KVA + 0x14, &t1)) return false;
    Sleep(1200);
    if (!krd8(KI_USER_SHARED_DATA_KVA + 0x14, &t2)) return false;
    return t1 == t2;       // donmuşsa askıda demektir
}

// ---------------------------------------------------------------------------
// [G] CE-GUARD — stub derle + kur/kaldır/istatistik
// ---------------------------------------------------------------------------
// stub yerleşimi (v6 — 30.11.2026; v5.2'nin saha-kanıtlı iskeleti + ÇEVRİMİÇİ
// AÇ/KAPA + İZLEME: önek ve mod ARTIK TELEM BLOĞUNDAN okunur — yeniden kurulum
// YOK, 4 baytlık veri yazımıyla anında mod değişimi; PG penceresi içinde bile):
//   TELEM (nt .data son sayfa slack'i — RW):
//     +0x00 seen  (qword) görülen TÜM NtOpenProcess çağrıları
//     +0x08 caught(qword) ENGELLENEN çağrılar (önek eşleşti + enforce)
//     +0x10 prefix(dword) engellenecek önek ('chea' LE) — AÇ/KAPA BURADAN
//     +0x14 mode  (dword) 0=izleme (hiç engelleme yok), 1=enforce
//     +0x18 son çağıran EPROCESS (qword)
//     +0x20 son erişim maskesi  (qword)
//   00: 65 4C 8B 1C 25 88 01 00 00  mov r11, gs:[0x188]      ; CurrentThread
//   09: 4F 8B 9B <procOff>          mov r11, [r11+procOff]   ; EPROCESS (4F! REX.R)
//   10: 49 BA <telemVa imm64>       mov r10, telemVa          ; R10 (argüman değil!)
//   1A: 4D 89 5A 18                 mov [r10+0x18], r11       ; çağıran EPROCESS
//   1E: 49 89 52 20                 mov [r10+0x20], rdx       ; erişim maskesi
//   22: F0 49 FF 02                 lock inc qword [r10]      ; SEEN (her çağrı)
//   26: 4C 89 D8                    mov rax, r11
//   29: 48 C1 E8 30                 shr rax, 0x30
//   2D: 48 85 C0                    test rax, rax
//   30: 74 29                       jz  passthru              ; hedef 0x5B
//   32: 45 8B 9B <nameOff>          mov r11d, [r11+nameOff]  ; ImageFileName
//   39: 45 81 CB 20 20 20 20        or r11d, 0x20202020       ; CB = or! (DB = sbb)
//   40: 41 8B 42 10                 mov eax, [r10+0x10]       ; ÖNEK (telem'den!)
//   44: 41 39 C3                    cmp r11d, eax
//   47: 75 12                       jne passthru              ; hedef 0x5B
//   49: 41 83 7A 14 01              cmp dword [r10+0x14], 1   ; MOD (telem'den!)
//   4E: 75 0B                       jne passthru              ; izleme modu → geç
//   50: F0 49 FF 4A 08              lock inc qword [r10+8]    ; CAUGHT
//   55: B8 22 00 00 C0              mov eax, 0xC0000022
//   5A: C3                          ret
//   5B: 48 B8 <orig imm64>          mov rax, orig              ; passthru (arglara dokunma)
//   65: FF E0                       jmp rax
//   67: toplam 0x67 bayt
// SAHA DERSLERİ (v3-v5.2): 4F (REX.R!) / CB (or) / [r9] YASAK (BSOD-1) /
// R8 YASAK (arg3! — v5.1 hatası) / R10 güvenli / rel8 = hedef-(rel8+1) /
// telem .text'te OLMAZ (RO) — .data slack'te. blockAll (24 bayt, kanıtlı):
// BOOT penceresinde ASLA (BSOD-2). PG: SSDT girdi yaması 0x109 verir
// (30.11: 3 bugcheck kaydı, param3=SSDT dizisi adresleri — stub hatası DEĞİL).
static void buildGuardStub(uint8_t* stub, uint32_t stubLen,
                           uint32_t procOff, uint32_t nameOff,
                           uint32_t prefixDword, uint64_t origFunc,
                           uint64_t telemVa, uint32_t blockAll)
{
    memset(stub, 0x90, stubLen);
    uint32_t o = 0;
    if (blockAll) {
        // mov r10,telem ; lock inc [r10] ; mov [r10+0x10],rdx ; mov eax,denied ; ret
        stub[o++] = 0x49; stub[o++] = 0xBA;
        *(uint64_t*)(stub + o) = telemVa; o += 8;
        stub[o++] = 0xF0; stub[o++] = 0x49; stub[o++] = 0xFF; stub[o++] = 0x02;
        stub[o++] = 0x49; stub[o++] = 0x89; stub[o++] = 0x52; stub[o++] = 0x10;
        stub[o++] = 0xB8; stub[o++] = 0x22; stub[o++] = 0x00; stub[o++] = 0x00; stub[o++] = 0xC0;
        stub[o++] = 0xC3;
        return;
    }
    // 00: mov r11, gs:[0x188]
    static const uint8_t a1[9] = {0x65,0x4C,0x8B,0x1C,0x25,0x88,0x01,0x00,0x00};
    memcpy(stub + o, a1, 9); o += 9;
    // 09: mov r11, [r11+procOff] — 4F (REX.R)! (4B = mov RBX idi — KÖK HATA)
    stub[o++] = 0x4F; stub[o++] = 0x8B; stub[o++] = 0x9B;
    *(uint32_t*)(stub + o) = procOff; o += 4;
    // 10: mov r10, telemVa — R10 (R8 = NtOpenProcess arg3'üydü — v5.1 hatası)
    stub[o++] = 0x49; stub[o++] = 0xBA;
    *(uint64_t*)(stub + o) = telemVa; o += 8;
    // 1A: mov [r10+0x18], r11   (son çağıran EPROCESS)
    stub[o++] = 0x4D; stub[o++] = 0x89; stub[o++] = 0x5A; stub[o++] = 0x18;
    // 1E: mov [r10+0x20], rdx   (son erişim maskesi)
    stub[o++] = 0x49; stub[o++] = 0x89; stub[o++] = 0x52; stub[o++] = 0x20;
    // 22: lock inc qword [r10]  (SEEN — her çağrı sayılır)
    stub[o++] = 0xF0; stub[o++] = 0x49; stub[o++] = 0xFF; stub[o++] = 0x02;
    // 26: mov rax, r11 ; shr rax,0x30 ; test rax,rax ; jz passthru(0x5B)
    stub[o++] = 0x4C; stub[o++] = 0x89; stub[o++] = 0xD8;
    stub[o++] = 0x48; stub[o++] = 0xC1; stub[o++] = 0xE8; stub[o++] = 0x30;
    stub[o++] = 0x48; stub[o++] = 0x85; stub[o++] = 0xC0;
    stub[o] = 0x74; stub[o + 1] = (uint8_t)(0x5B - (o + 2)); o += 2;  // jz passthru(0x5B)
    // 32: mov r11d, [r11+nameOff]
    stub[o++] = 0x45; stub[o++] = 0x8B; stub[o++] = 0x9B;
    *(uint32_t*)(stub + o) = nameOff; o += 4;
    // 39: or r11d, 0x20202020 (81 /1 = OR => ModRM CB; DB = SBB idi!)
    stub[o++] = 0x45; stub[o++] = 0x81; stub[o++] = 0xCB;
    *(uint32_t*)(stub + o) = 0x20202020; o += 4;
    // 40: mov eax, [r10+0x10] — ÖNEK ARTIK TELEM'DEN (anında aç/kapa!)
    stub[o++] = 0x41; stub[o++] = 0x8B; stub[o++] = 0x42; stub[o++] = 0x10;
    // 44: cmp r11d, eax ; jne passthru(0x5B)
    stub[o++] = 0x41; stub[o++] = 0x39; stub[o++] = 0xC3;
    stub[o] = 0x75; stub[o + 1] = (uint8_t)(0x5B - (o + 2)); o += 2;  // jne passthru(0x5B)
    // 49: cmp dword [r10+0x14], 1 — MOD (0=izleme, 1=enforce; telem'den!)
    stub[o++] = 0x41; stub[o++] = 0x83; stub[o++] = 0x7A; stub[o++] = 0x14; stub[o++] = 0x01;
    // 4E: jne passthru(0x5B) — izleme modunda kimse engellenmez
    stub[o] = 0x75; stub[o + 1] = (uint8_t)(0x5B - (o + 2)); o += 2;
    // 50: lock inc qword [r10+8] (CAUGHT) ; mov eax, ACCESS_DENIED ; ret
    // (ModRM 42! — 4A yazmistim: reg=001=/1=DEC'ti, sayaç DÜŞÜYORDU — 30.11 saha)
    stub[o++] = 0xF0; stub[o++] = 0x49; stub[o++] = 0xFF; stub[o++] = 0x42; stub[o++] = 0x08;
    stub[o++] = 0xB8; stub[o++] = 0x22; stub[o++] = 0x00; stub[o++] = 0x00; stub[o++] = 0xC0;
    stub[o++] = 0xC3;
    // 5B: passthru: mov rax, orig ; jmp rax  (RCX/RDX/R8/R9'A DOKUNMADIK)
    o = 0x5B;
    stub[o++] = 0x48; stub[o++] = 0xB8;
    *(uint64_t*)(stub + o) = origFunc; o += 8;
    stub[o++] = 0xFF; stub[o++] = 0xE0;
}

int VgGuardInstall(const VgGuardConfig* cfg, VgGuardState* out)
{
    if (!g_vg.initialized) return g_vg.lastError = VG_ERR_NOT_INIT;
    if (!cfg) return g_vg.lastError = VG_ERR_INVALID_PARAM;

    // kernel keşfi (gerekirse şimdi yap)
    if (!g_vg.kernelInit) {
        int rc = VgInitKernel(NULL, 0, NULL);
        if (rc != VG_OK) return rc;
    }
    const VgKernelInfo& K = g_vg.kernel;
    if (!K.ntBase || !K.ssdtArrayVa || !K.ntOpenProcessVa || !K.kernelCaveVa) {
        VGERR("GUARD", "Kernel zinciri eksik (nt/SSDT/magara) — kurulum iptal");
        return g_vg.lastError = VG_ERR_NOT_FOUND;
    }
    if (g_vg.guard.installed) {
        VGERR("GUARD", "Guard zaten kurulu — once vgGuardRemove");
        return g_vg.lastError = VG_ERR_ALREADY_INIT;
    }

    // 30.11.2026 saha kanıtı: CANLI yama güvenli — sıralama STUB ÖNCE, GİRDİ
    // SONRA olduğunda yarış yok (v5 günde 5 kez canlı kuruldu/kaldırıldı,
    // tek sorun çıkmadı). Askı sadece UYARI; zorunlu değil.
    if (!vmIsFrozen()) {
        VGWRN("GUARD", "VM calisiyor — canli kurulum (sira: stub once, girdi sonra)."
              " 30.11 kanitli: guvenli.");
    }

    // v5.1: telemetri için RW sayfa — nt .data sonu slack'i (.text RO!
    // saha dersleri: .text-içi telemetri = yazılamaz; .data slack = kernel
    // fault ile geri sayfalanır, konuk tarafı için sorun değil)
    uint64_t telemVa = K.dataSlackVa;
    if (!telemVa) {
        if (!kkFindDataSlack(K.ntBase, &telemVa)) {
            VGERR("GUARD", "nt .data slack bulunamadi — telemetri sayfasi yok");
            return g_vg.lastError = VG_ERR_NOT_FOUND;
        }
        g_vg.kernel.dataSlackVa = telemVa;
    }

    // ön ek (ilk 4 karakter, küçük harf)
    uint32_t prefix = 0x61656863;             // "chea" (cheatengine*)
    if (cfg->namePrefix[0]) {
        char p[5] = { 0, 0, 0, 0, 0 };
        for (int i = 0; i < 4 && cfg->namePrefix[i]; i++) {
            char c = cfg->namePrefix[i];
            if (c >= 'A' && c <= 'Z') c += 32;
            p[i] = c;
        }
        if (p[3]) prefix = (uint8_t)p[0] | ((uint8_t)p[1] << 8) |
                            ((uint8_t)p[2] << 16) | ((uint32_t)(uint8_t)p[3] << 24);
    }

    // telemetri bloğunu SIFIRLA + v6 kontrol alanlarını yaz (önek + mod=1)
    static const uint8_t zeros[0x28] = { 0 };
    if (VgWriteVirt(g_vg.systemDtb, telemVa, zeros, sizeof(zeros)) != VG_OK) {
        VGERR("GUARD", "Telemetri blogu (0x%llX) sifirlanamadi", telemVa);
        return g_vg.lastError = VG_ERR_WRITE_FAILED;
    }
    uint32_t ctrl[2] = { prefix, 1u };   // +0x10 önek, +0x14 mod (1=enforce)
    if (VgWriteVirt(g_vg.systemDtb, telemVa + 0x10, ctrl, sizeof(ctrl)) != VG_OK) {
        VGERR("GUARD", "Telemetri kontrol alanlari yazilamadi");
        return g_vg.lastError = VG_ERR_WRITE_FAILED;
    }

    // stub derle (v6: 0x67 bayt, telem stub DIŞINDA)
    uint8_t stub[0x67];
    buildGuardStub(stub, sizeof(stub), K.kthreadProcOff, K.eprocNameOff, prefix,
                   K.ntOpenProcessVa, telemVa, cfg->blockAll ? 1u : 0u);

    // mağaraya yaz + geri oku (STUB ÖNCE — girdi hâlâ orijinali gösteriyor)
    if (VgWriteVirt(g_vg.systemDtb, K.kernelCaveVa, stub, sizeof(stub)) != VG_OK) {
        VGERR("GUARD", "Stub magaraya yazilamadi");
        return g_vg.lastError = VG_ERR_WRITE_FAILED;
    }
    uint8_t back[0x67];
    if (!krdv(K.kernelCaveVa, back, sizeof(back)) ||
        memcmp(back, stub, sizeof(stub)) != 0) {
        VGERR("GUARD", "Stub geri okuma dogrulamasi BASARISIZ — SSDT dokunulmadi");
        return g_vg.lastError = VG_ERR_WRITE_FAILED;
    }
    VGINF("GUARD", "Stub magaraya yazildi ve geri okundu (0x%llX, %zu bayt)",
          K.kernelCaveVa, sizeof(stub));

    // SSDT girdisini yamala (v1.6: girdi genişliği kadar bayt — 4 baytlık
    // derlemelerde komşu girdiyi BOZMA; 8 baytlıkta atomik qword yazımı)
    uint32_t esz = K.ssdtEntrySize ? K.ssdtEntrySize : 8;
    uint64_t entryVa = K.ssdtArrayVa + (uint64_t)esz * K.openProcessIndex;
    uint64_t orig = 0;
    if (esz == 4) {
        uint32_t o32 = 0;
        if (!krdv(entryVa, &o32, 4)) {
            VGERR("GUARD", "SSDT girdisi okunamadi (0x%llX)", entryVa);
            return g_vg.lastError = VG_ERR_READ_FAILED;
        }
        orig = o32;
    } else {
        if (!krd8(entryVa, &orig)) {
            VGERR("GUARD", "SSDT girdisi okunamadi (0x%llX)", entryVa);
            return g_vg.lastError = VG_ERR_READ_FAILED;
        }
    }
    // Win10 SSDT girdi kodlaması: (func - ssdtBase) << 4 | stackArgCount
    // v1.6: 4 baytlık girdilerde ofset İŞARETLİDİR (movsxd + sar) — mağara
    // dizinin altındaysa negatif delta geçerli; tek şart: 32 bite sığıp
    // işaret-genletmesiyle birebir geri çözülmeli.
    uint64_t delta = K.kernelCaveVa - K.ssdtArrayVa;   // int64 (negatif olabilir)
    uint64_t newEntry = ((delta << 4) | (orig & 0xF));
    if (esz == 4) {
        uint32_t enc32 = (uint32_t)(newEntry & 0xFFFFFFFFull);
        if (((int64_t)(int32_t)enc32 >> 4) != (int64_t)delta) {
            VGERR("GUARD", "magara uzakligi 4 baytlik isaretli girdiye sigmiyor"
                  " (delta=%lld)", (long long)(int64_t)delta);
            return g_vg.lastError = VG_ERR_INVALID_PARAM;
        }
        newEntry = enc32;
    }
    if (VgWriteVirt(g_vg.systemDtb, entryVa, &newEntry, esz) != VG_OK) {
        VGERR("GUARD", "SSDT girdisi YAZILAMADI");
        return g_vg.lastError = VG_ERR_WRITE_FAILED;
    }
    uint64_t chk = 0;
    if (esz == 4) {
        uint32_t c32 = 0;
        if (krdv(entryVa, &c32, 4)) chk = c32;
    } else {
        krd8(entryVa, &chk);
    }
    if (chk != newEntry) {
        // geri al
        VgWriteVirt(g_vg.systemDtb, entryVa, &orig, esz);
        VGERR("GUARD", "SSDT geri okuma dogrulamasi basarisiz — yama geri alindi");
        return g_vg.lastError = VG_ERR_WRITE_FAILED;
    }

    g_vg.guard.stubVa        = K.kernelCaveVa;
    g_vg.guard.dataVa        = telemVa;          // v5.1: .data slack (stub DIŞINDA)
    g_vg.guard.ssdtEntryVa   = entryVa;
    g_vg.guard.originalEntry = orig;
    g_vg.guard.index         = K.openProcessIndex;
    g_vg.guard.entrySize     = esz;
    g_vg.guard.installed     = 1;
    if (out) *out = g_vg.guard;

    VGINF("GUARD", "KURULDU: SSDT[%u] @0x%llX (%u bayt girdi): 0x%llX -> 0x%llX"
          " (stub 0x%llX)", K.openProcessIndex, entryVa, esz, orig, newEntry, K.kernelCaveVa);
    VGINF("GUARD", "Telemetri blogu: 0x%llX (.data slack; sayac @+0, son cagiran"
          " EPROCESS @+8, son erisim maskesi @+16)", telemVa);
    return VG_OK;
}

int VgGuardRemove(uint64_t* blockedOut)
{
    if (!g_vg.guard.installed) return g_vg.lastError = VG_ERR_NOT_FOUND;

    // istatistiği yakala (kaldırmadan önce)
    VgGuardStats gs; ZeroMemory(&gs, sizeof(gs));
    VgGuardGetStats(&gs);
    if (blockedOut) *blockedOut = gs.blockedCount;

    // 30.11.2026 saha kanıtı: girdi geri-yazımı TEK atomik yazımdır; canlı
    // sistemde 5 kez sorunsuz yapıldı. Askı sadece uyarı.
    if (!vmIsFrozen()) {
        VGWRN("GUARD", "VM calisiyor — canli girdi geri-yazimi (kanitli guvenli).");
    }

    uint64_t orig = g_vg.guard.originalEntry;
    uint32_t esz = g_vg.guard.entrySize ? g_vg.guard.entrySize : 8;
    if (VgWriteVirt(g_vg.systemDtb, g_vg.guard.ssdtEntryVa, &orig, esz) != VG_OK) {
        VGERR("GUARD", "SSDT geri yazma BASARISIZ — guard halen kurulu!");
        return g_vg.lastError = VG_ERR_WRITE_FAILED;
    }
    uint64_t chk = 0;
    if (esz == 4) {
        uint32_t c32 = 0;
        if (krdv(g_vg.guard.ssdtEntryVa, &c32, 4)) chk = c32;
    } else {
        krd8(g_vg.guard.ssdtEntryVa, &chk);
    }
    if (chk != orig) {
        VGERR("GUARD", "SSDT geri okuma uyusmuyor (0x%llX != 0x%llX)", chk, orig);
        return g_vg.lastError = VG_ERR_WRITE_FAILED;
    }

    // stub'u temizle (ölü dolguya dön)
    uint8_t zeros[0x68];
    ZeroMemory(zeros, sizeof(zeros));
    VgWriteVirt(g_vg.systemDtb, g_vg.guard.stubVa, zeros, sizeof(zeros));

    VGINF("GUARD", "KALDIRILDI: SSDT[%u] orijinale dondu (0x%llX), magara temizlendi",
          g_vg.guard.index, orig);
    g_vg.guard.installed = 0;
    return VG_OK;
}

// v6: telem sayfası misafir BOŞTAYKEN standby/transition'a inebilir —
// host tarafı VA okuması o an PTE-geçersiz görür ama VERİ RAM'DEDİR.
// Çözüm: gevşek tek-VA yürüyüşü — PTE present VEYA transition (bit 11) ise
// PFN geçerli; doğrudan FİZİKSEL oku (pteReadable mantığı — vg_pagewalk.cpp).
static bool telemPhys(uint64_t va, uint64_t* gpaOut)
{
    uint64_t pml4e, pdpte, pde, pte;
    uint64_t base = g_vg.systemDtb & ~0xFFFull;
    if (!VgReadPhys64(base + 8 * ((va >> 39) & 0x1FF), &pml4e) || !(pml4e & 1)) return false;
    uint64_t m = 0x000FFFFFFFFFF000ull;
    if (!VgReadPhys64((pml4e & m) + 8 * ((va >> 30) & 0x1FF), &pdpte) || !(pdpte & 1)) return false;
    if (pdpte & 0x80) return false;                      // 1 GB yaprak — bekleme
    if (!VgReadPhys64((pdpte & m) + 8 * ((va >> 21) & 0x1FF), &pde) || !(pde & 1)) return false;
    if (pde & 0x80) return false;                        // 2 MB yaprak — bekleme
    if (!VgReadPhys64((pde & m) + 8 * ((va >> 12) & 0x1FF), &pte)) return false;
    bool present = (pte & 1) != 0;
    bool transition = (pte & 0x800) && !(pte & 0x400) && (pte & m);  // bit11 + proto değil + PFN
    if (!present && !transition) return false;
    *gpaOut = (pte & m) | (va & 0xFFF);
    return true;
}

static bool telemRead(uint64_t va, uint64_t blk[5])
{
    uint64_t gpa = 0;
    if (!telemPhys(va, &gpa)) return false;
    return VgReadPhys(gpa, blk, 40) == VG_OK;            // telem 40 bayt, tek sayfa
}

static bool telemWriteDword(uint64_t va, uint32_t val)
{
    uint64_t gpa = 0;
    if (!telemPhys(va, &gpa)) return false;
    if (VgWritePhys(gpa, &val, 4) != VG_OK) return false;
    uint32_t chk = 0;
    return VgReadPhys(gpa, &chk, 4) == VG_OK && chk == val;
}

// v6 ÇAPRAZ SÜREÇ API: guard KURAN süreç dışından (state dosyasındaki telemVa
// ile) oku/yaz — DLL iç 'installed' durumuna bağımlı DEĞİL (o yalnız kuran
// süreçte dolu; diğer süreçlerde sessizce 0 dönüyordu — 30.11 saha dersi!)
static int telemParse(const uint64_t blk[5], VgGuardStats* out)
{
    out->seenCount        = blk[0];
    out->blockedCount     = blk[1];
    out->prefixDword      = (uint32_t)(blk[2] & 0xFFFFFFFFull);
    out->mode             = (uint32_t)(blk[2] >> 32);
    out->lastCallerEprocess = blk[3];
    out->lastDesiredAccess  = blk[4];
    return VG_OK;
}

int VgGuardReadTelem(uint64_t telemVa, VgGuardStats* out)
{
    if (!out || !telemVa) return VG_ERR_INVALID_PARAM;
    if (!g_vg.systemDtb) return VG_ERR_NOT_INIT;
    uint64_t blk[5] = { 0, 0, 0, 0, 0 };
    bool ok = krdv(telemVa, blk, 40);
    if (!ok || (!blk[0] && !blk[2])) {          // standby/boş → gevşek yürüyüş
        ZeroMemory(blk, sizeof(blk));
        telemRead(telemVa, blk);
    }
    return telemParse(blk, out);
}

int VgGuardSetMode2(uint64_t telemVa, uint32_t mode)
{
    if (!telemVa) return VG_ERR_INVALID_PARAM;
    if (!telemWriteDword(telemVa + 0x14, mode ? 1u : 0u)) return VG_ERR_WRITE_FAILED;
    return VG_OK;
}

int VgGuardSetPrefix2(uint64_t telemVa, const char* prefix)
{
    if (!telemVa || !prefix || !prefix[0]) return VG_ERR_INVALID_PARAM;
    uint32_t p = 0;
    for (int i = 0; i < 4 && prefix[i]; i++) {
        char c = prefix[i];
        if (c >= 'A' && c <= 'Z') c += 32;
        p |= (uint32_t)(uint8_t)c << (8 * i);
    }
    if (!telemWriteDword(telemVa + 0x10, p)) return VG_ERR_WRITE_FAILED;
    return VG_OK;
}

int VgGuardGetStats(VgGuardStats* out)
{
    if (!out) return VG_ERR_INVALID_PARAM;
    ZeroMemory(out, sizeof(*out));
    if (!g_vg.guard.installed) return g_vg.lastError = VG_ERR_NOT_FOUND;
    uint64_t blk[5] = { 0, 0, 0, 0, 0 };
    // v6 telem düzeni: seen(0) caught(8) prefix+mode(0x10) caller(0x18) access(0x20)
    // telem sayfası (.data slack) misafir BOŞTAYKEN standby'a inebilir — konuk
    // tarafı için sorun değil (kernel fault geri saypalar) ama bizim VA okumamız
    // PTE-geçersiz görür. ÇÖZÜM: +0x28'e (kullanılmayan slot; stub hiç dokunmaz)
    // bir "ping" YAZ — yazma fault'u sayfayı anında geri çağırır, sonra oku.
    uint64_t ping = GetTickCount64();
    VgWriteVirt(g_vg.systemDtb, g_vg.guard.dataVa + 0x28, &ping, 8);
    for (int t = 0; t < 4; t++) {
        if (krdv(g_vg.guard.dataVa, blk, 40) && (blk[0] || blk[2] || t == 3))
            break;
        // v6: VA yolu boş döndü (sayfa standby) → gevşek yürüyüş + fiziksel oku
        if (telemRead(g_vg.guard.dataVa, blk) && (blk[0] || blk[2]))
            break;
        Sleep(150);
    }
    if (!blk[0] && !blk[2])                 // son çare: yine dene (fiziksel)
        telemRead(g_vg.guard.dataVa, blk);
    out->seenCount        = blk[0];   // görülen TÜM çağrılar
    out->blockedCount     = blk[1];   // engellenenler (önek + enforce)
    out->prefixDword      = (uint32_t)(blk[2] & 0xFFFFFFFFull);
    out->mode             = (uint32_t)(blk[2] >> 32);
    out->lastCallerEprocess = blk[3];
    out->lastDesiredAccess = blk[4];
    return VG_OK;
}

// ---------------------------------------------------------------------------
// v6: ÇEVRİMİÇİ AÇ/KAPA — yeniden kurulum YOK, telem bloğuna 4 bayt yaz.
//   mode: 0 = İZLEME (hiç engelleme yok, her çağrı loglanır/sayılır)
//         1 = ENFORCE (önek eşleşenler ACCESS_DENIED alır)
//   prefix: 1-4 karakter ('chea' = CE ailesi; 'zzzz' = hiç kimseyle eşleşmez)
// ÇAĞRI ANINDA etkilidir (stub önek/mode'u HER çağrıda telem'den okur).
// ---------------------------------------------------------------------------
int VgGuardSetMode(uint32_t mode)
{
    if (!g_vg.guard.installed) return g_vg.lastError = VG_ERR_NOT_FOUND;
    uint32_t v = mode ? 1u : 0u;
    if (VgWriteVirt(g_vg.systemDtb, g_vg.guard.dataVa + 0x14, &v, 4) != VG_OK)
        return g_vg.lastError = VG_ERR_WRITE_FAILED;
    uint32_t chk = 0;
    if (!krdv(g_vg.guard.dataVa + 0x14, &chk, 4) || chk != v)
        return g_vg.lastError = VG_ERR_WRITE_FAILED;
    VGINF("GUARD", "Mod cevirildi: %s (0x%llX+0x14 = %u)",
          mode ? "ENFORCE (engelle acik)" : "IZLEME (engelleme yok)",
          g_vg.guard.dataVa, v);
    return VG_OK;
}

int VgGuardSetPrefix(const char* prefix)
{
    if (!g_vg.guard.installed) return g_vg.lastError = VG_ERR_NOT_FOUND;
    if (!prefix || !prefix[0]) return g_vg.lastError = VG_ERR_INVALID_PARAM;
    uint32_t p = 0;
    for (int i = 0; i < 4 && prefix[i]; i++) {
        char c = prefix[i];
        if (c >= 'A' && c <= 'Z') c += 32;
        p |= (uint32_t)(uint8_t)c << (8 * i);
    }
    if (VgWriteVirt(g_vg.systemDtb, g_vg.guard.dataVa + 0x10, &p, 4) != VG_OK)
        return g_vg.lastError = VG_ERR_WRITE_FAILED;
    uint32_t chk = 0;
    if (!krdv(g_vg.guard.dataVa + 0x10, &chk, 4) || chk != p)
        return g_vg.lastError = VG_ERR_WRITE_FAILED;
    VGINF("GUARD", "Onek degisti: '%c%c%c%c' (0x%08X)",
          (char)(p & 0xFF), (char)((p >> 8) & 0xFF),
          (char)((p >> 16) & 0xFF), (char)((p >> 24) & 0xFF), p);
    return VG_OK;
}

