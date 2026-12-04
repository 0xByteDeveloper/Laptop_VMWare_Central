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
// v2.6 MOTOR KİLİDİ (02.12 saha çöküşünün dersi): iki op thread'i aynı anda
// motora girerse (KURTARMA düğmesi ile çift op → 12:53:29/12:54:40) bir
// thread'in vgInit/vgShutdown mod geçişi diğerinin rdV/wrV'siyle yarışır →
// bozuk .vmem yazısı → vmware-vmx 0xc0000005 (12:54:49 vmware-0.log kanıtı).
// Artık TÜM motor erişimi bu kilitten geçer (CRITICAL_SECTION aynı thread
// içinde yeniden girilebilir — op thread'i içindeki hjRun rdV'leri serbest).
static CRITICAL_SECTION g_engineCs;
struct EngLock { EngLock(){ EnterCriticalSection(&g_engineCs); } ~EngLock(){ LeaveCriticalSection(&g_engineCs); } };

// ---- v2.9: kendi sayfa yuruyusumuz (motor yedegi) ----
// Kanit (02.12 17:31 uzak adli): ntdll BASE sayfasi (MZ) OK ama BITISIK .text
// sayfasi FAIL; KUSER_SHARED_DATA OK. Motorun vgVirt2Phys yuruyusu yalniz
// P=1 (Present) donanim PTE'lerini cozumluyor; atil konukta calisma setinden
// atilmis sayfalar GECIS PTE'siyle (bit11=1, P=0, kare RAM'de) temsil edilir →
// motor 'sayfa yok' der. Bu yuruyus: P=1 + buyuk sayfa (1GB/2MB) + gecis
// (T=1) + prototype (bit10=1: proto PTE'yi vgGetSystemDtb ile oku) cozumler.
static uint64_t g_sysDtb = 0;            // system DTB (vgGetSystemDtb, tembel)
static uint64_t g_awPteDiag = 0;         // ilk dusen/yerine getirilen PTE (tani)
static volatile LONG g_awRdFb = 0;        // rdV yedek yolu kullanim sayaci
static bool awVa2Gpa(uint64_t dtb, uint64_t va, uint64_t* gpaOut, int depth);  // ileri bildirim
static bool rdP(uint64_t gpa, void* buf, uint32_t len);                        // ileri bildirim (v2.9)
static bool wrP(uint64_t gpa, const void* buf, uint32_t len);                  // ileri bildirim (v2.9)

static bool rdV(uint64_t dtb, uint64_t va, void* buf, uint32_t len)
{
    if (!vgReadVirt) return false;
    EngLock L;
    if (vgReadVirt(dtb, va, buf, len) == 0) return true;
    // v2.9 yedegi: kendi yuruyusumuz (gecis/prototype PTE) + rdP — sayfa sayfa;
    // herhangi bir sayfa cozumlenemezse false (eski tum-veya-hic davranisi).
    InterlockedIncrement(&g_awRdFb);
    uint8_t* p = (uint8_t*)buf;
    uint32_t done = 0;
    while (done < len) {
        uint32_t page = 0x1000 - (uint32_t)((va + done) & 0xFFF);
        if (!page) page = 0x1000;
        uint32_t n = (len - done < page) ? (len - done) : page;
        uint64_t gpa = 0;
        if (!awVa2Gpa(dtb, va + done, &gpa, 0) || !rdP(gpa, p + done, n)) return false;
        done += n;
    }
    return true;
}
static bool wrV(uint64_t dtb, uint64_t va, const void* buf, uint32_t len)
{
    if (!vgWriteVirt) return false;
    EngLock L;
    if (vgWriteVirt(dtb, va, buf, len) == 0) return true;
    // v2.9 yedegi: yazma da ayni yuruyusle (magara/frame yamalari gecis
    // sayfalarina da degmeli — VM askidayken yazmak guvenli)
    uint8_t* p = (uint8_t*)buf;
    uint32_t done = 0;
    while (done < len) {
        uint32_t page = 0x1000 - (uint32_t)((va + done) & 0xFFF);
        if (!page) page = 0x1000;
        uint32_t n = (len - done < page) ? (len - done) : page;
        uint64_t gpa = 0;
        if (!awVa2Gpa(dtb, va + done, &gpa, 0) || !wrP(gpa, p + done, n)) return false;
        done += n;
    }
    return true;
}
static bool rdP(uint64_t gpa, void* buf, uint32_t len)
{ if (!vgReadPhys) return false; EngLock L; return vgReadPhys(gpa, buf, len) == 0; }
static bool wrP(uint64_t gpa, const void* buf, uint32_t len)
{ if (!vgWritePhys) return false; EngLock L; return vgWritePhys(gpa, buf, len) == 0; }
static bool awVa2Gpa(uint64_t dtb, uint64_t va, uint64_t* gpaOut, int depth);   // v2.9.21 ileri bildirim
static bool v2pOK(uint64_t dtb, uint64_t va)
{
    { EngLock L; uint64_t g; if (vgVirt2Phys && vgVirt2Phys(dtb, va, &g) == 0) return true; }
    // v2.9.21 (21:52 saha: frame taramasi 0 — hedefin PTE gorunumu kiprilik;
    // motor yalniz P=1 kabul eder, gecis sayfasini reddeder). Kendi yuruyusumuz
    // (gecis + prototip + buyuk sayfa) — paylasik ntdll sayfalari geciste durur.
    uint64_t g2 = 0;
    return awVa2Gpa(dtb, va, &g2, 0);
}

// v2.9: dtb ile VA -> GPA. depth=0 normal; proto PTE takibi icin 1.
static bool awVa2Gpa(uint64_t dtb, uint64_t va, uint64_t* gpaOut, int depth)
{
    uint64_t pml4i = (va >> 39) & 0x1FF, pdpti = (va >> 30) & 0x1FF,
             pdi    = (va >> 21) & 0x1FF, pti    = (va >> 12) & 0x1FF;
    uint64_t e = 0, t = 0;
    if (!rdP(dtb + pml4i * 8, &e, 8) || !(e & 1)) return false;
    t = e & 0x000FFFFFFFFFF000ull;
    if (!rdP(t + pdpti * 8, &e, 8) || !(e & 1)) return false;
    if (e & 0x80) { *gpaOut = (e & 0x000FFFFFFFFFF000ull) + (va & 0x3FFFFFFFull); return true; }  // 1GB
    t = e & 0x000FFFFFFFFFF000ull;
    if (!rdP(t + pdi * 8, &e, 8) || !(e & 1)) return false;
    if (e & 0x80) { *gpaOut = (e & 0x000FFFFFFFFFF000ull) + (va & 0x1FFFFFull); return true; }    // 2MB
    t = e & 0x000FFFFFFFFFF000ull;
    uint64_t pte = 0;
    if (!rdP(t + pti * 8, &pte, 8)) return false;
    if (pte & 1) { *gpaOut = (pte & 0x000FFFFFFFFFF000ull) + (va & 0xFFF); return true; }
    bool trans = (pte >> 11) & 1, proto = (pte >> 10) & 1;
    uint64_t frame = pte & 0x000FFFFFFFFFF000ull;
    if (trans && !proto && frame) {                                   // gecis: kare RAM'de
        if (!g_awPteDiag) g_awPteDiag = pte;
        *gpaOut = frame + (va & 0xFFF);
        return true;
    }
    if (proto && !trans && frame && depth == 0) {                     // prototype: proto PTE'yi izle
        if (!g_sysDtb && vgGetSystemDtb) g_sysDtb = vgGetSystemDtb();
        if (g_sysDtb) {
            uint64_t pg = 0, pte2 = 0;
            if (awVa2Gpa(g_sysDtb, frame, &pg, 1) && rdP(pg, &pte2, 8)) {
                if ((pte2 & 1) && (pte2 & 0x000FFFFFFFFFF000ull)) {
                    if (!g_awPteDiag) g_awPteDiag = pte;
                    *gpaOut = (pte2 & 0x000FFFFFFFFFF000ull) + (va & 0xFFF);
                    return true;
                }
                if (((pte2 >> 11) & 1) && (pte2 & 0x000FFFFFFFFFF000ull)) {
                    if (!g_awPteDiag) g_awPteDiag = pte;
                    *gpaOut = (pte2 & 0x000FFFFFFFFFF000ull) + (va & 0xFFF);
                    return true;
                }
            }
        }
    }
    if (!g_awPteDiag) g_awPteDiag = pte;
    return false;
}

// v2.9.8: va'nin PT girdisindeki NX bitini (63) sondur — stack cave'deki kabuk
// kodu resume'da calissin (stack sayfasi RW'dir; NX acik kalirsa thread
// STATUS_ACCESS_VIOLATION ile coker). Donus: basari. 2MB buyuk sayfada PT yoktur
// (stack sayfalari 4KB'dir) → false.
static bool awClearNx(uint64_t dtb, uint64_t va)
{
    uint64_t pml4i = (va >> 39) & 0x1FF, pdpti = (va >> 30) & 0x1FF,
             pdi    = (va >> 21) & 0x1FF, pti    = (va >> 12) & 0x1FF;
    uint64_t e = 0, t = 0;
    EngLock L;
    if (!rdP(dtb + pml4i * 8, &e, 8) || !(e & 1)) return false;
    t = e & 0x000FFFFFFFFFF000ull;
    if (!rdP(t + pdpti * 8, &e, 8) || !(e & 1)) return false;
    t = e & 0x000FFFFFFFFFF000ull;
    if (!rdP(t + pdi * 8, &e, 8) || !(e & 1)) return false;
    if (e & 0x80) return false;                    // 2MB buyuk sayfa — PT yok
    t = e & 0x000FFFFFFFFFF000ull;
    uint64_t pteGpa = t + pti * 8, pte = 0;
    if (!rdP(pteGpa, &pte, 8) || !(pte & 1)) return false;
    if (!(pte & 0x8000000000000000ull)) return true;   // NX zaten kapali
    pte &= ~0x8000000000000000ull;
    if (!wrP(pteGpa, &pte, 8)) return false;
    uint64_t chk = 0;
    return rdP(pteGpa, &chk, 8) && !(chk & 0x8000000000000000ull);
}

// v2.8 (02.12 16:52 saha dersi): motor vgReadVirt buyuk bloklari tek cagrada
// okumuyor (kanit: SSN taramasi 64KB x 17 parca = 17 okuma hatasi = 0 stub;
// ayni oturumda <=4KB okumalar + 1MB FIZIKSEL okumalar sorunsuz). Export
// dizileri (~10KB) de dustu -> isimler cozulemedi -> tier-0 (kendinden uyanan)
// thread secimi dustu -> yanlis frame -> VirtualAlloc=0x0. Cozum: okumalari
// TEK SAYFAYI ASMAYAN parcalara bol (sayfa siniri + 4096 ikisi de garanti);
// hatali parca SIFIR doldurulur (aranan desen sifirdan olusamaz) ve donus
// degeri basarisiz PARCA sayisidir.
static uint32_t rdVPages(uint64_t dtb, uint64_t va, void* buf, uint32_t len)
{
    uint8_t* p = (uint8_t*)buf;
    uint32_t done = 0, fails = 0;
    while (done < len) {
        uint32_t page = 0x1000 - (uint32_t)((va + done) & 0xFFF);   // sayfada kalan
        if (!page) page = 0x1000;
        uint32_t n = (len - done < page) ? (len - done) : page;
        if (!rdV(dtb, va + done, p + done, n)) { fails++; memset(p + done, 0, n); }
        done += n;
    }
    return fails;
}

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
#define CM_MAX_PROCS 1024          // (bölüm 3'te de kullanılır — erken tanım)
static void ensureDtb(void)
{
    if (!vgGetSystemDtb || vgGetSystemDtb()) return;
    // ESKİ DERS: burada 16 girişlik tampon vardı → motor "Tampon kucuk: 16 / 61
    // surec donduruldu" uyarısı basıyordu (işlevsel zararı yoktu ama şüphe uyandırıyordu)
    static VgProcess tmp[CM_MAX_PROCS]; uint32_t n = 0;
    if (vgScanProcs && vgScanProcs(tmp, CM_MAX_PROCS, &n) == 0 && n)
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
    // v2.8: export dizileri ~10KB olabilir — 4KB sayfalarla oku (tek rdV cagrinda
    // 4096 bayt siniri; 16:52 sahasinda nFuncs*4 tek okuma hep dustu)
    if (funcs && names && ords
        && rdVPages(dtb, ntdllBase + aFuncs, funcs, nFuncs * 4) == 0
        && rdVPages(dtb, ntdllBase + aNames, names, nNames * 4) == 0
        && rdVPages(dtb, ntdllBase + aOrds, ords, nNames * 2) == 0) {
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
    // v2.4: üç kipin kalıntısı da tanınır — jmp-rax/callFull: mov rcx(48 B9)+mov rdx(48 BA @10);
    // useCallSeq (MOVE kipi: sub rsp,0x28): mov rcx(48 B9)+48 83 EC @10
    return b[0]==0x48 && b[1]==0xB9 && b[10]==0x48 &&
           (b[11]==0xBA || (b[11]==0x83 && b[12]==0xEC));
}

// exec mağarası: exec bölüm sonu sıfır-dolgu boşluğu (shellcode buraya)
// v2.4: minCave — op'a göre asgari mağara (move: 0x60 = shellcode 52B + thunk;
// msgbox/calluser: 0x260 = metin/yuva alanı). PASS-3: bölüm-sonu slack'i
// yetmeyen küçük ikililerde (Test_64.exe saha kanıtı 01.12 15:52: slack
// 0x60-0x25F → [6] HATA) exec bölümün İÇİNDEKİ 00/CC ölü-dolgu koşularını
// tara — yalnız tercih edilen modülde (canlı modda okuma maliyeti) ve yalnız
// küçük asgari isteyen op'larda; kendi 52 baytlık kalıntımız da yeniden kullanılır.
static bool cuFindCave(uint64_t dtb, const CuModule* mods, int nMods, const char* prefer,
                       uint64_t* caveOut, uint32_t* caveLenOut, char* ownerOut,
                       uint64_t caveForce = 0, uint32_t minCave = 0x260)
{
    if (minCave < 0x40) minCave = 0x40;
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
                if (slack < minCave) continue;
                uint64_t slackVa = mod.base + vaddr + vsize;
                uint64_t cave = (slackVa + 15) & ~15ull;
                if (cave + (minCave - 0x10) > slackVa + slack) continue;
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
    // ---- v2.4 PASS-3: exec bölüm İÇİ ölü-dolgu koşusu (yalnız tercih edilen modül) ----
    if (prefer && minCave <= 0x80) {
        for (int m = 0; m < nMods; m++) {
            const CuModule& mod = mods[m];
            if (_stricmp(mod.name, prefer) != 0) continue;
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
                if (!vsize || vaddr + vsize > mod.size) continue;
                uint32_t span = vsize < 0x40000 ? vsize : 0x40000;
                uint8_t* buf = (uint8_t*)HeapAlloc(GetProcessHeap(), 0, span);
                if (!buf) continue;
                // v2.8: 4KB sayfalarla oku; hatali sayfa = sifir doldugunda yanlis
                // 'olumlu dolgu' magarasi uretmemesi icin hata varsa bu bolum atlanir
                bool got = rdVPages(dtb, mod.base + vaddr, buf, span) == 0;
                if (got) {
                    uint32_t need = minCave + 0x10;
                    // (a) kendi kalıntımız: hizalı ofisteki 52 baytlık imza — yeniden kullan
                    for (uint32_t off = 0; off + 52 <= span; off += 16) {
                        if (cuIsOurShellcode(buf + off)) {
                            *caveOut = mod.base + vaddr + off;
                            *caveLenOut = (uint32_t)(span - off);
                            if (ownerOut) { strncpy(ownerOut, mod.name, 39); ownerOut[39] = 0; }
                            HeapFree(GetProcessHeap(), 0, buf);
                            return true;
                        }
                    }
                    // (b) 00/CC ölü-dolgu koşusu
                    uint32_t run = 0;
                    for (uint32_t i = 0; i <= span; i++) {
                        if (i < span && (buf[i] == 0x00 || buf[i] == 0xCC)) { run++; continue; }
                        if (run >= need) {
                            uint64_t runVa = mod.base + vaddr + i - run;
                            uint64_t cave = (runVa + 15) & ~15ull;
                            if (cave + need <= runVa + run) {
                                *caveOut = cave;
                                *caveLenOut = (uint32_t)(runVa + run - cave);
                                if (ownerOut) { strncpy(ownerOut, mod.name, 39); ownerOut[39] = 0; }
                                HeapFree(GetProcessHeap(), 0, buf);
                                return true;
                            }
                        }
                        run = 0;
                    }
                }
                HeapFree(GetProcessHeap(), 0, buf);
            }
            break;   // yalnız tercih edilen modülde ara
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
static void uiLog(const char* fmt, ...);   // v2.9.7 ileri bildirim (bölüm 5-6'dan tanı satırları)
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
    int giRc = vgGetInfo ? vgGetInfo(&info) : -99;
    if (giRc != 0) {
        uiLog("[hj5] HATA: vgGetInfo rc=%d — GPA bolge listesi yok (motor dosya modunda mi?)", giRc);
        return -1;
    }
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
                // v2.9.23 (21:56 saha: 2048 MB tarandi ama 0 aday — hedefin PTE
                // gorunumu PAGEFILE'a kiprilmisti): RIP sayfasi PAYLASIK ntdll/win32u
                // stub blogu — hedefin gorunumuyle cozunmuyorsa SICAK gorunumlu
                // sistem sureclerinin dtb'siyle dene (csrss'in calisma kumesinde
                // P=1 durur; 21:44 saha: MZ csrss/sihost'tan OK, explorer'dan HATA).
                bool ripOK = v2pOK(p->dtb, rip);
                if (!ripOK) {
                    for (uint32_t k = 0; k < (uint32_t)g_nProcs && !ripOK; k++) {
                        if (g_procs[k].dtb == p->dtb) continue;
                        if (_stricmp(g_procs[k].name, "csrss.exe") &&
                            _stricmp(g_procs[k].name, "sihost.exe") &&
                            _stricmp(g_procs[k].name, "winlogon.exe")) continue;
                        ripOK = v2pOK(g_procs[k].dtb, rip);
                    }
                }
                if (!ripOK) continue;
                CuFrame& f = out[n];
                f.rip = rip; f.rsp = rsp; f.eflags = efl;
                f.ripSlotGpa = rg.gpaStart + off + i;
                f.rspSlotGpa = f.ripSlotGpa + 24;
                f.ripInNtdll  = ntdllBase  && rip >= ntdllBase  && rip < ntdllEnd;
                f.ripInWin32u = win32uBase && rip >= win32uBase && rip < win32uEnd;
                f.ntName[0] = 0;
                uint8_t sb[2] = {0, 0};
                bool ok2 = rdV(p->dtb, rip - 2, sb, 2);
                f.syscallVerified = ok2 && sb[0] == 0x0F && sb[1] == 0x05;
                // v2.9.9 tani: aday cerceveler log'a (19:44 saha: 1 aday, dogrulama
                // dustu — RIP nerede, okunabildi mi, 0F05/CD2E mi gorelim)
                if (n < 8)
                    uiLog("[hj5] aday: rip=0x%llX rsp=0x%llX efl=0x%llX dogrulama=%s ok2=%d b=%02X %02X%s%s",
                          (unsigned long long)rip, (unsigned long long)rsp,
                          (unsigned long long)efl, f.syscallVerified ? "OK" : "YOK",
                          ok2, sb[0], sb[1],
                          f.ripInNtdll ? " ntdll" : "", f.ripInWin32u ? " win32u" : "");
                n++;
            }
        }
    }
    HeapFree(GetProcessHeap(), 0, buf);
    printf("[5] Tarama: %llu MB, %d aday cerceve (hedef DTB filtresiyle)\n",
           (unsigned long long)(total >> 20), n);
    // v2.9.7: uzaktan tanı — konsol satırları UI log'una da düşsün (19:29 saha:
    // hijack rc=1 1 saniyede dustu, hangi asamanin oldugunu log gosteremiyordu)
    uiLog("[hj5] KTRAP tarama: %u GPA bolgesi, %llu MB, %d aday cerceve",
          info.gpaRangeCount, (unsigned long long)(total >> 20), n);
    return n;
}

// ============================================================================
// 6. HIJACK MOTORU — adım 6-9 (call/windows/move ortak omurgası)
// ============================================================================
struct HjArgs {
    uint64_t fnVa;              // çağrılacak fonksiyon (call/move)
    uint64_t rcxV, rdxV, r8V, r9V;
    bool     useCallSeq;        // true: sub rsp/call/add rsp/ret; false: jmp rax
    bool     callFull;          // v1.6: 4 arg + call + (storeRax) + ret — dönen değeri okumak için
    bool     storeRax;          // v1.6: çağrıdan sonra RAX'i storeRaxVa'ya yaz (sonucu yakala)
    uint64_t storeRaxVa;        // hjRun veri mağarası bulunca doldurur (cave+0x40)
    bool     r9ToCave;          // v1.6: r9 = veri mağarası (cave+0x10 — VirtualProtect &oldProt gibi)
    const uint8_t* extraCode;   // windows: ek kod (callback) — cave'a eklenir
    uint32_t extraLen;
    const uint8_t* payload;     // yazılacak ek veri (metin vb.)
    uint64_t    payloadVa;
    uint32_t    payloadLen;
    const uint8_t* custom;      // TAM ÖZEL kod (emit atlanır — windows paketi)
    uint32_t customLen;
    CuFrame*    presetFrame;    // doluysa frame taraması atlanır (windows paketi)
    uint64_t markerVa;          // v2.9.11: doluysa shellcode BAŞINDA 0x600DCAFE yazar
                                // (koştu-mu kanıtı — 20:12 sahası: thread uyandı ama
                                // VirtualAlloc=0; koşmadı mı, koştu-da-fail mi ayrımı)
    bool     touchRaxPage;      // v2.9.12: çağrı sonrası [rax]=1 dokunuşu (demand-zero
                                // sayfayı konukta materialize eder — 20:27 saha: "sayfa yazilamadi")
    uint32_t touchExtraOff;     // v2.9.17: 0 değilse [rax+touchExtraOff]=1 de dokun —
                                // AW kurulumunda stub sayfası (+0x1000) demand-zero kalıyordu
                                // (21:20 saha: hdr=OK stub=HATA; her yazılacak sayfa dokunulmalı)
    bool     dry;
    bool     yes;
};

static bool hjEmitShellcode(uint8_t* sc, uint32_t* snOut, const HjArgs* H)
{
    uint32_t sn = 0;
    if (H->callFull) {
        // v1.6: mov rcx,imm64; mov rdx,imm64; mov r8,imm64; mov r9,imm64;
        //      sub rsp,0x28; mov rax,fnVa; call rax;
        //      [mov [storeRaxVa],rax]; add rsp,0x28; ret
        // (4 parametreli Windows x64 çağrısı + dönüş değerini mağaraya sakla)
        if (H->markerVa) {                      // v2.9.11: koştu-mu imzası
            sc[sn++] = 0x48; sc[sn++] = 0xB8;
            uint64_t magic = 0x600DCAFE;
            memcpy(sc + sn, &magic, 8); sn += 8;
            sc[sn++] = 0x48; sc[sn++] = 0xA3; memcpy(sc + sn, &H->markerVa, 8); sn += 8;
        }
        sc[sn++] = 0x48; sc[sn++] = 0xB9; memcpy(sc + sn, &H->rcxV, 8); sn += 8;
        sc[sn++] = 0x48; sc[sn++] = 0xBA; memcpy(sc + sn, &H->rdxV, 8); sn += 8;
        sc[sn++] = 0x49; sc[sn++] = 0xB8; memcpy(sc + sn, &H->r8V, 8);  sn += 8;
        sc[sn++] = 0x49; sc[sn++] = 0xB9; memcpy(sc + sn, &H->r9V, 8);  sn += 8;
        sc[sn++] = 0x48; sc[sn++] = 0x83; sc[sn++] = 0xEC; sc[sn++] = 0x28;
        sc[sn++] = 0x48; sc[sn++] = 0xB8; memcpy(sc + sn, &H->fnVa, 8); sn += 8;
        sc[sn++] = 0xFF; sc[sn++] = 0xD0;
        if (H->storeRax && H->storeRaxVa) {
            sc[sn++] = 0x48; sc[sn++] = 0xA3; memcpy(sc + sn, &H->storeRaxVa, 8); sn += 8;
        }
        if (H->touchRaxPage) {
            // v2.9.12: taze VirtualAlloc sayfasi DEMAND-ZERO PTE'dir (fiziksel cerceve
            // yok) → dosya modundan yazilamaz ("sayfa yazilamadi", 20:27 saha).
            // Konukta 1 bayt dokunus: sayfa hatasi → bellek yoneticisi cerceveyi
            // gercekten atar → PTE gecerli → wrV calisir.
            // v2.9.17: touchExtraOff doluysa ikinci sayfa da dokunulur (21:20 saha:
            // hdr=OK stub=HATA — yalniz ilk sayfa dokunulmustu, stub sayfasi
            // +0x1000 demand-zero kaldi).
            //   test rax,rax; jz +(3+extra); mov byte [rax],1; [mov byte [rax+off32],1]
            uint32_t extra = H->touchExtraOff ? 7u : 0u;
            sc[sn++] = 0x48; sc[sn++] = 0x85; sc[sn++] = 0xC0;              // test rax,rax
            sc[sn++] = 0x74; sc[sn++] = (uint8_t)(3 + extra);               // jz +(3+extra)
            sc[sn++] = 0xC6; sc[sn++] = 0x00; sc[sn++] = 0x01;              // mov byte [rax],1
            if (extra) {
                sc[sn++] = 0xC6; sc[sn++] = 0x80;                          // mov byte [rax+imm32],1
                memcpy(sc + sn, &H->touchExtraOff, 4); sn += 4;
                sc[sn++] = 0x01;
            }
        }
        sc[sn++] = 0x48; sc[sn++] = 0x83; sc[sn++] = 0xC4; sc[sn++] = 0x28;
        sc[sn++] = 0xC3;
    } else if (H->useCallSeq) {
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
// v1.7: UI sunucu kipinde konsol onayı YASAK (getchar op thread'ini asar)
static bool g_hjNeverAsk = false;
// v2.9.10: uyandi-denetimi — hjRun yama slotunu kaydeder; op akisi resume
// dongusunden sonra slotu yeniden okur: cave'den degismisse thread uyandi
// (yeni syscall slotu yeniden yazdi), cave'de kaldiysa hic uyanmadi.
static uint64_t g_hjRipSlotGpa = 0, g_hjCave = 0;
static int hjRun(const VgProcess* p, CuModule* mods, int nMods, const char* preferDll,
                HjArgs* H, uint64_t dataNeed, uint64_t* dataCaveOut,
                uint64_t caveForce, uint64_t checkSlot, uint32_t caveMin = 0x260)
{
    // donukluk denetimi
    uint64_t t1 = 0, t2 = 0;
    rdV(p->dtb, 0x7FFE0014, &t1, 8);
    Sleep(600);
    rdV(p->dtb, 0x7FFE0014, &t2, 8);
    if (t1 != t2) {
        printf("[2] HATA: konuk SystemTime ilerliyor — VM CALISIYOR.\n"); uiLog("[hj2] HATA: konuk SystemTime ilerliyor — VM CALISIYOR (askiya alinmamis mi?)");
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
    if (nf <= 0) { printf("[HATA] hedefe ait trap frame bulunamadi\n"); uiLog("[hj] HATA: trap frame bulunamadi (KTRAP tarama satirina bak)"); return 1; }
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
    if (pick < 0) {
        // v2.9.9 tier-3: dogrulanmamis cerceve yedegi — istisna frame'i de olsa
        // kullanici moduna DONECEK her frame isimizi gorur (kernel'e girmeden
        // once RIP yamasiyla usermod'da kod calisir). 19:44 saha: 1 aday vardi,
        // dogrulama yoktu, op tamamen red ediliyordu.
        for (int i = 0; i < nf; i++) {
            if (!isUserPtr(frames[i].rip) || !isUserPtr(frames[i].rsp)) continue;
            pick = i;
            uiLog("[hj5] UYARI: syscall-dogrulanmamis cerceve kullaniliyor (rip=0x%llX) — istisna/eski frame olabilir",
                  (unsigned long long)frames[i].rip);
            break;
        }
    }
    if (pick < 0) { printf("[HATA] syscall-stub dogrulamali cerceve yok\n"); uiLog("[hj] HATA: syscall-dogrulamali cerceve yok (aday=%d)", nf); return 1; }
    if (frames[pick].ntName[0])
        printf("    (park yeri: %s — resume'da kendiliginden uyanir)\n", frames[pick].ntName);
    // v2.9.10 tani: secilen cerceve + park yeri log'a (19:56 dwm sahasi: 13 aday
    // dogrulandi ama VirtualAlloc=0 — hangisi secildi, uyanir cinsten mi?)
    uiLog("[hj5] SECIM: rip=0x%llX name='%s' dogrulama=%d rsp=0x%llX",
          (unsigned long long)frames[pick].rip,
          frames[pick].ntName[0] ? frames[pick].ntName : "(isim cozulemedi)",
          frames[pick].syscallVerified ? 1 : 0,
          (unsigned long long)frames[pick].rsp);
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
    uint64_t dataCave = 0;
    bool stackCave = false;
    if (!cuFindCave(p->dtb, mods, nMods, preferDll, &cave, &caveLen, caveOwner, caveForce, caveMin)) {
        // v2.9.2: bolum sonu magaralari hedef surecte PTE=0 olabilir (demand-zero —
        // surec o sayfaya hic dokunmamis; 18:11 saha kaniti: PTE=0000000000000000).
        // Hijack edilen thread'in KENDI stack'i daima private+resident: kodu
        // RSP-0x800'e, veriyi RSP-0x400'e yaz (aktif kullanimin ve call-itmesinin
        // (RSP-8..-0x30) altinda; probe ile resident oldugunu dogrula).
        uint64_t sCode = ((F.rsp - 0x800) & ~15ull);
        uint64_t sData = ((F.rsp - 0x400) & ~15ull);
        uint8_t probe[288];
        if (isUserPtr(F.rsp) && rdV(p->dtb, sCode, probe, 288)
            && (!dataNeed || rdV(p->dtb, sData, probe, 64))) {
            cave = sCode; caveLen = 0x400; strcpy(caveOwner, "stack(RSP-0x800)");
            if (dataNeed) { dataCave = sData; stackCave = true; }
            // v2.9.8: stack sayfasi RW (kod calistirilamaz — NX ihlali = thread
            // coker). PTE'nin NX bitini (63) sondur: resume'da kabuk kodu calisir.
            if (!awClearNx(p->dtb, cave) || (dataNeed && !awClearNx(p->dtb, dataCave))) {
                uiLog("[hj6] HATA: stack cave NX kapatilamadi — kod calismaz, iptal");
                return 1;
            }
            stackCave = true;
            printf("[6] STACK CAVE: kod 0x%llX (RSP 0x%llX - 0x800, NX kapatildi) — bolum magaralari PTE=0\n",
                   (unsigned long long)cave, (unsigned long long)F.rsp);
            uiLog("[hj6] STACK CAVE: kod 0x%llX veri 0x%llX (RSP-0x800/-0x400, NX kapatildi)",
                  (unsigned long long)cave, (unsigned long long)(dataNeed ? dataCave : 0));
        } else {
            printf("[6] HATA: exec bolum sonunda %u+ bayt olum dolgu bulunamadi (stack yedegi de resident degil)\n", caveMin); uiLog("[hj6] HATA: exec magara yok + stack yedegi resident degil"); return 1;
            return 1;
        }
    }

    // veri mağarası (istendiyse)
    if (dataNeed && !stackCave) {
        char dOwner[40] = {0}; uint32_t dLen = 0;
        if (!cuFindDataCave(p->dtb, mods, nMods, (uint32_t)dataNeed, &dataCave, &dLen, dOwner)) {
            // v2.9.2: stack yedegi (kod magarasi stack degilse)
            uint64_t sData = ((F.rsp - 0x400) & ~15ull);
            uint8_t probe[64];
            if (isUserPtr(F.rsp) && rdV(p->dtb, sData, probe, 64)) {
                dataCave = sData;
                printf("[6] VERI CAVE (stack): 0x%llX (RSP-0x400)\n", (unsigned long long)dataCave);
            } else {
                printf("[6] HATA: RW bolum sonu %u bayt veri magarasi bulunamadi\n", (uint32_t)dataNeed); uiLog("[hj6] HATA: RW veri magarasi yok (stack yedegi de dustu)"); return 1;
                return 1;
            }
        } else {
            printf("[6] VERI CAVE: 0x%llX (%u bayt, sahibi: %s .data-sonu)\n",
                   (unsigned long long)dataCave, dLen, dOwner);
        }
    }
    if (dataNeed) {
        if (dataCaveOut) *dataCaveOut = dataCave;
        // v1.6: sonuc yakalama slotlari — emit'ten ONCE cozulur
        // (+0x10: cikis isaretcisi, orn. VirtualProtect &oldProt; +0x40: RAX donusu)
        if (H->storeRax) { H->storeRaxVa = dataCave + 0x40; H->markerVa = dataCave + 0x48; }
        if (H->r9ToCave) H->r9V = dataCave + 0x10;
        printf("[6] sonuc slotlari: RAX->0x%llX  r9(out)->0x%llX\n",
               (unsigned long long)H->storeRaxVa, (unsigned long long)H->r9V);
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
    if (!wrV(p->dtb, cave, sc, totalCode)) { printf("[7] HATA: magaraya yazma basarisiz\n"); uiLog("[hj7] HATA: magaraya yazma basarisiz (cave 0x%llX, %u B)", (unsigned long long)cave, totalCode); return 1; }
    if (H->payload && H->payloadLen) {
        if (!wrV(p->dtb, H->payloadVa, H->payload, H->payloadLen)) {
            printf("[7] HATA: ek payload yazilamadi\n"); uiLog("[hj7] HATA: ek payload yazilamadi"); return 1;
        }
    }
    uint8_t chk[16] = {0};
    if (!rdV(p->dtb, cave, chk, 8) || memcmp(chk, sc, 8) != 0) {
        // v2.9.31 (06:43 saha: "shellcode geri okunamadi" — ama yazim .vmem'e
        // dusmustu): motorun dosya-modu geri okumasi BAYAT onbellek verebilir
        // (21:20 dersi — ayni yanlis-negatif). KENDI yuruyusumuzle dogrula:
        // PT gezinti + rdP (fiziksel — onbellek yok) gercek icerigi okur.
        uint64_t gpa = 0;
        uint8_t chk2[16] = {0};
        if (awVa2Gpa(p->dtb, cave, &gpa, 0) && rdP(gpa, chk2, 8) && memcmp(chk2, sc, 8) == 0) {
            printf("[7] yazildi; motor geri okumasi bayat — yuruyuscu dogruladi OK\n");
            uiLog("[hj7] not: motor geri okuma dusuk (bayat onbellek) — fiziksel yuruyuscu dogruladi (cave 0x%llX)", (unsigned long long)cave);
        } else {
            printf("[7] HATA: shellcode geri okunamadi\n"); uiLog("[hj7] HATA: shellcode geri okunamadi (cave 0x%llX)", (unsigned long long)cave); return 1;
        }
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
            printf("[8] HATA: thunk yazilamadi\n"); uiLog("[hj8] HATA: thunk yazilamadi"); return 1;
        }
        printf("    [rsp-8] <- thunk 0x%llX (ret duzeltici)\n", (unsigned long long)thunkVa);
    }

    // trap frame yaması
    // v1.7 DERS (01.12 saha): UI sunucu modunda bu prompt asla GÖRÜNMEZ ama
    // getchar() op thread'ini SONSUZA KADAR ASILI TUTAR (cmdMove'a --yes
    // iletilmemişti → [9]'da takıldı → g_busy=1 kilitli kaldı → "baska op
    // suruyor" her şeye). UI kipinde (g_hjNeverAsk) onay tarayıcıdaki
    // confirm() kutusunda zaten verilmiştir.
    if (!H->yes && !g_hjNeverAsk) {
        printf("[9] EMIN MISINIZ? Konukta GERCEK bir usermode yurutme tetiklenecek (y/N): ");
        int c = getchar();
        if (c != 'y' && c != 'Y') { printf("    iptal edildi\n"); return 1; }
    }
    uint64_t ripNow = 0, rspNow = 0;
    bool okRip = rdP(F.ripSlotGpa, &ripNow, 8);
    bool okRsp = rdP(F.rspSlotGpa, &rspNow, 8);
    if (ripNow != F.rip || rspNow != F.rsp) {
        printf("[9] HATA: slot degerleri degismis — VM gercekten donuk mu?\n");
        // v2.9.7 tani: sessiz rc=1 kapandi — hangi slot, ne okundu
        uiLog("[hj9] HATA: slot degismis — ripSlot 0x%llX: %s (ok=%d, 0x%llX != 0x%llX?) | rspSlot 0x%llX: %s (ok=%d, 0x%llX != 0x%llX?)",
              (unsigned long long)F.ripSlotGpa, ripNow == F.rip ? "AYNI" : "FARKLI", okRip,
              (unsigned long long)ripNow, (unsigned long long)F.rip,
              (unsigned long long)F.rspSlotGpa, rspNow == F.rsp ? "AYNI" : "FARKLI", okRsp,
              (unsigned long long)rspNow, (unsigned long long)F.rsp);
        return 1;
    }
    if (!wrP(F.ripSlotGpa, &cave, 8) || !wrP(F.rspSlotGpa, &frameRsp, 8)) {
        printf("[9] HATA: fiziksel yama yazilamadi\n"); uiLog("[hj9] HATA: fiziksel yama yazilamadi (wrP slot)"); return 1;
    }
    g_hjRipSlotGpa = F.ripSlotGpa; g_hjCave = cave;   // v2.9.10: uyandi-denetimi icin
    uint64_t ripChk = 0, rspChk = 0;
    rdP(F.ripSlotGpa, &ripChk, 8);
    rdP(F.rspSlotGpa, &rspChk, 8);
    printf("[9] TRAP FRAME YAMASI: RIP 0x%llX -> 0x%llX %s | RSP 0x%llX -> 0x%llX %s\n",
           (unsigned long long)F.rip, (unsigned long long)ripChk,
           ripChk == cave ? "OK" : "!!BOZUK",
           (unsigned long long)F.rsp, (unsigned long long)rspChk,
           rspChk == frameRsp ? "OK" : "!!BOZUK");
    if (ripChk != cave || rspChk != frameRsp) {
        printf("[9] HATA: yama dogrulamasi degismis\n");
        uiLog("[hj9] HATA: yama sonrasi dogrulama dustu (ripChk=0x%llX cave=0x%llX rspChk=0x%llX)",
              (unsigned long long)ripChk, (unsigned long long)cave, (unsigned long long)rspChk);
        return 1;
    }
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
    int rc = hjRun(&p, mods, nMods, p.name, &H, 0, NULL, caveV, checkSlot, 0x60);   // v2.4: move = shellcode 52B + thunk → 0x60 yeter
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
    EngLock EL;   // v2.6: vgInitKernel uzun motor taramasi — op/API yarisi yok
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
                   (st.lastDesiredAccess == 0x1FFFFF ? "PROCESS_ALL_ACCESS" : (st.lastDesiredAccess == 0x638 ? "MINIMAL_638" : "-")));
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

// ============================================================================
// 14. UI KATMANI — gömülü HTTP sunucu (127.0.0.1:8767) + JSON API
//     HTML arayüz dosyadan servis edilir (ui.html — exe'nin yanında);
//     tarayıcı: http://127.0.0.1:8767/  (otomatik açılır)
//     DLL tek bağlantı: tüm API çağrıları g_apiLock ile serileştirilir
// ============================================================================
#include <winsock2.h>
#include <ws2tcpip.h>
#include <shellapi.h>
#include <tlhelp32.h>
#include <io.h>
#include <fcntl.h>

#define UI_PORT_DEFAULT 8767
static int      g_port = UI_PORT_DEFAULT;
static CRITICAL_SECTION g_apiLock;
static CRITICAL_SECTION g_vmCs;               // VM listesi kilidi (cok sekme + retry yarisi)             // DLL tek-bağlantı kilidi (bölüm 15'te Initialize)
static wchar_t  g_curVmx[MAX_PATH];          // x1'de seçili VM (ops için)
static bool     g_vmRunning = false;         // vmware-vmx süreci canlı mı
static uint64_t g_psTime = 0;                // son süreç taraması (GetTickCount64)
static volatile LONG g_scanning = 0;         // arka plan süreç taraması
static volatile LONG g_busy = 0;             // hijack-op sürüyor
static HANDLE g_opThread = NULL;             // v2.6: canlı op thread takibi (KURTARMA reddi için)
static uint64_t g_opStartTick = 0;           // v2.6: op başlangıcı (4 dk altında kurtarma reddi)
static bool     g_fileMode = false;
static wchar_t  g_html[512] = L"ui.html";

// ---- log ring ----
static CRITICAL_SECTION g_logCs;
static char g_logBuf[256 * 1024];
static size_t g_logLen = 0;
static uint64_t g_logSeq = 0;
static FILE* g_logFile = NULL;                    // kalici ayna: ControlManagerUI.log (satir satir flush)
static wchar_t g_logPath[MAX_PATH] = L"ControlManagerUI.log";
static void uiLog(const char* fmt, ...)
{
    char tmp[1024];
    SYSTEMTIME tm; GetLocalTime(&tm);
    int n = _snprintf(tmp, sizeof(tmp), "[%02u:%02u:%02u] ", tm.wHour, tm.wMinute, tm.wSecond);
    va_list ap; va_start(ap, fmt);
    _vsnprintf(tmp + n, sizeof(tmp) - n - 2, fmt, ap);
    va_end(ap);
    tmp[sizeof(tmp) - 2] = 0;   // _vsnprintf tasmanda null yazmaz → strcat yigindan tasma riski
    strcat(tmp, "\n");
    EnterCriticalSection(&g_logCs);
    size_t len = strlen(tmp);
    if (g_logLen + len + 1 >= sizeof(g_logBuf)) { g_logLen = 0; }   // halka
    memcpy(g_logBuf + g_logLen, tmp, len + 1);
    g_logLen += len;
    g_logSeq++;
    if (g_logFile) { fputs(tmp, g_logFile); fflush(g_logFile); }   // cokuste bile son satirlar dosyada kalir
    LeaveCriticalSection(&g_logCs);
    fprintf(stderr, "%s", tmp);   // stdout DEGIL (motor borusuna bagli, yakalanip tekrar loglanirdi = sonsuz dongu)
}
// ---- cokus yakalayici: islenmeyen istisnada nedeni+konumu dosyaya VE konsola yaz ----
// (kilit/heap KULLANMAZ — heap bozulmasi aninda bile calismasi gerekir)
static LONG WINAPI uiCrashFilter(EXCEPTION_POINTERS* ep)
{
    static volatile LONG once = 0;
    if (InterlockedCompareExchange(&once, 1, 0) != 0) return EXCEPTION_CONTINUE_SEARCH;
    DWORD code = (ep && ep->ExceptionRecord) ? ep->ExceptionRecord->ExceptionCode : 0;
    ULONG_PTR addr = (ep && ep->ExceptionRecord) ? (ULONG_PTR)ep->ExceptionRecord->ExceptionAddress : 0;
    char mod[80] = "?"; unsigned long long off = 0;
    HMODULE hm = NULL;
    if (addr && GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                    (LPCWSTR)addr, &hm) && hm) {
        wchar_t wmod[MAX_PATH]; wmod[0] = 0;
        if (GetModuleFileNameW(hm, wmod, MAX_PATH) && wmod[0]) {
            const wchar_t* b = wcsrchr(wmod, L'\\'); if (b) b++; else b = wmod;
            int k = 0; for (; b[k] && k < 76; k++) mod[k] = (b[k] >= 0x20 && b[k] < 0x80) ? (char)b[k] : '?';
            mod[k] = 0;
            off = (unsigned long long)addr - (unsigned long long)(uintptr_t)hm;
        }
    }
    SYSTEMTIME tm; GetLocalTime(&tm);
    char line[320];
    int n = _snprintf(line, sizeof(line),
        "[%02u:%02u:%02u] *** COKUS: islenmeyen istisna 0x%08lX @ 0x%llX (%s+0x%llX) — tum log icin ControlManagerUI.log'a bakin ***\n",
        tm.wHour, tm.wMinute, tm.wSecond, code, (unsigned long long)addr, mod, off);
    line[sizeof(line) - 1] = 0;
    if (n < 0 || (size_t)n >= sizeof(line)) n = (int)strlen(line);
    fprintf(stderr, "%s", line); fflush(stderr);
    HANDLE hf = CreateFileW(g_logPath, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                            OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD w = 0; WriteFile(hf, line, (DWORD)n, &w, NULL);
        FlushFileBuffers(hf); CloseHandle(hf);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
static void uiLogDump(char* out, size_t cap, uint64_t sinceSeq)
{
    EnterCriticalSection(&g_logCs);
    if (sinceSeq >= g_logSeq) { out[0] = 0; LeaveCriticalSection(&g_logCs); return; }
    strncpy(out, g_logBuf, cap - 1); out[cap - 1] = 0;
    LeaveCriticalSection(&g_logCs);
}

// ---- stdout yakalama: motor printf'leri log halkasına ----
static void uiCaptureStdout(void)
{
    static int capInit = 0;
    if (capInit) return;
    capInit = 1;
    HANDLE rd = NULL, wr = NULL;
    SECURITY_ATTRIBUTES sa; sa.nLength = sizeof(sa); sa.bInheritHandle = TRUE; sa.lpSecurityDescriptor = NULL;
    if (!CreatePipe(&rd, &wr, &sa, 0)) return;
    int fd = _open_osfhandle((intptr_t)wr, 0);
    if (fd < 0) { CloseHandle(rd); CloseHandle(wr); return; }
    fflush(stdout);
    _dup2(fd, 1);
    CloseHandle((HANDLE)_get_osfhandle(fd));
    // okuyucu thread — blok okuma + satırları loga
    CreateThread(NULL, 0, [](LPVOID p) -> DWORD {
        HANDLE h = (HANDLE)p;
        char buf[4096]; DWORD n = 0; size_t pend = 0;
        while (ReadFile(h, buf + pend, (DWORD)(sizeof(buf) - pend - 1), &n, NULL) && n) {
            size_t total = pend + n; buf[total] = 0;
            size_t start = 0;
            for (size_t i = 0; i < total; i++) {
                if (buf[i] == '\n') {
                    buf[i] = 0;
                    if (i > start && buf[i-1] == '\r') buf[i-1] = 0;
                    if (i > start && strncmp(buf + start, "[motor]", 7) != 0) uiLog("[motor] %s", buf + start);
                    start = i + 1;
                }
            }
            pend = total - start;
            if (pend) memmove(buf, buf + start, pend);
            if (pend >= sizeof(buf) - 2) { uiLog("[motor] %s", buf); pend = 0; }
        }
        return 0;
    }, rd, 0, NULL);
}

// ---- JSON yardımcıları ----
struct JS { char* b; size_t n, cap; };
static void jsPut(struct JS* j, const char* s)
{
    size_t l = strlen(s);
    if (j->n + l + 1 >= j->cap) return;
    memcpy(j->b + j->n, s, l); j->n += l; j->b[j->n] = 0;
}
static void jsPutEsc(struct JS* j, const char* s)
{
    for (const char* p = s; *p && j->n + 8 < j->cap; p++) {
        unsigned char c = (unsigned char)*p;
        if (c == '"' || c == '\\') { char t[3] = { '\\', (char)c, 0 }; jsPut(j, t); }
        else if (c == '\n') jsPut(j, "\\n");
        else if (c == '\r') jsPut(j, "\\r");
        else if (c >= 0x20) { j->b[j->n++] = (char)c; j->b[j->n] = 0; }
        else { char t[8]; _snprintf(t, 8, "\\u%04X", c); jsPut(j, t); }
    }
}
static void jsPutEscW(struct JS* j, const wchar_t* s)
{
    char nb[1024]; int k = 0;
    for (; s && s[k] && k < 1000; k++) nb[k] = (s[k] >= 0x20 && s[k] < 0x80) ? (char)s[k] : '?';
    nb[k] = 0; jsPutEsc(j, nb);
}
// otomatik ayraç: alan zaten başlamışsa ve son karakter { , [ değilse virgül koy
static void jsSep(struct JS* j)
{
    if (j->n > 0) {
        char c = j->b[j->n - 1];
        if (c != '{' && c != ',' && c != '[') jsPut(j, ",");
    }
}
static void jsNum(struct JS* j, const char* key, long long v)
{ char t[96]; jsSep(j); _snprintf(t, 96, "\"%s\":%lld", key, v); jsPut(j, t); }
static void jsHex(struct JS* j, const char* key, uint64_t v)
{ char t[96]; jsSep(j); _snprintf(t, 96, "\"%s\":\"0x%llX\"", key, (unsigned long long)v); jsPut(j, t); }
static void jsStr(struct JS* j, const char* key, const char* v)
{ jsSep(j); jsPut(j, "\""); jsPut(j, key); jsPut(j, "\":\""); jsPutEsc(j, v); jsPut(j, "\""); }
static void jsStrW(struct JS* j, const char* key, const wchar_t* v)
{ jsSep(j); jsPut(j, "\""); jsPut(j, key); jsPut(j, "\":\""); jsPutEscW(j, v); jsPut(j, "\""); }

// ---- sorgu çözümleyici (?a=b&c=d → alanlar) ----
struct Q {
    char keys[24][40]; char vals[24][512]; int n;
};
static void urlDecode(char* s)
{
    char* o = s;
    for (char* p = s; *p; p++) {
        if (*p == '+') { *o++ = ' '; }
        else if (*p == '%' && p[1] && p[2]) {
            int v = 0; bool ok = true;
            for (int i = 1; i <= 2; i++) {
                char c = p[i]; int d;
                if (c >= '0' && c <= '9') d = c - '0';
                else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
                else if (c >= 'A' && c <= 'F') d = c - 'A' + 10;
                else { ok = false; break; }
                v = v * 16 + d;
            }
            if (ok) { *o++ = (char)v; p += 2; } else *o++ = *p;
        } else *o++ = *p;
    }
    *o = 0;
}
static void qParse(struct Q* q, const char* query)
{
    q->n = 0;
    char buf[4096]; strncpy(buf, query ? query : "", sizeof(buf) - 1); buf[sizeof(buf)-1] = 0;
    char* ctx = NULL;
    for (char* tok = strtok_s(buf, "&", &ctx); tok && q->n < 24; tok = strtok_s(NULL, "&", &ctx)) {
        char* eq = strchr(tok, '=');
        if (eq) { *eq = 0; strncpy(q->keys[q->n], tok, 39); strncpy(q->vals[q->n], eq + 1, 511); }
        else { strncpy(q->keys[q->n], tok, 39); q->vals[q->n][0] = 0; }
        q->keys[q->n][39] = 0; q->vals[q->n][511] = 0;
        urlDecode(q->keys[q->n]); urlDecode(q->vals[q->n]);
        q->n++;
    }
}
static const char* qGet(struct Q* q, const char* key)
{
    for (int i = 0; i < q->n; i++) if (!strcmp(q->keys[i], key)) return q->vals[i];
    return NULL;
}

// ---- vmrun yardımcıları ----
// v2.7 (02.12 ikinci saha çöküşü kökü): motor DOSYA modundayken .vmem dosyasını
// RW eşleme ile AÇIK tutuyor; bu sırada vmrun start/stop/suspend gelirse VMware
// paging file'ı oluşturamıyor: "[msg.mainMemWin32.createFileNamed] Could not create
// paging file (...) being used by another process" → 'UNNAMED' anonim bellek →
// motor canlı modda .vmem bölgesi BULAMIYOR ("süreç bile çekmiyor" belirtisi).
// vmrun güç fiillerinden ÖNCE motor .vmem tutamacını bırak.
static void uiEngineDetach(void)
{
    // v2.9.50 (19:12 saha: "VMRUN-TIMEOUT-50s" + sonrasi tum guc islemleri
    // "not powered on" — vmrun suspend, motor CANLI moddayken ASILIYOR).
    // ESKI VARSAYIM YANLISTI: canli modda tutamac "yok" degil — vmxgate
    // OpenProcess(vmware-vmx) + canli bellek okuma tutuyor; vmx'in checkpoint
    // protokolu disaridan surekli okuyan bir motora karsi kilitleniyor
    // (MANUEL aski — motorsuz — her zaman calisiyordu). Cozum: guç isleminden
    // once motor HANGI MODDA OLURSA OLSUN tamamen kapatilir (vgShutdown vmx
    // surec tutamacini birakir), sonraki tur zaten dosya moduyla yeniden init.
    if (!g_fileMode) {
        uiLog("[motor] CANLI motor kapatiliyor (vmx surec tutamacini birak — v2.9.50)");
        EngLock EL;
        if (vgShutdown) vgShutdown();
        g_nProcs = 0; g_nKMods = 0; g_kinfoInit = false;
        return;
    }
    uiLog("[motor] .vmem tutamagi birakiliyor (vmrun guc islemi oncesi — v2.7)");
    EngLock EL;
    if (vgShutdown) vgShutdown();
    g_nProcs = 0; g_nKMods = 0; g_kinfoInit = false;
    g_fileMode = false;
}

static bool vmrunExec(const char* args, char* out, int outCap, DWORD* exitCode)
{
    // v2.7: güç fiilleri (suspend/start/stop/reset/pause) — motor dosya modundaysa
    // ÖNCE .vmem'i bırak (saha kanıtı: 14:17:21 DOSYA OK → 14:17:25 start →
    // VMware paging file paylaşım ihlali → UNNAMED bellek)
    if (strstr(args, "suspend") || strstr(args, "start") || strstr(args, "stop") ||
        strstr(args, "reset") || strstr(args, "pause"))
        uiEngineDetach();
    static wchar_t vmrun[MAX_PATH] = L"";
    if (!vmrun[0]) {
        const wchar_t* cands[] = {
            L"C:\\Program Files (x86)\\VMware\\VMware Workstation\\vmrun.exe",
            L"C:\\Program Files (x86)\\VMware\\VMware VIX\\vmrun.exe", NULL };
        for (int i = 0; cands[i]; i++)
            if (GetFileAttributesW(cands[i]) != INVALID_FILE_ATTRIBUTES) { wcscpy(vmrun, cands[i]); break; }
        if (!vmrun[0]) return false;
    }
    wchar_t cmd[2048];
    wchar_t wargs[1400]; int k = 0;
    for (; args[k] && k < 1399; k++) wargs[k] = (wchar_t)(unsigned char)args[k];
    wargs[k] = 0;
    _snwprintf(cmd, 2048, L"\"%s\" %s", vmrun, wargs);
    SECURITY_ATTRIBUTES sa; sa.nLength = sizeof(sa); sa.bInheritHandle = TRUE; sa.lpSecurityDescriptor = NULL;
    HANDLE rd = NULL, wrP = NULL;
    if (!CreatePipe(&rd, &wrP, &sa, 0)) return false;
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
    STARTUPINFOW si; PROCESS_INFORMATION pi;
    ZeroMemory(&si, sizeof(si)); si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.hStdOutput = wrP; si.hStdError = wrP; si.wShowWindow = SW_HIDE;
    ZeroMemory(&pi, sizeof(pi));
    if (!CreateProcessW(NULL, cmd, NULL, NULL, TRUE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
        CloseHandle(rd); CloseHandle(wrP); return false;
    }
    CloseHandle(wrP);
    // v2.9.42 (10:01 saha: vmrun suspend SONSUZA kadar asilabilir — 09:56:37'de
    // baslayan suspend 4+ dk tek satir vermedi; aski ortasinda oldurme vmx'i
    // bozuyor). 50 sn zaman asimili okuma + saatlerce asilan cagrilar artik
    // oldurulur (kurtarma recetesine birakilir).
    DWORD n = 0; int off = 0;
    out[0] = 0;
    DWORD t0 = GetTickCount();
    bool timedOut = false;
    for (;;) {
        DWORD avail = 0;
        if (!PeekNamedPipe(rd, NULL, 0, NULL, &avail, NULL)) break;   // boru kapandi
        if (avail > 0) {
            DWORD take = avail; if ((int)take > outCap - off - 1) take = outCap - off - 1;
            if (!ReadFile(rd, out + off, take, &n, NULL) || !n) break;
            off += n; out[off] = 0;
            if (off >= outCap - 2) break;
            continue;
        }
        if (WaitForSingleObject(pi.hProcess, 400) == WAIT_OBJECT_0) {
            for (;;) {   // surec bitti — kalan veriyi bosalt
                DWORD a2 = 0;
                if (!PeekNamedPipe(rd, NULL, 0, NULL, &a2, NULL) || !a2) break;
                DWORD take2 = a2; if ((int)take2 > outCap - off - 1) take2 = outCap - off - 1;
                if (!ReadFile(rd, out + off, take2, &n, NULL) || !n) break;
                off += n; out[off] = 0;
            }
            break;
        }
        if (GetTickCount() - t0 > 50000) { TerminateProcess(pi.hProcess, 1); timedOut = true; break; }
        Sleep(60);
    }
    CloseHandle(rd);
    WaitForSingleObject(pi.hProcess, 15000);
    if (exitCode) GetExitCodeProcess(pi.hProcess, exitCode);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    if (timedOut) { if (outCap > 24) strcpy(out, "VMRUN-TIMEOUT-50s"); if (exitCode) *exitCode = 1; return false; }
    return true;
}

// host'ta vmware-vmx süreci var mı (Toolhelp32 — vmrun'a gerek yok)
static int uiVmxProcessCount(void)
{
    HANDLE h = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (h == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32W pe; pe.dwSize = sizeof(pe);
    int c = 0;
    if (Process32FirstW(h, &pe)) {
        do { if (!_wcsicmp(pe.szExeFile, L"vmware-vmx.exe")) c++; } while (Process32NextW(h, &pe));
    }
    CloseHandle(h);
    return c;
}

// envanter: inventory.vmls + vmrun list birleşimi
struct VmEnt { wchar_t vmx[MAX_PATH]; wchar_t name[96]; char gos[48]; DWORD memMB; bool running; };
static VmEnt g_vms[16]; static int g_nVms = 0;

static void uiGuestOsName(const wchar_t* vmx, char* out, int cap)
{
    strcpy(out, "?");
    wchar_t dir[MAX_PATH]; wcscpy(dir, vmx);
    wchar_t* s = wcsrchr(dir, L'\\'); if (s) *s = 0;
    // .vmx içinde guestOS/memsize oku
    WIN32_FIND_DATAW fd; char gos[48] = ""; DWORD mem = 0; wchar_t name[96] = L"";
    wchar_t base[MAX_PATH]; _snwprintf(base, MAX_PATH, L"%s\\*.vmx", dir);
    HANDLE f = FindFirstFileW(base, &fd);
    if (f != INVALID_HANDLE_VALUE) {
        do {
            wchar_t p[MAX_PATH]; _snwprintf(p, MAX_PATH, L"%s\\%s", dir, fd.cFileName);
            HANDLE hf = CreateFileW(p, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
            if (hf != INVALID_HANDLE_VALUE) {
                char buf[16384]; DWORD rd = 0;
                if (ReadFile(hf, buf, sizeof(buf) - 1, &rd, NULL) && rd) {
                    buf[rd] = 0;
                    char* g = strstr(buf, "guestOS");
                    if (g && gos[0] == 0) {
                        char* eq = strchr(g, '='); char* nl = strchr(g, '\n');
                        if (eq && nl && nl > eq) {
                            char t[48]; int k = 0;
                            for (char* q = eq + 1; *q && q < nl && k < 46; q++)
                                if (*q != '"' && *q != ' ' && *q != '\r' && *q != '\t') t[k++] = *q;
                            t[k] = 0;
                            if (k) strcpy(gos, t);
                        }
                    }
                    char* m = strstr(buf, "memsize");
                    if (m && !mem) {
                        char* eq = strchr(m, '=');
                        if (eq) {
                            char* q = eq + 1;
                            while (*q == ' ' || *q == '\t' || *q == '"') q++;
                            mem = (DWORD)atoll(q);
                        }
                    }
                    char* dn = strstr(buf, "displayName");
                    if (dn && !name[0]) {
                        char* eq = strchr(dn, '='); char* nl = strchr(dn, '\n');
                        if (eq && nl && nl > eq) {
                            char t[96]; int k = 0;
                            for (char* q = eq + 1; *q && q < nl && k < 94; q++)
                                if (*q != '"' && *q != '\r') t[k++] = *q;
                            t[k] = 0;
                            if (k) { for (int i = 0; i < k; i++) name[i] = (wchar_t)(unsigned char)t[i]; name[k] = 0; }
                        }
                    }
                }
                CloseHandle(hf);
            }
        } while (FindNextFileW(f, &fd) && (!gos[0] || !mem));
        FindClose(f);
    }
    struct { const char* k; const char* v; } osmap[] = {
        { "windows9-64", "Windows 10 x64" }, { "windows9", "Windows 10 x86" },
        { "windows8-64", "Windows 8 x64" }, { "windows7-64", "Windows 7 x64" },
        { "windows7", "Windows 7 x86" }, { "other-64", "Other x64" }, { NULL, NULL } };
    char disp[48];
    if (gos[0]) {
        strcpy(disp, gos);
        for (int i = 0; osmap[i].k; i++)
            if (!strcmp(gos, osmap[i].k)) { strcpy(disp, osmap[i].v); break; }
    } else strcpy(disp, "?");
    _snprintf(out, cap, "%s%s%lu MB%s", disp, name[0] ? " — " : "", mem, "");
    // ad ayrı: vmx dosya adı kullanılır
}

static void uiVmRefresh(void)
{
    g_nVms = 0;
    char runOut[8192] = "";
    DWORD ec = 0;
    bool haveRun = vmrunExec("-T ws list", runOut, sizeof(runOut), &ec);
    // envanter: inventory.vmls
    wchar_t inv[MAX_PATH];
    wchar_t appdata[MAX_PATH];
    if (GetEnvironmentVariableW(L"APPDATA", appdata, MAX_PATH)) {
        _snwprintf(inv, MAX_PATH, L"%s\\VMware\\inventory.vmls", appdata);
        HANDLE hf = CreateFileW(inv, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            char buf[65536]; DWORD rd = 0;
            if (ReadFile(hf, buf, sizeof(buf) - 1, &rd, NULL) && rd) {
                buf[rd] = 0;
                for (char* p = buf; *p && g_nVms < 16; ) {
                    char* m = strstr(p, ".vmx");
                    if (!m) break;
                    char* st = m;
                    while (st > p && st[-1] != '"' && st[-1] != '\n' && st[-1] != '>' ) st--;
                    char* en = m + 4;
                    char path[MAX_PATH]; int k = 0;
                    for (char* q = st; q < en && k < MAX_PATH - 1; q++) path[k++] = *q;
                    path[k] = 0;
                    bool dup = false;
                    wchar_t wpath[MAX_PATH];
                    for (int i = 0; i < k && i < MAX_PATH - 1; i++) wpath[i] = (wchar_t)(unsigned char)path[i];
                    wpath[k] = 0;
                    for (int i = 0; i < g_nVms; i++)
                        if (!_wcsicmp(g_vms[i].vmx, wpath)) { dup = true; break; }
                    if (dup) { p = en; continue; }
                    if (!dup && k > 4 && GetFileAttributesW(wpath) != 0) {
                        VmEnt* v = &g_vms[g_nVms++];
                        wcscpy(v->vmx, wpath);
                        wchar_t* fn = wcsrchr(wpath, L'\\');
                        wcscpy(v->name, fn ? fn + 1 : wpath);
                        wchar_t* dot = wcsrchr(v->name, L'.'); if (dot) *dot = 0;
                        v->running = false; v->memMB = 0; strcpy(v->gos, "");
                        char runA[8192]; strcpy(runA, runOut);
                        if (haveRun && runA[0]) {
                            char vmxA[MAX_PATH];
                            for (int i = 0; i < k && i < MAX_PATH-1; i++) vmxA[i] = (char)wpath[i];
                            vmxA[k] = 0;
                            if (strstr(runA, vmxA)) v->running = true;
                        }
                        uiGuestOsName(v->vmx, v->gos, sizeof(v->gos));
                    }
                    p = en;
                }
            }
            CloseHandle(hf);
        }
    }
    // vmrun list'te olup envanterde olmayan VM'ler (yol dışı) ekle
    if (haveRun && runOut[0]) {
        char vmxA[8192]; strcpy(vmxA, runOut);
        char* ctx = NULL;
        for (char* tok = strtok_s(vmxA, "\r\n", &ctx); tok && g_nVms < 16; tok = strtok_s(NULL, "\r\n", &ctx)) {
            if (strstr(tok, ".vmx") == NULL || tok[0] == '"') continue;
            bool dup = false;
            for (int i = 0; i < g_nVms; i++) {
                char a[MAX_PATH]; int k = 0;
                for (; g_vms[i].vmx[k] && k < MAX_PATH-1; k++) a[k] = (char)g_vms[i].vmx[k];
                a[k] = 0;
                if (!_stricmp(a, tok)) { dup = true; break; }
            }
            if (!dup) {
                VmEnt* v = &g_vms[g_nVms++];
                int k = 0;
                for (; tok[k] && k < MAX_PATH-1; k++) v->vmx[k] = (wchar_t)(unsigned char)tok[k];
                v->vmx[k] = 0;
                wchar_t* fn = wcsrchr(v->vmx, L'\\');
                wcscpy(v->name, fn ? fn + 1 : v->vmx);
                wchar_t* dot = wcsrchr(v->name, L'.'); if (dot) *dot = 0;
                v->running = true; v->memMB = 0; strcpy(v->gos, "");
                uiGuestOsName(v->vmx, v->gos, sizeof(v->gos));
            }
        }
    }
    g_vmRunning = uiVmxProcessCount() > 0;
}

// ---- mod geçişi: canlı (vmware-vmx) <-> dosya (askıdaki .vmem) ----
static bool uiReinitMode(bool fileMode)
{
    // v2.6: mod geçişi (vgShutdown/vgInit) motor kilidi ALTINDA — başka thread'in
    // rdV/wrV'si ortada mod değiştirirken yarışamaz (02.12 çöküş kökü)
    EngLock EL;
    if (vgShutdown) vgShutdown();
    g_nProcs = 0; g_nKMods = 0; g_kinfoInit = false;
    VGConfig cfg; ZeroMemory(&cfg, sizeof(cfg));
    cfg.structSize = sizeof(VGConfig); cfg.logLevel = 1;
    if (fileMode) {
        if (!g_vmemPath[0]) return false;
        cfg.vmemMode = 1; cfg.vmemPath = g_vmemPath;
    }
    int rc = vgInit(&cfg);
    g_fileMode = (rc == 0) && fileMode;
    uiLog("%s moduna gecildi %s", fileMode ? "DOSYA (askidaki .vmem)" : "CANLI (vmware-vmx)",
          rc == 0 ? "OK" : "BASARISIZ");
    return rc == 0;
}
// askıdaki VM'in .vmem'ini bul (en yeni)
static bool uiFindVmemFor(const wchar_t* vmx)
{
    wchar_t dir[MAX_PATH]; wcscpy(dir, vmx);
    wchar_t* s = wcsrchr(dir, L'\\'); if (s) *s = 0;
    WIN32_FIND_DATAW best; ZeroMemory(&best, sizeof(best));
    wchar_t pat[MAX_PATH]; _snwprintf(pat, MAX_PATH, L"%s\\*.vmem", dir);
    WIN32_FIND_DATAW fd; HANDLE h = FindFirstFileW(pat, &fd);
    bool found = false;
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
                if (!found || CompareFileTime(&fd.ftLastWriteTime, &best.ftLastWriteTime) > 0) {
                    best = fd; found = true;
                }
            }
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    if (!found) return false;
    _snwprintf(g_vmemPath, 512, L"%s\\%s", dir, best.cFileName);
    return true;
}
// VM çalışıyor mu (vmrun list bu vmx'i içeriyor mu)
static bool uiVmIsRunning(const wchar_t* vmx)
{
    char out[8192] = ""; DWORD ec = 0;
    if (!vmrunExec("-T ws list", out, sizeof(out), &ec)) return false;
    char a[MAX_PATH]; int k = 0;
    for (; vmx[k] && k < MAX_PATH-1; k++) a[k] = (char)vmx[k];
    a[k] = 0;
    return out[0] && strstr(out, a) != NULL;
}

// ---- arka plan süreç taraması ----
static DWORD WINAPI uiScanPsThread(LPVOID)
{
    if (InterlockedCompareExchange(&g_scanning, 1, 0) != 0) return 0;
    uint64_t t0 = GetTickCount64();
    VgProcess tmp[CM_MAX_PROCS]; uint32_t n = 0;
    EnterCriticalSection(&g_apiLock);          // DLL tek baglanti — serilestir
    int rc;                                    // v2.6
    { EngLock EL;                              // op thread'iyle motor yarisi olmasin
      rc = vgScanProcs ? vgScanProcs(tmp, CM_MAX_PROCS, &n) : -1; }
    LeaveCriticalSection(&g_apiLock);
    if (rc == 0 && n) {
        memcpy(g_procs, tmp, (size_t)n * sizeof(VgProcess));
        g_nProcs = n;
        g_psTime = GetTickCount64();
        uiLog("surec taramasi: %u surec, %.1f sn", n, (float)(GetTickCount64() - t0) / 1000.0f);
    } else uiLog("surec taramasi BASARISIZ (VM calisiyor mu / .vmem dogru mu?)");
    InterlockedExchange(&g_scanning, 0);
    return 0;
}
static void uiStartScan(void)
{
    if (g_scanning) { uiLog("tarama zaten suruyor"); return; }
    CreateThread(NULL, 0, uiScanPsThread, NULL, 0, NULL);
}

// ---- pencere adı önbelleği (windows hijack sonucu) ----
struct WinTitle { uint32_t pid; char title[68]; };
static WinTitle g_wins[96]; static int g_nWins = 0;
static const char* uiWinTitle(uint32_t pid)
{
    for (int i = 0; i < g_nWins; i++) if (g_wins[i].pid == pid) return g_wins[i].title;
    return NULL;
}

// ---- bölge durum sabitleri (vg_types.hpp ile ABI-uyumlu) ----
#define VG_REGION_FREE     0
#define VG_REGION_COMMIT   1
#define VG_REGION_STANDBY  2
#define VG_REGION_LARGE    3

// ---- ek DLL bağları (v1.5+ API — UI için) ----
struct VgThreadInfoUI {
    uint64_t kthreadPhys, ownerEprocVa;
    int32_t tid, pid, state, waitReason, priority, basePriority;
    uint64_t startAddress, win32StartAddress, teb, createTime;
};
struct VgHandleInfoUI {
    uint64_t handle, object, objectGpa, rawQ0, rawQ1;
    uint32_t grantedAccess, pointerCount, hdrHandleCount;
    uint8_t typeIndexRaw, typeIndexDec; uint16_t flags;
    char typeName[24];
};
struct VgRegionInfoUI { uint64_t vaStart, vaEnd; uint32_t kind, pageCount; };
typedef int32_t (*PFN_vgScanThreads)(VgThreadInfoUI*, uint32_t, uint32_t*);
// v1.6: ÇAĞIRANIN süreç listesiyle — motorun iç taraması yürüyüş haritası
// yetersiz kaldığında pid eşlemesi hiç tutmuyordu (751 thread, hepsi pid=0 →
// x4 hiçbir şey göstermiyordu). UI artık kendi taze g_procs'unu verir.
typedef int32_t (*PFN_vgScanThreads2)(const VgProcess*, uint32_t, VgThreadInfoUI*, uint32_t, uint32_t*);
typedef int32_t (*PFN_vgDumpHandles2)(const VgProcess*, VgHandleInfoUI*, uint32_t, uint32_t*, uint32_t);
typedef int32_t (*PFN_vgEnumRegions)(uint64_t, VgRegionInfoUI*, uint32_t, uint32_t*);
static PFN_vgScanThreads  vgScanThreads;
static PFN_vgScanThreads2 vgScanThreads2;
static PFN_vgDumpHandles2 vgDumpHandles2;
static PFN_vgEnumRegions  vgEnumRegions;
// ---- thread önbelleği ----
static VgThreadInfoUI g_threads[2048]; static uint32_t g_nThreads = 0;
static uint64_t g_threadsTime = 0; static volatile LONG g_threadScan = 0;
static volatile LONG g_threadFresh = 0;       // v1.7: taze tara (once surec listesini yenile)
static DWORD WINAPI uiScanThreadsThread(LPVOID)
{
    if (InterlockedCompareExchange(&g_threadScan, 1, 0) != 0) return 0;
    VgThreadInfoUI tmp[2048]; uint32_t n = 0;
    EnterCriticalSection(&g_apiLock);          // DLL tek baglanti — serilestir
    // v1.7 TAZE TARA: once surec listesi tazelensin — eski oturumdan kalan
    // g_procs (VM yeniden baslamis / pid'ler degismis olabilir) yanlis pid
    // eslemesi uretir ("thread'ler ona ait degildi" sikayetinin nedeni)
    if (InterlockedExchange(&g_threadFresh, 0)) {
        VgProcess tmpP[CM_MAX_PROCS]; uint32_t nP = 0;
        EngLock EL0;                              // v2.6: motor serilestirme
        if (vgScanProcs && vgScanProcs(tmpP, CM_MAX_PROCS, &nP) == 0 && nP) {
            memcpy(g_procs, tmpP, (size_t)nP * sizeof(VgProcess));
            g_nProcs = nP; g_psTime = GetTickCount64();
            uiLog("taze surec taramasi (x4): %u surec", nP);
        }
    }
    // v1.6: ONCELIK vgScanThreads2 — UI'nin kendi taze surec listesiyle.
    // (eski yol = motorun IC taramasi: yuruyus haritasi yetersiz kaldiginda
    //  pid eslemesi hic tutmuyor, 751 thread'in hepsi pid=0 donuyordu)
    int rc;
    { EngLock EL;   // v2.6: motor serilestirme (op thread'i ayni anda motoru kullanabilir)
      if (vgScanThreads2 && g_nProcs > 0)
          rc = vgScanThreads2(g_procs, g_nProcs, tmp, 2048, &n);
      else
          rc = vgScanThreads ? vgScanThreads(tmp, 2048, &n) : -1;
    }
    // kopya da KILIT icinde: disarida yapilirsa /api/g/threads ayni anda
    // yarim yazilmis g_threads dizisini okuyabilirdi (yirik veri)
    if (rc == 0) { memcpy(g_threads, tmp, (size_t)n * sizeof(VgThreadInfoUI)); g_nThreads = n; g_threadsTime = GetTickCount64(); }
    LeaveCriticalSection(&g_apiLock);
    if (rc == 0) {
        // yedek esleme: hala pid=0 kalan thread'leri ownerEprocVa -> (systemDtb ile)
        // GPA -> g_procs[].eprocessPhys eslesmesiyle cozumle (UI listesiyle)
        int remapped = 0;
        uint64_t sdtb = vgGetSystemDtb ? vgGetSystemDtb() : 0;
        if (sdtb && vgVirt2Phys) for (uint32_t i = 0; i < g_nThreads; i++) {
            if (g_threads[i].pid != 0 || !g_threads[i].ownerEprocVa) continue;
            uint64_t gpa = 0;
            if (vgVirt2Phys(sdtb, g_threads[i].ownerEprocVa, &gpa) != 0) continue;
            for (uint32_t j = 0; j < g_nProcs; j++)
                if (g_procs[j].eprocessPhys == gpa) {
                    g_threads[i].pid = g_procs[j].pid; remapped++; break;
                }
        }
        uiLog("thread taramasi: %u thread (%d tanesi surec listesinden eslesti)", n, remapped);
    }
    else uiLog("thread taramasi basarisiz");
    InterlockedExchange(&g_threadScan, 0);
    return 0;
}

// ---- seçili süreç yardımcıları ----
static VgProcess* uiProc(uint32_t pid)
{
    for (uint32_t i = 0; i < g_nProcs; i++)
        if ((uint32_t)g_procs[i].pid == pid) return &g_procs[i];
    return NULL;
}
static void uiModsFor(VgProcess* p, CuModule* mods, int* nMods)
{
    uint64_t peb = 0; uint32_t off = 0; char from[40] = {0};
    if (cuFindPebAndModules(p->eprocessPhys, p->dtb, mods, 96, nMods, &peb, &off))
        return;
    // PEB pagefile'da: donor surecten sistem DLL'leri (ayni VA) + hedefin KENDI
    // exe modulu EPROCESS SectionBaseAddress(+0x3C8)'ten
    *nMods = 0;
    if (!cuGetModules(g_procs, g_nProcs, p, mods, 96, nMods, from, &peb)) return;
    // donor'un KENDI exe modulu [0]'da — hedefin exe moduluyle degistir
    // (base = EPROCESS SectionBaseAddress +0x3C8; boyut = PE SizeOfImage)
    uint64_t secBase = 0;
    if (rdP(p->eprocessPhys + 0x3C8, &secBase, 8) && isUserPtr(secBase) && *nMods > 0) {
        int32_t e = 0;
        uint32_t size = 0;
        if (cuReadNtHeaders(p->dtb, secBase, &e))
            rdV(p->dtb, secBase + e + 0x18 + 0x50, &size, 4);
        CuModule& m = mods[0];
        memset(&m, 0, sizeof(m));
        strncpy(m.name, p->name, 39);
        m.base = secBase;
        m.size = size;
    }
}

// ---- x5: DEĞER TARAMA MOTORU (first/next/new) ----
enum ScanType { SC_I8, SC_I16, SC_I32, SC_I64, SC_F32, SC_F64, SC_STR, SC_U16STR, SC_AOB };
struct ScanHit { uint64_t addr; char val[64]; };
static ScanHit g_hits[4096]; static int g_nHits = 0;
static uint32_t g_scanPid = 0;

static bool scanValMatch(ScanType t, const uint8_t* buf, uint32_t len, const char* input,
                         char* valOut, int valCap)
{
    // tam eşleşme: değeri baytlara çevir, tamponun bu konumda eşit mi
    switch (t) {
        case SC_I8:  { int8_t v = (int8_t)strtol(input, NULL, 0);  if (len < 1) return false;
                       if (buf[0] == (uint8_t)v) { _snprintf(valOut, valCap, "%d", v); return true; } return false; }
        case SC_I16: { int16_t v = (int16_t)strtol(input, NULL, 0); if (len < 2) return false;
                       if (!memcmp(buf, &v, 2)) { _snprintf(valOut, valCap, "%d", v); return true; } return false; }
        case SC_I32: { int32_t v = (int32_t)strtol(input, NULL, 0); if (len < 4) return false;
                       if (!memcmp(buf, &v, 4)) { _snprintf(valOut, valCap, "%d", v); return true; } return false; }
        case SC_I64: { int64_t v = _strtoi64(input, NULL, 0);       if (len < 8) return false;
                       if (!memcmp(buf, &v, 8)) { _snprintf(valOut, valCap, "%lld", (long long)v); return true; } return false; }
        case SC_F32: { float v = (float)atof(input);                if (len < 4) return false;
                       if (!memcmp(buf, &v, 4)) { _snprintf(valOut, valCap, "%g", v); return true; } return false; }
        case SC_F64: { double v = atof(input);                      if (len < 8) return false;
                       if (!memcmp(buf, &v, 8)) { _snprintf(valOut, valCap, "%g", v); return true; } return false; }
        case SC_STR: case SC_U16STR: {
                       char w[160]; uint32_t need = (uint32_t)strlen(input);
                       uint32_t n = (t == SC_STR) ? need : need * 2;
                       if (len < n) return false;
                       if (t == SC_STR) memcpy(w, buf, need < 150 ? need : 150);
                       else for (uint32_t i = 0; i < need && i < 74; i++) ((uint16_t*)w)[i] = ((uint16_t*)buf)[i];
                       if (need < 150) w[n < 150 ? n : 149] = 0;
                       if (!memcmp(buf, input, n)) { _snprintf(valOut, valCap, "%s", input); return true; }
                       return false; }
        case SC_AOB: return false; // ayrı ele alınır
    }
    return false;
}
// AOB desen çözümleyici: "48 8B ?? 00" → baytlar + maske
static int scanAobParse(const char* in, uint8_t* pat, uint8_t* mask, int maxB)
{
    int n = 0; const char* p = in;
    while (*p && n < maxB) {
        while (*p == ' ' || *p == ',') p++;
        if (!*p) break;
        if (*p == '?') { pat[n] = 0; mask[n] = 0; n++; while (*p == '?') p++; continue; }
        int hi = -1;
        for (int k = 0; k < 2 && *p; k++, p++) {
            int d;
            if (*p >= '0' && *p <= '9') d = *p - '0';
            else if (*p >= 'a' && *p <= 'f') d = *p - 'a' + 10;
            else if (*p >= 'A' && *p <= 'F') d = *p - 'A' + 10;
            else return -1;
            if (hi < 0) hi = d; else { pat[n] = (uint8_t)((hi << 4) | d); mask[n] = 0xFF; n++; hi = -1; }
        }
        if (hi >= 0) return -1;
    }
    return n;
}
static int scanWidth(ScanType t, const char* input)
{
    switch (t) {
        case SC_I8: return 1; case SC_I16: return 2; case SC_I32: return 4;
        case SC_I64: return 8; case SC_F32: return 4; case SC_F64: return 8;
        case SC_STR: return (int)strlen(input);
        case SC_U16STR: return (int)strlen(input) * 2;
        default: return 0;
    }
}
// bölge listesi: modüller + diğer commit bölgeleri (filtre: all|heap|mod:<ad>,mod:<ad>)
struct ScanRegion { uint64_t base, end; char label[48]; };
static int uiScanRegions(VgProcess* p, const char* filter, ScanRegion* out, int maxOut)
{
    CuModule mods[96]; int nMods = 0;
    uiModsFor(p, mods, &nMods);
    bool wantAll = !strcmp(filter, "all");
    bool wantHeap = !strcmp(filter, "heap");
    // filtrede istenen modül adları
    char want[8][40]; int nWant = 0;
    if (!wantAll && !wantHeap) {
        const char* q = filter;
        while (*q && nWant < 8) {
            if (!strncmp(q, "mod:", 4)) {
                q += 4;
                int k = 0;
                for (; *q && *q != ',' && k < 38; q++, k++) want[nWant][k] = (*q >= 'A' && *q <= 'Z') ? *q + 32 : *q;
                want[nWant][k] = 0;
                if (k) nWant++;
            } else q++;
        }
    }
    int n = 0;
    if (nMods || wantAll) {
        for (int i = 0; i < nMods && n < maxOut; i++) {
            bool ok = wantAll;
            if (wantHeap) ok = false;
            for (int w = 0; w < nWant && !ok; w++)
                if (!_stricmp(mods[i].name, want[w])) ok = true;
            if (!ok) continue;
            if (!mods[i].size) continue;
            _snprintf(out[n].label, 48, "%s", mods[i].name);
            out[n].base = mods[i].base;
            out[n].end = mods[i].base + mods[i].size;
            n++;
        }
    }
    // heap: modül aralığı DIŞINDAKİ commit bölgeleri (yığınlar + boşluklar)
    if (wantAll || wantHeap) {
        VgRegionInfoUI* rg = (VgRegionInfoUI*)HeapAlloc(GetProcessHeap(), 0, 8192 * sizeof(VgRegionInfoUI));
        uint32_t nr = 0;
        int rcR;
        { EngLock EL; rcR = vgEnumRegions ? vgEnumRegions(p->dtb, rg, 8192, &nr) : -99; }   // v2.6
        if (rg && rcR == 0) {
            for (uint32_t i = 0; i < nr && n < maxOut; i++) {
                if (rg[i].kind == VG_REGION_FREE) continue;
                uint64_t base = rg[i].vaStart, end = rg[i].vaEnd;
                if (end - base > 0x4000000ull) end = base + 0x4000000ull; // 64MB bölge üst sınırı
                bool inMod = false;
                for (int m = 0; m < nMods; m++)
                    if (base < mods[m].base + mods[m].size && end > mods[m].base) { inMod = true; break; }
                if (inMod) continue;
                if (base < 0x10000 || base >= 0x7FFFFFFFFFFF) continue;
                _snprintf(out[n].label, 48, "serbest/heap 0x%llX",
                          (unsigned long long)base);
                out[n].base = base; out[n].end = end;
                n++;
            }
        }
    }
    return n;
}


// ---- Ob anlık görüntü (gerçek-zamanlı izleme için) ----
struct ObNode { uint64_t entry; uint32_t ops, active; uint64_t pre, post, centry; char preMod[40]; };
static int uiObSnapshot(uint64_t* objTypeOut, ObNode* nodes, int maxNodes)
{
    if (!cmInitKernel()) return -1;
    uint64_t sdtb = vgGetSystemDtb();
    uint64_t procType = 0;
    cmKernelPtrValue("PsProcessType", &procType);
    if (!isKernPtr(procType)) return -2;
    uint64_t threadType = 0;
    cmKernelPtrValue("PsThreadType", &threadType);
    int n = 0;
    struct { uint64_t obj; const char* tag; } types[2] = { { procType, "Process" }, { threadType, "Thread" } };
    for (int t = 0; t < 2 && n < maxNodes; t++) {
        if (!isKernPtr(types[t].obj)) continue;
        uint64_t head = types[t].obj + OB_CALLBACKLIST_OFF;
        uint64_t fl = 0;
        rdV(sdtb, head, &fl, 8);
        if (!isKernPtr(fl)) continue;
        uint64_t cur = fl; int guard = 0;
        while (cur != head && isKernPtr(cur) && guard++ < 32 && n < maxNodes) {
            ObNode nd; ZeroMemory(&nd, sizeof(nd));
            nd.entry = cur;
            uint32_t ops = 0; uint64_t pre = 0, post = 0;
            rdV(sdtb, cur + OB_ITEM_OPS_OFF, &ops, 4);
            rdV(sdtb, cur + OB_ITEM_PRE_OFF, &pre, 8);
            rdV(sdtb, cur + OB_ITEM_POST_OFF, &post, 8);
            nd.ops = ops; nd.pre = pre; nd.post = post;
            nd.preMod[0] = 0;
            if (isKernPtr(pre)) cmModResolve(pre, nd.preMod, sizeof(nd.preMod));
            nodes[n++] = nd;
            uint64_t next = 0;
            if (!rdV(sdtb, cur, &next, 8) || next == cur) break;
            cur = next;
        }
        if (t == 0 && objTypeOut) *objTypeOut = types[0].obj;
    }
    return n;
}

// ---- gerçek-zamanlı izleyici (propanel) ----
static volatile LONG g_obMonitor = 0;   // 0=kapalı, 1=her şey
static uint32_t g_obWatchPid = 0;
static ObNode g_obPrev[32]; static int g_obPrevN = 0;
static DWORD WINAPI uiMonitorThread(LPVOID)
{
    uiLog("IZLEME BASLADI (mod: %s) — Ob callback listesi 250ms tarama", g_obMonitor == 2 ? "secili surec" : "her sey");
    while (g_obMonitor) {
        ObNode now[32]; int n = uiObSnapshot(NULL, now, 32);
        if (n >= 0) {
            for (int i = 0; i < n; i++) {   // yeni kayıt?
                bool known = false;
                for (int j = 0; j < g_obPrevN; j++) if (g_obPrev[j].entry == now[i].entry) { known = true; break; }
                if (!known)
                    uiLog("[OB] YENI KAYIT: entry=0x%llX ops=%u pre=0x%llX (%s)",
                          (unsigned long long)now[i].entry, now[i].ops,
                          (unsigned long long)now[i].pre, now[i].preMod[0] ? now[i].preMod : "?");
            }
            for (int j = 0; j < g_obPrevN; j++) { // kaldırılan?
                bool gone = true;
                for (int i = 0; i < n; i++) if (g_obPrev[j].entry == now[i].entry) { gone = false; break; }
                if (gone)
                    uiLog("[OB] KAYIT KALDIRILDI: entry=0x%llX (pre=0x%llX %s)",
                          (unsigned long long)g_obPrev[j].entry,
                          (unsigned long long)g_obPrev[j].pre, g_obPrev[j].preMod);
            }
            memcpy(g_obPrev, now, (size_t)(n > 0 ? n : 0) * sizeof(ObNode));
            g_obPrevN = n;
        }
        Sleep(250);
    }
    uiLog("IZLEME DURDURULDU");
    return 0;
}

// ---- süreç doğum/ölüm izleyicisi (tarama döngüsüne biner) ----
static void uiEv(const char* fmt, ...);   // olay halkası (aşağıda tanımlı — v1.7)
static void uiWatchProcessBirths(void)
{
    static VgProcess prev[CM_MAX_PROCS]; static int prevN = -1;
    if (prevN < 0) { prevN = (int)g_nProcs; memcpy(prev, g_procs, (size_t)g_nProcs * sizeof(VgProcess)); return; }
    // v1.8: fark artık her /api/g/ps yoklamasında çalışır (g_obMonitor kapısı
    // kalktı) ve OLAY PANELİ'ne de düşer. Sunucu KENDİ taramasını yapmaz —
    // doğum/ölüm olayları x2 "Yenile"/"canlı çek"/PRO izleme taramalarından beslenir.
    // Sağlamlık: yeni liste eskisinin yarısından küçükse tarama kalitesi düşüktür →
    // yanlış "ÖLDÜ" basma (doğumlar her koşulda güvenli).
    bool deathsOk = (int)g_nProcs >= prevN / 2;
    for (uint32_t i = 0; i < g_nProcs; i++) {
        bool isNew = true;
        for (int j = 0; j < prevN; j++) if (prev[j].pid == g_procs[i].pid) { isNew = false; break; }
        if (isNew) { uiLog("[PS] SUREC DOGDU: %s (pid %d)", g_procs[i].name, g_procs[i].pid);
                     uiEv("SUREC DOGDU: %s (pid %d)", g_procs[i].name, g_procs[i].pid); }
    }
    for (int j = 0; j < prevN; j++) {
        bool gone = true;
        for (uint32_t i = 0; i < g_nProcs; i++) if (g_procs[i].pid == prev[j].pid) { gone = false; break; }
        if (gone && prev[j].active && deathsOk) {
            uiLog("[PS] SUREC OLDU: %s (pid %d)", prev[j].name, prev[j].pid);
            uiEv("SUREC OLDU: %s (pid %d)", prev[j].name, prev[j].pid);
        }
    }
    prevN = (int)g_nProcs;
    memcpy(prev, g_procs, (size_t)g_nProcs * sizeof(VgProcess));
}

// ---- v1.7 OLAY HALKASI: "kim ne yaptı" paneli ----
// Kaynaklar: (1) süreç doğum/ölümü (RAM taraması farkı — guardsız çalışır),
// (2) guard kuruluysa SSDT telemetrisi: NtOpenProcess çağrıları + engellemeler
// (IZLEME kipinde yalnız sayar/görüntüler — hiçbir şey engellemez).
// DÜRÜST SINIR: Ob callback'lerin ÇAĞRI ANLARI yürütme olayı gerektirir
// (WinDbg/EPT) — burada kayıt listesi + çağrı sayaç telemetrisi görülür.
struct UiEv { char time[12]; char txt[184]; };
static UiEv g_evs[256]; static int g_evHead = 0; static uint32_t g_evSeq = 0;
static CRITICAL_SECTION g_evCs;
static void uiEv(const char* fmt, ...)
{
    char tmp[192];
    va_list ap; va_start(ap, fmt);
    _vsnprintf(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);
    tmp[sizeof(tmp) - 1] = 0;
    SYSTEMTIME tm; GetLocalTime(&tm);
    char tbuf[12];
    _snprintf(tbuf, sizeof(tbuf), "%02d:%02d:%02d", tm.wHour, tm.wMinute, tm.wSecond);
    tbuf[11] = 0;
    EnterCriticalSection(&g_evCs);
    _snprintf(g_evs[g_evHead].time, 12, "%s", tbuf);
    _snprintf(g_evs[g_evHead].txt, 184, "%s", tmp);
    g_evs[g_evHead].txt[183] = 0;
    g_evHead = (g_evHead + 1) % 256;
    g_evSeq++;
    LeaveCriticalSection(&g_evCs);
    uiLog("[OLAY] %s", tmp);           // GENEL LOG'a da düşsün
}

// ============================================================================
// x6 API İZLE — Yol 2 (ProcessInstrumentationCallback) + Yol 3 (ETW NT Kernel Logger)
// v2.5. SIFIR SURUCU / debugStub YOK:
//   Yol 2: hedef surecin KPROCESS->InstrumentationCallback alanina (+0x2D0, 18363
//          vergilius dogrulamasi) konuk user-mode RWX sayfamizdaki kucuk bir stub
//          yazilir. Kernel her syscall BITISINDE (KiSystemServiceExit) RIP'i
//          stub'a yonlendirir: R10=donus adresi (ntdll stub+10), RAX=NTSTATUS,
//          RSP=dokunulmamis. Stub [RSP]'den cagirani da okuyup 32B'lik olayi
//          lock-free halka tampona yazar, jmp r10 ile devam eder. PatchGuard
//          KPROCESS verisine ve user-mode'a dokunmaz — SSDT yamasi YOK.
//   Yol 3: konukta hijack ile ntdll!RtlAdjustPrivilege(SeSystemProfile=11) +
//          ntdll!NtTraceControl(1=Start) cagriliyor (SystemTraceControlGuid,
//          "NT Kernel Logger", SYSTEMCALL bayragi). Kernel kendi
//          WMI_LOGGER_CONTEXT/WMI_BUFFER_HEADER tamponlarina SysClEnter/SysClExit/
//          CSwitch yazar; biz bu tamponlari host'tan RAM'den okuyuz — konukta
//          TUKEtici yok. TID, CSwitch korelasyonuyla cozulur (klasik ETW yolu).
// ============================================================================
#define AW_MAGIC        0x32574D4143ULL       // 'CMAW2'
#define AW_PAGE_SIZE    0x10000               // valloc: 64 KB RWX
#define AW_STUB_OFF     0x1000
#define AW_RING_OFF     0x2000
#define AW_CBINFO_OFF   0x40
#define AW_ENTS         1024                  // halka girdisi (32B x 1024 = 32 KB)
// konuk sayfa duzeni: +0x00 AwHdr(0x40) +0x40 cbInfo(8B) +0x1000 stub +0x2000 ring
#pragma pack(push,1)
struct AwHdr {
    uint64_t magic;          // +0x00
    uint64_t stubVa;         // +0x08
    uint64_t ringVa;         // +0x10
    uint32_t ringEnts;       // +0x18
    uint32_t entrySize;      // +0x1C
    uint32_t writeIdx;       // +0x20 (lock xadd dword — konuk sayar)
    uint32_t pad;            // +0x24
    uint64_t reserved[3];    // +0x28
};
struct AwEvt {               // 32B — stub tarafindan yazilir
    uint64_t stubRet;        // R10: ntdll stub+10 (SSN turetimi)
    uint64_t nts;            // RAX: NTSTATUS
    uint64_t callerRet;      // [RSP]: cagiranin donus adresi
    uint64_t tid;            // gs:[0x48]
};
#pragma pack(pop)

// guest stub — hand-assembled x64 (kaynak: dobutusla dogrulanan kurallar:
// callback girisinde RAX=STATUS korunmali, R10 hedef, RCX/RDX/R8/R9/R11 serbest)
static uint32_t awEmitStub(uint8_t* sc, uint64_t hdrVa, uint64_t ringVa)
{
    uint32_t n = 0;
    auto imm64 = [&](uint64_t v){ memcpy(sc + n, &v, 8); n += 8; };
    sc[n++]=0x48; sc[n++]=0xB9; imm64(hdrVa);              // mov rcx, hdr
    sc[n++]=0x41; sc[n++]=0xBB; sc[n++]=0x01; sc[n++]=0x00; sc[n++]=0x00; sc[n++]=0x00; // mov r11d,1
    sc[n++]=0xF0; sc[n++]=0x44; sc[n++]=0x0F; sc[n++]=0xC1; sc[n++]=0x59; sc[n++]=0x20; // lock xadd [rcx+0x20],r11d
    sc[n++]=0x65; sc[n++]=0x4C; sc[n++]=0x8B; sc[n++]=0x0C; sc[n++]=0x25; sc[n++]=0x48; sc[n++]=0x00; sc[n++]=0x00; sc[n++]=0x00; // mov r9, gs:[0x48]
    sc[n++]=0x45; sc[n++]=0x89; sc[n++]=0xD8;              // mov r8d, r11d (GNU as ile bayt-bayt dogrulandi)
    sc[n++]=0x41; sc[n++]=0x81; sc[n++]=0xE0; uint32_t m=AW_ENTS-1; memcpy(sc+n,&m,4); n+=4; // and r8d, ENTS-1
    sc[n++]=0x4D; sc[n++]=0x6B; sc[n++]=0xC0; sc[n++]=0x20; // imul r8, r8, 32
    sc[n++]=0x48; sc[n++]=0xBA; imm64(ringVa);             // mov rdx, ring
    sc[n++]=0x49; sc[n++]=0x01; sc[n++]=0xD0;              // add r8, rdx (49 = W|B)
    sc[n++]=0x4D; sc[n++]=0x89; sc[n++]=0x10;              // mov [r8], r10 (4D = W|R|B — GNU as ile dogrulandi)
    sc[n++]=0x49; sc[n++]=0x89; sc[n++]=0x40; sc[n++]=0x08; // mov [r8+8], rax
    sc[n++]=0x48; sc[n++]=0x8B; sc[n++]=0x14; sc[n++]=0x24; // mov rdx, [rsp]
    sc[n++]=0x49; sc[n++]=0x89; sc[n++]=0x50; sc[n++]=0x10; // mov [r8+0x10], rdx
    sc[n++]=0x4D; sc[n++]=0x89; sc[n++]=0x48; sc[n++]=0x18; // mov [r8+0x18], r9
    sc[n++]=0x41; sc[n++]=0xFF; sc[n++]=0xE2;              // jmp r10
    return n;   // 80 bayt
}

// ---- SSN haritasi: ntdll/win32u syscall stublarini RAM'den tara ----
// desen (Win10 x64): 4C 8B D1 | B8 <imm32=SSN> | [1903+: F6 04 25 .. 75 03 KVAS testi] | 0F 05 C3
struct AwSsnEntry { uint32_t ssn; uint64_t stubVa; char name[48]; };
static AwSsnEntry g_awSsn[640]; static int g_awNSsn = 0;
static uint64_t g_awSsnDtb = 0; static bool g_awSsnSorted = false;

static int awSsnCmp(const void* a, const void* b)
{
    uint64_t x = ((const AwSsnEntry*)a)->stubVa, y = ((const AwSsnEntry*)b)->stubVa;
    return x < y ? -1 : x > y ? 1 : 0;
}
// modul .text bolumunu tarayip stublari doldur (adi: export geri-cozumlemesi)
// v2.9.1 tani: 4 seviyenin HAM girisini logla (hangi seviye kiriliyor gorunsun)
static void awPteDiagLog(uint64_t dtb, uint64_t va, const char* tag)
{
    uint64_t pml4i = (va >> 39) & 0x1FF, pdpti = (va >> 30) & 0x1FF,
             pdi    = (va >> 21) & 0x1FF, pti    = (va >> 12) & 0x1FF;
    uint64_t a = 0, b = 0, c = 0, d = 0;
    bool oka = false, okb = false, okc = false, okd = false;
    {
        EngLock L;
        oka = rdP(dtb + pml4i * 8, &a, 8);
        if (oka && (a & 1)) okb = rdP((a & 0x000FFFFFFFFFF000ull) + pdpti * 8, &b, 8);
        if (okb && (b & 1)) okc = rdP((b & 0x000FFFFFFFFFF000ull) + pdi * 8, &c, 8);
        if (okc && (c & 1) && !(c & 0x80)) okd = rdP((c & 0x000FFFFFFFFFF000ull) + pti * 8, &d, 8);
    }
    uiLog("[tani %s] va=0x%llX dtb=0x%llX | PML4E=%016llX(%d) PDPT=%016llX(%d) PD=%016llX(%d,PS=%u) PTE=%016llX(%d)",
          tag, (unsigned long long)va, (unsigned long long)dtb,
          (unsigned long long)a, oka, (unsigned long long)b, okb,
          (unsigned long long)c, okc, (unsigned)((c >> 7) & 1),
          (unsigned long long)d, okd);
}
static int awBuildSsnMap(uint64_t dtb, const CuModule* mods, int nMods)
{
    g_awNSsn = 0; g_awSsnDtb = dtb; g_awSsnSorted = false;
    static const char* want[2] = { "ntdll.dll", "win32u.dll" };
    // v2.9.2: .text tarama gövdesi — dtb parametreli (hedef VE sistem süreçleriyle
    // çağrılır; ntdll/win32u baz adresi boot başına sabittir, VA'lar tüm süreçlerde aynı)
    struct AwTextRange { const CuModule* m; uint64_t start, end; bool ok; };
    AwTextRange rng[2] = {};
    uint64_t sysTried = 0;
    uint64_t lastCandDtb = 0;          // v2.9.5: son aday dtb (pas sonrasi PTE tani icin)
    // özgün dtb ile tara
    for (int pass = 0; pass < 7 && (pass < 2 || g_awNSsn < 200); pass++) {
        uint64_t useDtb = dtb;
        const char* via = "hedef";
        if (pass >= 1) {
            // v2.9.2: hedef sürecin .text sayfaları PTE=0 olabilir (demand-zero — süreç
            // hiç dokunmamış; 18:11 saha: PML4E/PDPT/PD sağlam, PTE=0000000000000000).
            // Syscall stub sayfaları sistem süreçlerinde daima eşili — csrss/lsass dtb'siyle
            // AYNI VA aralığını yeniden tara.
            static const char* sysc[] = { "csrss.exe", "lsass.exe", "services.exe",
                                          "dwm.exe", "winlogon.exe", "svchost.exe", NULL };
            bool found = false;
            for (int c = 0; sysc[c] && !found; c++) {
                for (int i = 0; i < (int)g_nProcs; i++) {
                    if (_stricmp(g_procs[i].name, sysc[c]) || g_procs[i].dtb == dtb) continue;
                    uint64_t d2 = g_procs[i].dtb;
                    if (sysTried & (1ull << c)) continue;
                    sysTried |= (1ull << c);
                    uint8_t probe[16] = {0};
                    // v2.9.2 duzeltme: probe .text BASLANGICINA (zaten PTE=0 olabilir!) degil
                    // KUSER_SHARED_DATA'ya (0x7FFE0000 — her dtb'de daima gecerli) —
                    // adayin dtb'sini dogrula, .text dokunmusluguna bagli kalma
                    if (rdV(d2, 0x7FFE0000, probe, 16)) { useDtb = d2; via = sysc[c]; found = true; lastCandDtb = d2; }
                    break;
                }
            }
            if (!found) break;
        }
        for (int w = 0; w < 2; w++) {
            const CuModule* m = NULL;
            for (int i = 0; i < nMods; i++) if (!_stricmp(mods[i].name, want[w])) { m = &mods[i]; break; }
            if (!m || m->size < 0x1000) continue;
            if (pass == 0 || !rng[w].ok) {
                // v2.9.21 KRITIK DUZELTME (21:42 saha: 3 denemede 0 stub — aday
                // pas'larda bolum cozumu HIC YAPILMIYORDU (pass==0 kosulu hedef
                // dtb'yle bir kez dusuyordu; hedefin header/section sayfasi
                // pagefile'a kiprilmissa TUM kurtarma paslari sessizce bos
                // donuyordu). Cozum: rng cozulmediyse HER pas'ta, O PASIN dtb'si
                // (hedef ya da aday) ile yeniden coz — ntdll sayfalari PAYLASIK,
                // saglikli bir dtb'den daima okunur (21:44 saha: csrss/sihost MZ OK).
                int32_t e = 0;
                if (!cuReadNtHeaders(useDtb, m->base, &e)) continue;
                uint16_t nSec = 0; uint16_t optSz = 0;
                if (!rdV(useDtb, m->base + e + 6, &nSec, 2) || !rdV(useDtb, m->base + e + 0x14, &optSz, 2)) continue;
                if (!nSec || nSec > 96) continue;
                uint64_t secTab = m->base + e + 0x18 + optSz;
                rng[w].m = m; rng[w].ok = false;
                for (int s = 0; s < nSec; s++) {
                    char nm[9] = {0};
                    rdV(useDtb, secTab + (uint64_t)s * 0x28, nm, 8);
                    uint32_t vsize = 0, vaddr = 0;
                    rdV(useDtb, secTab + (uint64_t)s * 0x28 + 8, &vsize, 4);
                    rdV(useDtb, secTab + (uint64_t)s * 0x28 + 12, &vaddr, 4);
                    if (!strcmp(nm, ".text")) {
                        rng[w].start = m->base + vaddr;
                        rng[w].end = rng[w].start + (vsize ? vsize : 0x1000);
                        rng[w].ok = true;
                        break;
                    }
                }
                if (!rng[w].ok || rng[w].end - rng[w].start < 0x10000) {
                    uiLog("[x6] %s: .text bolumu bulunamadi — SSN haritasina katki yok", want[w]);
                    rng[w].ok = false;
                    continue;
                }
                uiLog("[x6] %s: .text 0x%llX-0x%llX (%llu KB) taraniyor...", want[w],
                      (unsigned long long)rng[w].start, (unsigned long long)rng[w].end,
                      (unsigned long long)((rng[w].end - rng[w].start) >> 10));
            }
            if (!rng[w].ok) continue;
            if (pass >= 1) uiLog("[x6] %s .text yeniden taraniyor: %s dtb 0x%llX (hedef .text PTE=0)", want[w], via, (unsigned long long)useDtb);
            // 64KB parcalar halinde tara
            const uint32_t CH = 0x10000;
            uint8_t* buf = (uint8_t*)HeapAlloc(GetProcessHeap(), 0, CH + 16);
            if (!buf) continue;
            int rawHits = 0, readFails = 0;
            for (uint64_t va = rng[w].start; va < rng[w].end && g_awNSsn < 620; va += CH - 16) {
                uint64_t chunkEnd = va + CH; if (chunkEnd > rng[w].end) chunkEnd = rng[w].end;
                uint32_t len = (uint32_t)(chunkEnd - va);
                // v2.8: 4KB sayfa okumalari (64KB tek okuma motor tarafindan reddedilir)
                uint32_t pf = rdVPages(useDtb, va, buf, len);
                if (pf) readFails += pf;   // hatali sayfalar sifir doldu — kalanlar taranir
                for (uint32_t i = 0; i + 23 <= len; i++) {
                    if (buf[i] != 0x4C || buf[i+1] != 0x8B || buf[i+2] != 0xD1) continue;      // mov r10,rcx
                    if (buf[i+3] != 0xB8) continue;                                            // mov eax,imm32
                    uint32_t ssn; memcpy(&ssn, buf + i + 4, 4);
                    if (ssn > 0x1000) continue;
                    // v2.9.6 KOK DUZELTMESI (02.12 saha: csrss'de 469 x '4C 8B D1 B8' mevcut ama
                    // eski desen 0 eslesti): 18363 (1903/1909) stub'unda SSN ile syscall ARASINDA
                    // KVAS testi var — 'F6 04 25 08 03 FE 7F 01 75 03' (SharedUserData+0x308).
                    // Gercek yerlesim: 4C 8B D1 | B8 <SSN> | F6 04 25 .. 75 03 | 0F 05 | C3 | CD 2E C3,
                    // yani syscall SSN'den +18'de. Eski desen (+8) yalniz 1903 ONCESI format.
                    // Simdi '0F 05 C3' SSN'den sonraki +8..+20 penceresinde aranir.
                    bool stubOk = false;
                    for (uint32_t k = 8; k <= 20; k++)
                        if (buf[i+k] == 0x0F && buf[i+k+1] == 0x05 && buf[i+k+2] == 0xC3) { stubOk = true; break; }
                    if (!stubOk) continue;
                    rawHits++;   // v2.6: 16B hizalama varsayimi kaldirildi (12:53:02 saha: 0 stub —
                                 // stub blogu 16B hizali olmak ZORUNDA degil; desen yeterli dogrulama)
                    // tekrar (ayni stub iki kez gorulebilir — pencereler ust uste)
                    bool dup = false;
                    for (int k = 0; k < g_awNSsn && !dup; k++)
                        if (g_awSsn[k].stubVa == va + i || g_awSsn[k].ssn == ssn) dup = true;
                    if (dup) continue;
                    AwSsnEntry& E = g_awSsn[g_awNSsn];
                    E.ssn = ssn; E.stubVa = va + i;
                    E.name[0] = 0;
                    cuResolveNtName(useDtb, m->base, va + i, E.name, 47);
                    if (!E.name[0]) _snprintf(E.name, 47, "SSN_0x%X", ssn);
                    g_awNSsn++;
                }
            }
            HeapFree(GetProcessHeap(), 0, buf);
            uiLog("[x6] %s: %u desen eslesmesi, %u benzersiz stub, %u okuma hatasi (dtb: %s)", want[w], rawHits, g_awNSsn, readFails, pass == 0 ? "hedef" : via);
            if (pass == 0) {
                // v2.9 tanı: yedek yürüyüş ne kadar devrede + ilk PTE nasıl görünüyordu
                uiLog("[x6] tani: yedek yuruyus %ld rdV'de devrede | ilk PTE=0x%llX (P=%u T=%u proto=%u)",
                      InterlockedExchange(&g_awRdFb, g_awRdFb),   // okuma (sifirlamadan once)
                      (unsigned long long)g_awPteDiag,
                      (unsigned)(g_awPteDiag & 1), (unsigned)((g_awPteDiag >> 11) & 1),
                      (unsigned)((g_awPteDiag >> 10) & 1));
                InterlockedExchange(&g_awRdFb, 0); g_awPteDiag = 0;
                if (g_awNSsn == 0) {                     // v2.9.1: seviye-seviye ham döküm
                    awPteDiagLog(dtb, rng[w].start, "text-bas");
                    awPteDiagLog(dtb, m->base, "baslik-ctrl");
                }
            }
        }
    }
    if (g_awNSsn > 1) { qsort(g_awSsn, g_awNSsn, sizeof(AwSsnEntry), awSsnCmp); g_awSsnSorted = true; }
    // v2.9.5: aday dtb'lerle de stub bulunamadiysa, adayin .text sayfalarinin
    // PTE'lerini ham olarak dok — pagefile mi, gecis mi, sifir mi, ust seviye mi
    if (g_awNSsn < 200 && lastCandDtb && rng[0].ok) {
        uiLog("[x6] tani: aday dtb 0x%llX .text PTE dokumu (hedef 0x%llX ile ayni VA uzayi):",
              (unsigned long long)lastCandDtb, (unsigned long long)dtb);
        awPteDiagLog(lastCandDtb, rng[0].start, "aday-text-bas");
        awPteDiagLog(lastCandDtb, rng[0].start + 0x40000, "aday-text+40K");
        awPteDiagLog(lastCandDtb, rng[0].start + 0x9F000, "aday-text+9F0K");
    }
    return g_awNSsn;
}
// r10 (stub+10) -> SSN kaydi; komsu fallback (Halo's Gate) + disaridan (direkt
// syscall) tespiti (Nirvana v2 tarzi: donus adresi katalogda degilse DIREKT)
static const AwSsnEntry* awSsnLookup(uint64_t stubRet, bool* neighbor)
{
    if (neighbor) *neighbor = false;
    if (!g_awNSsn || !g_awSsnSorted) return NULL;
    uint64_t key = stubRet - 10;   // syscall sonrasi adres = stub + 10
    int lo = 0, hi = g_awNSsn - 1;
    while (lo <= hi) {
        int mid = (lo + hi) / 2;
        if (g_awSsn[mid].stubVa == key) return &g_awSsn[mid];
        if (g_awSsn[mid].stubVa < key) lo = mid + 1; else hi = mid - 1;
    }
    for (int k = 1; k <= 2; k++) {                 // komsu stublar (patch edilmis komsu taramasi)
        for (int sgn = -1; sgn <= 1; sgn += 2) {
            uint64_t cand = key + (uint64_t)(k * sgn) * 0x20;
            lo = 0; hi = g_awNSsn - 1;
            while (lo <= hi) {
                int mid = (lo + hi) / 2;
                if (g_awSsn[mid].stubVa == cand) { if (neighbor) *neighbor = true; return &g_awSsn[mid]; }
                if (g_awSsn[mid].stubVa < cand) lo = mid + 1; else hi = mid - 1;
            }
        }
    }
    return NULL;
}

// ---- Yol 2 kurulu durum + hedef modul haritasi (cagiran cozumlemesi) ----
static uint64_t g_awPage = 0, g_awStub = 0, g_awRing = 0, g_awHdr = 0, g_awDtb = 0;
static uint64_t g_awEprocVa = 0;          // dogrudan KPROCESS yazimi icin (Yol 2)
static uint32_t g_awPid = 0; static char g_awName[24] = {0};
static uint32_t g_awReadIdx = 0;
static uint64_t g_awSeen = 0, g_awLost = 0, g_awShown = 0;
static volatile LONG g_awInstalled = 0;
static CuModule g_awMods[96]; static int g_awNMods = 0;
static bool awCallerMod(uint64_t addr, char* out, int cap)
{
    for (int i = 0; i < g_awNMods; i++)
        if (addr >= g_awMods[i].base && addr < g_awMods[i].base + g_awMods[i].size) {
            _snprintf(out, cap, "%s+0x%llX", g_awMods[i].name,
                      (unsigned long long)(addr - g_awMods[i].base));
            return true;
        }
    _snprintf(out, cap, "0x%llX", (unsigned long long)addr);
    return false;
}

// ============================================================================
// x6 motor B: Yol 3 — ETW NT Kernel Logger (WMI_LOGGER_CONTEXT 18363 ofsetleri:
// vergilius 1909 + InfinityHook 1903/1909 dt ciktisi ile capraz dogrulandi)
// ============================================================================
#define WLC_BUFSIZE      0x04
#define WLC_LOGGERMODE   0x0C
#define WLC_GETCPUCLOCK  0x28
#define WLC_QUEUE         0x40
#define WLC_GLOBALLIST    0x60
#define WLC_CURRENTBUF    0x90
#define WLC_LOGGERNAME    0x98
#define WLC_NUMBUFFERS    0xF8
#define WLC_EVENTSLOST    0x100
#define WBH_SAVEDOFF      0x04
#define WBH_CURRENTOFF    0x08
#define WBH_TIMESTAMP     0x10
#define WBH_CLIENTCTX     0x28
#define WBH_OFFSET        0x30
#define WBH_GLOBALENTRY   0x38
#define WBH_SIZE          0x48
// kompakt PerfInfo kaydi: +0 u16 boy(8 hizali) +2 u8 im(0x11=64bit) +3 u8 0xC0
//   +4 u16 paket(8) +6 u8 tip +7 u8 grup(0x0F=perfinfo) +8 u64 ts +0x10 payload
#define ETW_TYPE_SYSCALL_ENTER  51
#define ETW_TYPE_SYSCALL_EXIT   52
#define ETW_TYPE_CSWITCH        36

static uint64_t g_etwCtx = 0;              // NT Kernel Logger WMI_LOGGER_CONTEXT VA
static uint64_t g_etwLoggerArray = 0;     // EtwpLoggerContext[] VA (nt .data)
static uint64_t g_etwPropsVa = 0, g_etwDtb = 0, g_etwEprocVa = 0;
static uint32_t g_etwPid = 0; static char g_etwName[24] = {0};
static volatile LONG g_etwOn = 0;
static uint32_t g_etwFlags = 0x97;        // SYSTEMCALL|CSWITCH|PROCESS|THREAD|IMAGE
struct EtwBufTrack { uint64_t va; uint32_t lastOff; };
static EtwBufTrack g_etwBufs[64]; static int g_nEtwBufs = 0;
static uint32_t g_cpuTid[64];              // CSwitch korelasyon durumu (per-CPU)
static uint64_t g_etwSeen = 0, g_etwSwLost = 0, g_etwBufWalks = 0;
// SSDT hedef haritasi (SysCallAddress -> SSN; NtOpenProcess ile kalibre)
static uint64_t* g_ssdtTargets = NULL; static uint32_t g_ssdtN = 0; static bool g_ssdtCalibrated = false;

// ntoskrnl .text icinde EtwpLoggerContext[] isaretcisini bul (InfinityHook imzasi)
static bool etwFindLoggerArray(uint64_t* arrOut)
{
    if (!cmInitKernel() || !g_kinfo.ntBase || !g_kinfo.ntEnd) return false;
    uint64_t sdtb = vgGetSystemDtb ? vgGetSystemDtb() : 0;
    if (!sdtb) return false;
    const uint32_t CH = 0x10000;
    uint8_t* buf = (uint8_t*)HeapAlloc(GetProcessHeap(), 0, CH + 0x60);
    if (!buf) return false;
    bool found = false;
    for (uint64_t va = g_kinfo.ntBase; va < g_kinfo.ntEnd && !found; va += CH - 0x60) {
        uint64_t ce = va + CH; if (ce > g_kinfo.ntEnd) ce = g_kinfo.ntEnd;
        uint32_t len = (uint32_t)(ce - va);
        if (!rdV(sdtb, va, buf, len)) break;
        for (uint32_t i = 0; i + 0x40 < len && !found; i++) {
            if (buf[i] != 0x2C || buf[i+1] != 0x08 || buf[i+2] != 0x04 ||
                buf[i+3] != 0x38 || buf[i+4] != 0x0C) continue;      // 2C 08 04 38 0C
            // pesinden gelen lea reg,[rip+rel32] = dizinin adresi
            for (uint32_t j = 5; j < 0x38; j++) {
                if ((buf[i+j] != 0x48 && buf[i+j] != 0x4C) || buf[i+j+1] != 0x8D) continue;
                int32_t rel; memcpy(&rel, buf + i + j + 2, 4);
                uint64_t tgt = va + i + j + 7 + (int64_t)rel;
                if (tgt < g_kinfo.ntBase || tgt >= g_kinfo.ntEnd) continue;
                // dogrulama: ilk girisler ya NULL ya kernel isaretcileri
                uint64_t p0 = 0, p1 = 0;
                if (!rdV(sdtb, tgt, &p0, 8) || !rdV(sdtb, tgt + 8, &p1, 8)) continue;
                bool ok0 = p0 == 0 || (p0 >= 0xFFFF800000000000ULL && p0 < 0xFFFFFFFFFFFF0000ULL);
                bool ok1 = p1 == 0 || (p1 >= 0xFFFF800000000000ULL && p1 < 0xFFFFFFFFFFFF0000ULL);
                if (ok0 && ok1) { *arrOut = tgt; found = true; break; }
            }
        }
    }
    HeapFree(GetProcessHeap(), 0, buf);
    return found;
}
// diziyi gez; adi "NT Kernel Logger" olan baglami dondur
static uint64_t etwFindCtxByName(void)
{
    uint64_t sdtb = vgGetSystemDtb ? vgGetSystemDtb() : 0;
    if (!sdtb) return 0;
    uint64_t arr = g_etwLoggerArray;
    if (!arr && !etwFindLoggerArray(&arr)) return 0;
    g_etwLoggerArray = arr;
    for (int i = 0; i < 64; i++) {
        uint64_t ctx = 0;
        if (!rdV(sdtb, arr + (uint64_t)i * 8, &ctx, 8) || !ctx) continue;
        if (ctx < 0xFFFF800000000000ULL) continue;
        uint16_t len = 0; uint64_t nbuf = 0;
        if (!rdV(sdtb, ctx + WLC_LOGGERNAME, &len, 2)) continue;
        if (!rdV(sdtb, ctx + WLC_LOGGERNAME + 8, &nbuf, 8) || !nbuf) continue;
        if (len != 32) continue;                    // L"NT Kernel Logger" = 16 wchar
        wchar_t nm[20] = {0};
        if (!rdV(sdtb, nbuf, nm, 32)) continue;
        if (wcsncmp(nm, L"NT Kernel Logger", 16) == 0) return ctx;
    }
    return 0;
}
// SysCallAddress (nt!Nt*) -> SSN; bir kez kurulan SSDT hedef haritasiyla
static bool awSsdtBuildTargets(void)
{
    if (!cmInitKernel()) return false;
    if (!g_kinfo.ssdtArrayVa || !g_kinfo.ssdtLimit) return false;
    // kalibrasyon: NtOpenProcess indeksiyle formulu dogrula
    // hedef = <taban> + (SSDT[i] >> 4); taban = KiServiceTable ya da ntBase
    if (!g_ssdtCalibrated) {
        uint32_t e = 0;
        if (!rdV(vgGetSystemDtb(), g_kinfo.ssdtArrayVa + (uint64_t)g_kinfo.openProcessIndex * 4, &e, 4))
            return false;
        if (g_kinfo.ssdtArrayVa + (e >> 4) == g_kinfo.ntOpenProcessVa ||
            g_kinfo.ssdtOpenProcessVa == g_kinfo.ntOpenProcessVa)
            g_ssdtCalibrated = true;
        else if (g_kinfo.ntBase + (e >> 4) == g_kinfo.ntOpenProcessVa) {
            // nt tabanli formül: hedef tabanini degistir
            g_ssdtCalibrated = true;
            g_kinfo.ssdtArrayVa = g_kinfo.ntBase;
        }
        if (!g_ssdtCalibrated) { uiLog("[x6] SSDT formulu dogrulanamadi (18363 degil mi?)"); return false; }
    }
    if (g_ssdtTargets) { HeapFree(GetProcessHeap(), 0, g_ssdtTargets); g_ssdtTargets = NULL; }
    g_ssdtN = g_kinfo.ssdtLimit > 0x800 ? 0x800 : g_kinfo.ssdtLimit;
    g_ssdtTargets = (uint64_t*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, (SIZE_T)g_ssdtN * 8);
    if (!g_ssdtTargets) { g_ssdtN = 0; return false; }
    uint32_t ents[512];
    for (uint32_t base = 0; base < g_ssdtN; base += 512) {
        uint32_t n = g_ssdtN - base; if (n > 512) n = 512;
        if (!rdV(vgGetSystemDtb(), g_kinfo.ssdtArrayVa + (uint64_t)(base + 0) * 4, ents, n * 4)) {
            for (uint32_t i = 0; i < n; i++)
                rdV(vgGetSystemDtb(), g_kinfo.ssdtArrayVa + (uint64_t)(base + i) * 4, &ents[i], 4);
        }
        for (uint32_t i = 0; i < n; i++)
            g_ssdtTargets[base + i] = g_kinfo.ssdtArrayVa + (ents[i] >> 4);
    }
    return g_ssdtN > 0;
}
static int awSsdtIndex(uint64_t target)
{
    for (uint32_t i = 0; i < g_ssdtN; i++) if (g_ssdtTargets[i] == target) return (int)i;
    return -1;
}

// ---- Yol 3: konuk props tamponu kur (WMI_LOGGER_INFORMATION — NtTraceControl ABI) ----
// duzen: +0x000 props (Wnode.BufferSize=0x400) +0x100 "NT Kernel Logger" +0x180 ""
//        +0x200 enable-out +0x208 retLen +0x210 NTSTATUS slotu
struct EtwSsdtEntry { uint64_t addr; uint32_t ssn; };
static void etwBuildProps(uint8_t* p, uint32_t enableFlags)
{
    ZeroMemory(p, 0x400);
    *(uint32_t*)(p + 0x00) = 0x400;               // Wnode.BufferSize (toplam bolge)
    *(uint32_t*)(p + 0x28) = 1;                   // Wnode.ClientContext = PERFCOUNTER
    *(uint32_t*)(p + 0x2C) = 0x00020000;           // TRACE_HEADER_FLAG_TRACED_GUID
    // Wnode.Guid = SystemTraceControlGuid {9e814aad-3204-11d2-9a82-006008a86939}
    static const uint8_t guid[16] = { 0xAD,0x14,0x81,0x9E,0x04,0x32,0xD2,0x11,
                                      0x9A,0x82,0x00,0x60,0x08,0xA8,0x69,0x39 };
    memcpy(p + 0x10, guid, 16);
    *(uint32_t*)(p + 0x30) = 0;                   // BufferSize (kernel secer)
    *(uint32_t*)(p + 0x40) = 0x00000100 | 0x02000000; // LogFileMode: REAL_TIME | SYSTEM_LOGGER
    *(uint32_t*)(p + 0x48) = enableFlags;         // EnableFlags (SYSTEMCALL|CSWITCH|...)
    // LoggerName (UNICODE_STRING @+0x90): len=32, max=64, buf=props+0x100
    *(uint16_t*)(p + 0x90) = 32; *(uint16_t*)(p + 0x92) = 64;
    *(uint64_t*)(p + 0x98) = 0x100;               // goreli — cagri oncesi sayfa VA'ya cevrilir
    // LogFileName (UNICODE_STRING @+0x80): bos (yalniz bellek ici oturum)
    *(uint16_t*)(p + 0x80) = 0; *(uint16_t*)(p + 0x82) = 64;
    *(uint64_t*)(p + 0x88) = 0x180;
    wchar_t* w = (wchar_t*)(p + 0x100);
    const wchar_t* src = L"NT Kernel Logger";
    for (int i = 0; src[i]; i++) w[i] = src[i];
    *(wchar_t*)(p + 0x180) = 0;
}

// ---- genel ikili-cagri shellcode (hijack custom kipi) ----
// fn1(4 arg) + fn2(4 kayit + 2 yigin arg) + RAX'i resultSlot'a yaz; 0x38 cerceve
static uint32_t awEmitDualCall(uint8_t* sc, bool callFn1,
                               uint64_t fn1, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                               uint64_t fn2, uint64_t b1, uint64_t b2, uint64_t b3, uint64_t b4,
                               uint64_t b5, uint64_t b6, uint64_t resultSlot)
{
    uint32_t n = 0;
    auto imm64 = [&](uint64_t v){ memcpy(sc + n, &v, 8); n += 8; };
    sc[n++]=0x48; sc[n++]=0x83; sc[n++]=0xEC; sc[n++]=0x38;      // sub rsp,0x38
    if (callFn1) {
        sc[n++]=0x48; sc[n++]=0xB9; imm64(a1);                   // mov rcx,a1
        sc[n++]=0x48; sc[n++]=0xBA; imm64(a2);                   // mov rdx,a2
        sc[n++]=0x49; sc[n++]=0xB8; imm64(a3);                   // mov r8,a3
        sc[n++]=0x49; sc[n++]=0xB9; imm64(a4);                   // mov r9,a4
        // v2.9.57: fn1 5.arg slotu [rsp+0x20] sifirlanir — WPM gibi 5-arg
        // fonksiyonlarda lpNumberOfBytesWritten=NULL (çöp işaretçi riski);
        // 4-arg fonksiyonlarda ölü alan, zararsız.
        sc[n++]=0x48; sc[n++]=0xC7; sc[n++]=0x44; sc[n++]=0x24; sc[n++]=0x20;
        sc[n++]=0x00; sc[n++]=0x00; sc[n++]=0x00; sc[n++]=0x00;  // mov qword [rsp+0x20],0
        sc[n++]=0x48; sc[n++]=0xB8; imm64(fn1);                  // mov rax,fn1
        sc[n++]=0xFF; sc[n++]=0xD0;                              // call rax
    }
    sc[n++]=0x48; sc[n++]=0xB9; imm64(b1);
    sc[n++]=0x48; sc[n++]=0xBA; imm64(b2);
    sc[n++]=0x49; sc[n++]=0xB8; imm64(b3);
    sc[n++]=0x49; sc[n++]=0xB9; imm64(b4);
    sc[n++]=0x48; sc[n++]=0xB8; imm64(b5);                       // mov rax,b5
    sc[n++]=0x48; sc[n++]=0x89; sc[n++]=0x44; sc[n++]=0x24; sc[n++]=0x20; // mov [rsp+0x20],rax
    sc[n++]=0x48; sc[n++]=0xB8; imm64(b6);
    sc[n++]=0x48; sc[n++]=0x89; sc[n++]=0x44; sc[n++]=0x24; sc[n++]=0x28; // mov [rsp+0x28],rax
    sc[n++]=0x48; sc[n++]=0xB8; imm64(fn2);
    sc[n++]=0xFF; sc[n++]=0xD0;                                   // call rax
    sc[n++]=0x48; sc[n++]=0xA3; imm64(resultSlot);               // mov [slot],rax
    sc[n++]=0x48; sc[n++]=0x83; sc[n++]=0xC4; sc[n++]=0x38;      // add rsp,0x38
    sc[n++]=0xC3;                                                // ret
    return n;
}

// ---- cok-turlu op zinciri icin askiya al / devam et yardimcilari ----
// v2.6: bekleme sirasinda ilerleme logu (kullanici "asti" saniyor ve KURTARMA'ya
// basiyor — bu cift op yaristirip vmx'i olduruyor; gorunur ilerleme onemli)
static void awWait(const char* tag, uint32_t ms)
{
    uint32_t done = 0;
    while (done < ms) {
        uint32_t step = (ms - done > 4000) ? 4000 : (ms - done);
        Sleep(step); done += step;
        if (done < ms) uiLog("[%s] konuk calisiyor... %u/%u ms (bekleme normal — KURTARMA'ya basmayin)", tag, done, ms);
    }
}
// v2.9.42: suspend dongusu olmus VM'i kendi kendine kurtarir
// (recete 03.12 saha: checkpoint CIFTI .vmss+.vmem BIRLIKTE silinmeli —
// tek basina .vmem silinirse vmx her start'ta "resume fail" ile olur;
// Snapshot* dosyalari KULLANICI anlik goruntusu — dokunulmaz).
// Sonuc: temiz disk boot (auto-login ~2-3 dk). g_awVmRecovered=true doner.
bool g_awVmRecovered = false;
static void awRecoverDeadVm(const char* tag)
{
    char st[MAX_PATH + 48]; char o[256]; DWORD e;
    char vmxA[MAX_PATH + 32]; int k = 0;
    for (; g_curVmx[k] && k < MAX_PATH-1; k++) vmxA[k] = (char)g_curVmx[k];
    vmxA[k] = 0;
    uiLog("[%s] KURTARMA: stop hard (vmx olmus veya API bozuk)...", tag);
    _snprintf(st, sizeof(st), "stop \"%s\" hard", vmxA);
    vmrunExec(st, o, sizeof(o), &e);
    Sleep(4000);
    // v2.9.45 (10:2x saha): API guc-durum makinesi TAKILI kalabilir (10:01'de
    // oldurulen mid-suspend vmrun'dan beri: vmx yasiyor + liste goruyor ama
    // guc islemleri 20+ dk "not powered on") — stop da reddeder. vmx hala
    // calisiyorsa SURECI OLDUR (sert kapatma; asagidaki checkpoint temizligi +
    // temiz disk boot reçetesi zaten bozulmus durumu atar).
    if (uiVmxProcessCount() > 0) {
        uiLog("[%s] KURTARMA: vmx sureci hala yasiyor (API bozuk) — olduruluyor...", tag);
        system("taskkill /F /IM vmware-vmx.exe >nul 2>&1");
        Sleep(3000);
        // v2.9.49 (18:53 saha: "CHECKPOINT SILINEMEDI" — 4 adlandirilmis taskkill
        // YETMIYOR; basarili manual temizlik Get-Process vmware* JOKER ile
        // TUM destek sureclerini olduruyordu (mks/authd/helper'lar .vmem
        // taniticisi tutabiliyor). PowerShell joker kill:
        system("powershell -NoProfile -Command \"Get-Process vmware* -ErrorAction SilentlyContinue | Stop-Process -Force\" >nul 2>&1");
        system("taskkill /F /IM vmrun.exe >nul 2>&1");
        Sleep(8000);
    }
    // v2.9.46 (11:1x saha, MANUEL KANIT: motor bagli DEGILKEN bile her kurtarma
    // dongusunden sonra aski "not powered on" dusuyor — kurtarma vmx'i olduruyor
    // AMA hostd servis kaydi bayatiyor + .lck kilit dizinleri kaliyor. BASARILI
    // manual recete: surecler + KILITLER + SERVISLER birlikte). Diger VMware
    // surecleri + .lck kilit dizinleri + hostd yeniden baslatma:
    {
        wchar_t dirL[MAX_PATH]; int qL = 0;
        for (; g_curVmx[qL] && qL < MAX_PATH - 1; qL++) dirL[qL] = (wchar_t)(unsigned char)g_curVmx[qL];
        dirL[qL] = 0;
        wchar_t* slL = wcsrchr(dirL, L'\\'); if (slL) *slL = 0;
        wchar_t patL[MAX_PATH]; _snwprintf(patL, MAX_PATH, L"%s\\*.lck", dirL);
        WIN32_FIND_DATAW fdL;
        HANDLE hfL = FindFirstFileW(patL, &fdL);
        if (hfL != INVALID_HANDLE_VALUE) {
            do {
                char fullA[MAX_PATH * 2];
                int cL = 0;
                wchar_t fullW[MAX_PATH];
                _snwprintf(fullW, MAX_PATH, L"%s\\%s", dirL, fdL.cFileName);
                for (; fullW[cL] && cL < MAX_PATH * 2 - 1; cL++) fullA[cL] = (char)fullW[cL];
                fullA[cL] = 0;
                char cmdL[MAX_PATH * 2 + 32];
                _snprintf(cmdL, sizeof(cmdL), "rd /s /q \"%s\"", fullA);
                if (system(cmdL) == 0)
                    uiLog("[%s] KURTARMA: kilit dizini silindi %s", tag, fdL.cFileName);
            } while (FindNextFileW(hfL, &fdL));
            FindClose(hfL);
        }
    }
    uiLog("[%s] KURTARMA: VMwareHostd servisi yeniden baslatiliyor...", tag);
    system("net stop VMwareHostd >nul 2>&1");
    Sleep(4000);
    system("net start VMwareHostd >nul 2>&1");
    Sleep(4000);
    wchar_t dirW[MAX_PATH]; int q = 0;
    for (; g_curVmx[q] && q < MAX_PATH - 1; q++) dirW[q] = (wchar_t)(unsigned char)g_curVmx[q];
    dirW[q] = 0;
    wchar_t* sl = wcsrchr(dirW, L'\\'); if (sl) *sl = 0;
    wchar_t pat[MAX_PATH]; _snwprintf(pat, MAX_PATH, L"%s\\*", dirW);
    WIN32_FIND_DATAW fd;
    HANDLE hf = FindFirstFileW(pat, &fd);
    if (hf != INVALID_HANDLE_VALUE) {
        do {
            if ((wcsstr(fd.cFileName, L".vmem") || wcsstr(fd.cFileName, L".vmss")) &&
                !wcsstr(fd.cFileName, L"Snapshot")) {
                wchar_t fullW[MAX_PATH]; _snwprintf(fullW, MAX_PATH, L"%s\\%s", dirW, fd.cFileName);
                // v2.9.47 (18:2x saha: DeleteFileW SESSIZCE basarisiz — 0 dosya
                // silindi, start RESTORE oldu, ayni dunya geri geldi, API bozuk
                // kaldi). cmd yolunu kullan: attrib -r + del /f (PowerShell
                // Remove-Item -Force ile ayni guc) + GERI SAYIM dogrulamasi.
                char fullA[MAX_PATH * 2]; int cA = 0;
                for (; fullW[cA] && cA < MAX_PATH * 2 - 1; cA++) fullA[cA] = (char)fullW[cA];
                fullA[cA] = 0;
                char cmdA[MAX_PATH * 2 + 48];
                // v2.9.48 (18:45:58 saha: "kalan checkpoint dosyasi: 1" — tek
                // tur silme yetmiyor, taniticilar yavas kapaniyor). 3 TUR:
                // attrib -r + del /f + 4 sn aralarla.
                bool silindi = false; int tur = 0;
                for (tur = 0; tur < 3 && !silindi; tur++) {
                    if (tur) Sleep(4000);
                    _snprintf(cmdA, sizeof(cmdA), "attrib -r -s -h \"%s\" >nul 2>&1", fullA);
                    system(cmdA);
                    _snprintf(cmdA, sizeof(cmdA), "del /f /q \"%s\" >nul 2>&1", fullA);
                    system(cmdA);
                    if (GetFileAttributesW(fullW) == INVALID_FILE_ATTRIBUTES) silindi = true;
                }
                if (silindi)
                    uiLog("[%s] KURTARMA: checkpoint silindi (tur %d, del /f)", tag, tur);
                else
                    uiLog("[%s] KURTARMA: CHECKPOINT SILINEMEDI — 3 tur (dosya kilitli, surec tutuyor)", tag);
            }
        } while (FindNextFileW(hf, &fd));
        FindClose(hf);
    }
    // v2.9.47: GERI SAYIM — kalan checkpoint sayisi 0 DEGILSE start RESTORE
    // olur ve API bozuk kalir (18:2x saha kaniti) — buyuk uyarisi:
    {
        int kalan = 0;
        wchar_t patK[MAX_PATH]; _snwprintf(patK, MAX_PATH, L"%s\\*", dirW);
        WIN32_FIND_DATAW fdK;
        HANDLE hfK = FindFirstFileW(patK, &fdK);
        if (hfK != INVALID_HANDLE_VALUE) {
            do {
                if ((wcsstr(fdK.cFileName, L".vmem") || wcsstr(fdK.cFileName, L".vmss")) &&
                    !wcsstr(fdK.cFileName, L"Snapshot")) kalan++;
            } while (FindNextFileW(hfK, &fdK));
            FindClose(hfK);
        }
        uiLog("[%s] KURTARMA: kalan checkpoint dosyasi: %d (0 olmali — degilse start RESTORE olur!)", tag, kalan);
    }
    uiLog("[%s] KURTARMA: start (temiz disk boot) + 150 sn boot bekleme...", tag);
    _snprintf(st, sizeof(st), "start \"%s\"", vmxA);
    vmrunExec(st, o, sizeof(o), &e);
    Sleep(150000);
    uiLog("[%s] KURTARMA: tamam — konuk taze (kurulum bastan denenebilir)", tag);
    g_awVmRecovered = true;
}

static bool awSuspendCycle(const char* tag)
{
    char args[MAX_PATH + 32]; char vmxA[MAX_PATH]; int k = 0;
    for (; g_curVmx[k] && k < MAX_PATH-1; k++) vmxA[k] = (char)g_curVmx[k];
    vmxA[k] = 0;
    _snprintf(args, sizeof(args), "suspend \"%s\"", vmxA);
    uiLog("[%s] VM askiya aliniyor (sonuc/ikinci tur icin)...", tag);
    // v2.9.51 (19:20 saha: ilk aski TUTUYOR, resume'dan ~10 sn sonraki tur
    // askisi 50 sn ASILIYOR → timeout-kill → API "not powered on" cokeru.
    // vmx'in resume sonrasi oturma suresi ~30-60 sn (tembel sayfa dolumu).
    // Askidan once 30 sn bekle — garanti sakin vmx.
    // v2.9.69 (16:3x saha: TAZE dunyalarda "tur sonu aski" zinciri — kurtarma
    // sonrasi ilk turlarda aski ASILIYOR (VMRUN-TIMEOUT → kurtarma → AYNI).
    // v2.9.51'in kendi notu: vmx'in resume sonrasi oturmasi ~30-60 sn; taze
    // dunyada tembel sayfa dolumu DAHA YAVAS → 30 sn alt sinir yetmiyor.
    // 30 → 50 sn (orta nokta; maliyet ~+20 sn/tur).
    uiLog("[%s] aski oncesi 50 sn vmx oturma bekleme (resume tasfiyesi — v2.9.69)...", tag);
    Sleep(50000);
    char out[512]; DWORD ec = 1;
    // v2.9.37 (08:09 saha: resume'un hemen ardindan suspend "Unknown error"
    // veriyor AMA VM CALISIYOR KALIYOR — vmx resume tasfiyesini bitirmemis;
    // GECICI). 3 deneme, aralarinda 8/12 sn bekleme. VM gercekten olmeden
    // (vmrun list'te yoksa) pes et.
    // v2.9.43 (10:15 saha): resume'un hemen ardindan (~45 sn) suspend "not
    // powered on" VEREBILIR — AMA VM YASIYOR + SAATLERDIR CALISAN VM'E suspend
    // CALISIYOR → vmx resume tasfiyesi ~60-90 sn suruyor, API guc-durum
    // makinesi gecis yapiyor. VM yasiyorsa UZUN beklemeyle tekrar: 5 deneme,
    // "not powered on" ozelinde 25/45 sn aralar.
    bool sawNotPowered = false;
    for (int attempt = 0; attempt < 5; attempt++) {
        ZeroMemory(out, sizeof(out));
        vmrunExec(args, out, sizeof(out), &ec);
        Sleep(attempt == 0 ? 5000 : 8000);
        if (ec == 0 && !strstr(out, "Error") && !strstr(out, "error")) break;
        out[511] = 0;
        if (strstr(out, "not powered on")) sawNotPowered = true;
        uiLog("[%s] not: suspend deneme %d basarisiz (rc=%u): %.100s — bekleyip tekrar",
              tag, attempt + 1, ec, out);
        if (strstr(out, "VMRUN-TIMEOUT")) {
            // v2.9.53 (20:30 saha): asili-askinin timeout-kill'i API'yi ZATEN
            // curuttu ("not powered on" ailesi) — kalan 4 deneme bosuna ~4 dk.
            // Direkt kurtarmaya dus: her asili-aski dongusunden ~4 dk kazanc.
            uiLog("[%s] not: VMRUN-TIMEOUT — aski gercekten asildi, denemeler atlanip kurtarmaya geciliyor (v2.9.53)", tag);
            sawNotPowered = true;
            break;
        }
        if (attempt < 4) {
            if (uiVmxProcessCount() > 0 && strstr(out, "not powered on"))
                Sleep(attempt < 2 ? 25000 : 45000);
            else
                Sleep(attempt == 0 ? 3000 : 4000);
        }
    }
    if (ec != 0 || strstr(out, "Error") || strstr(out, "error")) {
        out[511] = 0;
        uiLog("[%s] HATA: suspend 5 denemede BASARISIZ (rc=%u): %.150s", tag, ec, out);
        // v2.9.42/45: vmx olu VEYA API guc-durumu takili ("not powered on"
        // tekrarladi — tek care vmx'i yeniden baslatmak) → otomatik kurtarma
        // (stop + vmx oldurme + checkpoint cifti temizligi + temiz disk boot).
        if (uiVmxProcessCount() == 0 || sawNotPowered) {
            awRecoverDeadVm(tag);
        } else {
            uiLog("[%s] ikinci tur IPTAL — VM calisiyor durumda, dokunulmadi", tag);
        }
        return false;
    }
    if (!uiFindVmemFor(g_curVmx) || !uiReinitMode(true)) {
        uiLog("[%s] HATA: .vmem alinamadi (VMware UI acik mi?)", tag);
        return false;
    }
    return true;
}
static void awResumeCycle(const char* tag, uint32_t waitMs)
{
    char args[MAX_PATH + 32]; char vmxA[MAX_PATH]; int k = 0;
    for (; g_curVmx[k] && k < MAX_PATH-1; k++) vmxA[k] = (char)g_curVmx[k];
    vmxA[k] = 0;
    // v2.9.44 (10:2x saha, 5-deneme kaniti): CALISAN VM'e vmrun start
    // ("already started") API'nin guc-durum makinesini BOZUYOR — sonraki
    // suspend'ler 5+ dk "not powered on" veriyor. ONCE list ile kontrol:
    // vmrun list yalniz CALISAN VM'leri yazar (askidakiler listede yok).
    // Calisiyorsa start HIC CAGRILMAZ.
    bool zaten = false;
    {
        char lo[1200]; DWORD lec;
        if (vmrunExec("-T ws list", lo, sizeof(lo), &lec))
            zaten = (strstr(lo, vmxA) != NULL);
    }
    char out[512]; DWORD ec;
    ZeroMemory(out, sizeof(out));
    if (zaten) {
        uiLog("[%s] VM zaten calisiyor — vmrun start ATLANDI (API guc-durumu korunuyor)", tag);
    } else {
        _snprintf(args, sizeof(args), "start \"%s\"", vmxA);
        uiLog("[%s] VM devam ettiriliyor (konuk cagriyi yurutuyor)...", tag);
        vmrunExec(args, out, sizeof(out), &ec);
        if (ec != 0 && strstr(out, "already")) {
            out[511] = 0;
            uiLog("[%s] not: VM zaten calisiyormus (vmrun start atlandi): %.80s", tag, out);
        }
    }
    awWait(tag, waitMs);
}

// ---- x6 ortak satir tamponu (poll doldurur, /api/aw bicimlendirir) ----
// kind: 0=Yol3 SysClEnter | 1=Yol2 donus | 2=Yol2 DIREKT syscall tespiti
struct AwRow { uint64_t ts, nts; uint32_t tid, pid, cpu, ssn; uint8_t kind;
              char api[56], extra[64], proc[24]; };
static AwRow g_awRows[96]; static int g_awNRows = 0;

// Yol 2 poll: halka tamponun yeni girdilerini oku → satirlar
// donus: >=0 satir; -1 kurulu degil; -2 sayfa/hedef gitmis (magic bozuk)
static int awPollYol2(void)
{
    g_awNRows = 0;
    if (!g_awInstalled || !g_awHdr || !g_awDtb) return -1;
    AwHdr h; ZeroMemory(&h, sizeof(h));
    if (!rdV(g_awDtb, g_awHdr, &h, sizeof(h)) || h.magic != AW_MAGIC) return -2;
    uint32_t wIdx = h.writeIdx;
    uint32_t delta = wIdx - g_awReadIdx;
    if (!delta) return 0;
    uint32_t count = delta;
    if (delta > AW_ENTS) { g_awLost += delta - AW_ENTS; count = AW_ENTS; g_awReadIdx = wIdx - AW_ENTS; }
    if (count > 96) count = 96;
    for (uint32_t i = 0; i < count; i++) {
        AwEvt e; ZeroMemory(&e, sizeof(e));
        if (!rdV(g_awDtb, g_awRing + (uint64_t)((g_awReadIdx + i) & (AW_ENTS - 1)) * 32, &e, 32))
            continue;
        AwRow& R = g_awRows[g_awNRows++]; ZeroMemory(&R, sizeof(R));
        R.tid = (uint32_t)e.tid; R.pid = g_awPid; R.nts = e.nts; R.ts = 0;
        bool nb = false;
        const AwSsnEntry* s = awSsnLookup(e.stubRet, &nb);
        if (s) { R.ssn = s->ssn; _snprintf(R.api, 55, "%s%s", s->name, nb ? " (komsu)" : ""); R.kind = 1; }
        else { R.ssn = 0xFFFFFFFF; R.kind = 2; _snprintf(R.api, 55, "DIREKT/SONSUZ 0x%llX", e.stubRet); }
        awCallerMod(e.callerRet, R.extra, 63);
        _snprintf(R.proc, 23, "%s", g_awName);
    }
    g_awReadIdx += count; g_awSeen += count;
    return g_awNRows;
}

// ---- Yol 3 poll: WMI bufferlari gez → ham olaylar → CSwitch korelasyonu ----
struct EtwRaw { uint64_t ts, sysAddr; uint32_t tid, cpu; uint8_t type; };
static int etwPollYol3(void)
{
    g_awNRows = 0;
    if (!g_etwOn) return -1;
    if (!g_etwCtx) { g_etwCtx = etwFindCtxByName(); if (!g_etwCtx) return -3; }
    uint64_t sdtb = vgGetSystemDtb ? vgGetSystemDtb() : 0;
    if (!sdtb) return -4;
    static EtwRaw raws[256]; int nRaws = 0;
    // baglam listesi yuruyusu: GlobalList (tum tamponlar) + BufferQueue (serbest
    // kuyrugu) + CurrentBuffer — farkli build'lerde zincir farkli olabilir,
    // ucu de gezilir, tampon VA'larina gore yinelenmez
    uint64_t lists[3] = { g_etwCtx + WLC_GLOBALLIST, g_etwCtx + WLC_QUEUE, 0 };
    uint64_t cb = 0;
    rdV(sdtb, g_etwCtx + WLC_CURRENTBUF, &cb, 8);
    if (cb & ~7ULL) { cb &= ~7ULL; if (cb >= 0xFFFF800000000000ULL) lists[2] = cb + WBH_GLOBALENTRY; }
    for (int li = 0; li < 3 && lists[li]; li++) {
    uint64_t head = lists[li];
    uint64_t cur = 0;
    if (!rdV(sdtb, head, &cur, 8) || !cur) continue;
    uint32_t walks = 0;
    while (cur != head && walks < 40) {
        if (cur < 0xFFFF800000000000ULL) break;             // cop isaretc — dur
        uint64_t buf = cur - WBH_GLOBALENTRY;
        bool seen = false;
        for (int i = 0; i < g_nEtwBufs; i++) if (g_etwBufs[i].va == buf) { seen = true; break; }
        EtwBufTrack* T = NULL;
        if (!seen && g_nEtwBufs < 64) { T = &g_etwBufs[g_nEtwBufs++]; T->va = buf; T->lastOff = WBH_SIZE; }
        else if (seen) { for (int i = 0; i < g_nEtwBufs; i++) if (g_etwBufs[i].va == buf) { T = &g_etwBufs[i]; break; } }
        uint8_t b[0x40];
        if (T && rdV(sdtb, buf, b, 0x40)) {
            uint32_t bufSize, endOff, curOff; uint16_t cpu;
            memcpy(&bufSize, b, 4);
            memcpy(&endOff, b + WBH_OFFSET, 4);
            memcpy(&curOff, b + WBH_CURRENTOFF, 4);
            memcpy(&cpu, b + WBH_CLIENTCTX, 2); if (cpu >= 64) cpu = 63;
            if (endOff < WBH_SIZE || endOff > bufSize) {
                if (curOff >= WBH_SIZE && curOff <= bufSize) endOff = curOff; else endOff = WBH_SIZE;
            }
            if (endOff < T->lastOff) T->lastOff = WBH_SIZE;      // sayfa geri verildi
            uint32_t from = T->lastOff < WBH_SIZE ? WBH_SIZE : T->lastOff;
            if (endOff > from && endOff - from <= 0x2000) {
                static uint8_t ev[0x2000];
                uint32_t span = endOff - from;
                if (rdV(sdtb, buf + from, ev, span)) {
                    uint32_t off = 0;
                    while (off + 0x18 <= span && nRaws < 250) {
                        uint16_t size; memcpy(&size, ev + off, 2);
                        if (size < 0x18 || (size & 7) || off + size > span) break;
                        uint8_t marker = ev[off+2], type = ev[off+6], group = ev[off+7];
                        uint64_t ts; memcpy(&ts, ev + off + 8, 8);
                        if (marker == 0x11 && group == 0x0F && (type == 51 || type == 52)) {
                            uint64_t sa; memcpy(&sa, ev + off + 0x10, 8);
                            raws[nRaws].ts = ts; raws[nRaws].sysAddr = sa;
                            raws[nRaws].cpu = cpu; raws[nRaws].type = type;
                            raws[nRaws].tid = 0; nRaws++;
                        } else if (marker == 0x11 && group == 0x05 && type == ETW_TYPE_CSWITCH) {
                            uint32_t nt; memcpy(&nt, ev + off + 0x10, 4);
                            raws[nRaws].ts = ts; raws[nRaws].tid = nt;
                            raws[nRaws].cpu = cpu; raws[nRaws].type = 0;
                            raws[nRaws].sysAddr = 0; nRaws++;
                        }
                        off += size;
                    }
                    T->lastOff = from + off;
                }
            } else if (endOff > from) T->lastOff = endOff;       // cok geride kaldi → atla
        }
        uint64_t next = 0;
        if (!rdV(sdtb, cur, &next, 8) || !next) break;
        cur = next; walks++;
    }
    }   // li: uc baglam listesi de gezildi
    g_etwBufWalks++;
    if (!nRaws) return 0;
    for (int i = 0; i < nRaws; i++) for (int j = i + 1; j < nRaws; j++)
        if (raws[j].ts < raws[i].ts) { EtwRaw t = raws[i]; raws[i] = raws[j]; raws[j] = t; }
    if (!g_ssdtTargets && !awSsdtBuildTargets()) { /* isim cozumlemesi fallback ile surer */ }
    for (int i = 0; i < nRaws && g_awNRows < 96; i++) {
        EtwRaw& r = raws[i];
        if (r.type == 0) { g_cpuTid[r.cpu & 63] = r.tid; continue; }
        if (r.type == 52) { g_etwSwLost++; continue; }   // SysClExit: gosterme, say
        uint32_t tid = g_cpuTid[r.cpu & 63];
        AwRow& R = g_awRows[g_awNRows++]; ZeroMemory(&R, sizeof(R));
        R.tid = tid; R.cpu = r.cpu; R.ts = r.ts; R.kind = 0; R.pid = 0;
        int idx = g_ssdtTargets ? awSsdtIndex(r.sysAddr) : -1;
        if (idx >= 0) {
            R.ssn = (uint32_t)idx;
            const char* nm = NULL;
            for (int k = 0; k < g_awNSsn; k++) if (g_awSsn[k].ssn == (uint32_t)idx) { nm = g_awSsn[k].name; break; }
            if (nm) strncpy(R.api, nm, 55); else _snprintf(R.api, 55, "SSN_%d", idx);
        } else {
            R.ssn = 0xFFFFFFFF;
            if (g_kinfo.ntBase && cuResolveNtName(sdtb, g_kinfo.ntBase, r.sysAddr, R.api, 55)) ;
            else if (g_kinfo.ntBase) _snprintf(R.api, 55, "nt+0x%llX", (unsigned long long)(r.sysAddr - g_kinfo.ntBase));
            else _snprintf(R.api, 55, "0x%llX", (unsigned long long)r.sysAddr);
        }
        strcpy(R.extra, "SysClEnter");
        if (tid) {
            for (uint32_t k = 0; k < g_nThreads; k++)
                if ((uint32_t)g_threads[k].tid == tid) { R.pid = (uint32_t)g_threads[k].pid; break; }
            if (R.pid) { const char* pn = cmPidToName(R.pid); if (pn) strncpy(R.proc, pn, 23); }
            if (!R.proc[0]) _snprintf(R.proc, 23, "tid %u", tid);
        } else strcpy(R.proc, "?tid");
    }
    g_etwSeen += g_awNRows;
    return g_awNRows;
}

// ---- Yol 2 kur/kaldir: KPROCESS dogrudan yazim (18363) + hijack yedegi ----
// KPROCESS+0x2D0 InstrumentationCallback (vergilius 1909/18363 dogrulamasi)
static bool awKprocWrite(VgProcess* p, uint64_t value)
{
    if (!cmInitKernel() || g_kinfo.ntBuild != 18363) return false;
    uint64_t eprocVa = p->linksVa - 752;             // ActiveProcessLinks (PDB 18363)
    if (!isKernPtr(eprocVa)) return false;
    uint64_t sdtb = vgGetSystemDtb ? vgGetSystemDtb() : 0;
    if (!sdtb) return false;
    if (!wrV(sdtb, eprocVa + 0x2D0, &value, 8)) return false;
    uint64_t chk = 0;
    if (!rdV(sdtb, eprocVa + 0x2D0, &chk, 8) || chk != value) return false;
    g_awEprocVa = eprocVa;
    return true;
}

// ---- uzun op çerçevesi (kill/move/msgbox/windows/bölge) — arka plan ----
struct UiOp { char name[32]; VgProcess target; int kind; uint64_t arg; char s1[160], s2[96];
              uint64_t addr, size; uint32_t prot; };
enum { OP_KILL, OP_MOVE, OP_MSGBOX, OP_WINDOWS, OP_MSGBOXW, OP_VPROTECT, OP_VFREE, OP_VALLOC,
       OP_APIINST, OP_AWREMOVE, OP_ETWSTART, OP_ETWSTOP };   // v2.5 x6 API İZLE
// v1.6 bölge-opları sonuç yakalama: hjRun veri mağarası slotları (RAX dönüşü)
static uint64_t g_opResultCave = 0;
static uint64_t g_opResultDtb = 0;
static DWORD WINAPI uiOpThread(LPVOID pv)
{
    UiOp* op = (UiOp*)pv;
    if (InterlockedCompareExchange(&g_busy, 1, 0) != 0) { uiLog("op reddedildi: baska op suruyor"); delete op; return 0; }
    uiLog("=== OP BASLADI: %s (pid %d %s) ===", op->name, op->target.pid, op->target.name);
    // 1) VM çalışıyorsa askıya al (vmx üzerinden)
    bool wasRunning = uiVmIsRunning(g_curVmx);
    if (wasRunning && g_curVmx[0]) {
        char args[MAX_PATH + 32]; char vmxA[MAX_PATH]; int k = 0;
        for (; g_curVmx[k] && k < MAX_PATH-1; k++) vmxA[k] = (char)g_curVmx[k]; vmxA[k] = 0;
        _snprintf(args, sizeof(args), "suspend \"%s\"", vmxA);
        uiLog("VM askiya aliniyor (vmrun suspend)...");
        char out[512]; DWORD ec;
        vmrunExec(args, out, sizeof(out), &ec);
        Sleep(6000);
        // v2.6 (02.12 saha dersi): suspend BAŞARISIZSA .vmem'e ASLA dokunma —
        // "Internal checkpoint error" ile VM ÇALIŞIR durumda kalır; dosya modundan
        // çalışan VM'e yazmak vmx'i öldürür (0xc0000005). Op güvenli durur.
        if (ec != 0 || strstr(out, "Error") || strstr(out, "error")) {
            out[511] = 0;
            uiLog("HATA: vmrun suspend BASARISIZ (rc=%u): %.150s", ec, out);
            uiLog("op durduruldu — askıya alınmayan VM'e dosya modundan yazmak vmx çöküşüne yol açar; LOG'daki hatayı oku (Internal checkpoint error = VMware kendi checkpoint'iyle çakıştı; tekrar dene)");
            wasRunning = false;      // VM zaten çalışıyor — kuyruktaki devam adımı yok
            goto done;
        }
    }
    // 2) dosya moduna geç
    if (wasRunning && g_curVmx[0]) {
        if (uiFindVmemFor(g_curVmx) && uiReinitMode(true)) {
            char nb[512]; int k = 0;
            for (; g_vmemPath[k] && k < 500; k++) nb[k] = (char)g_vmemPath[k]; nb[k] = 0;
            uiLog("dosya modu: %s", nb);
        } else { uiLog("HATA: .vmem bulunamadi/kilidi var (VMware UI kapat) — op durdu"); goto done; }
    }
    // hedefi tazelenmiş listede bul
    { VgProcess* p = NULL;
      uint64_t t0 = GetTickCount64();
      for (int attempt = 0; attempt < 2 && !p; attempt++) {
          uint32_t n = 0;
          VgProcess tmp[CM_MAX_PROCS];
          { EngLock EL;                              // v2.6: motor serilestirme
            if (vgScanProcs(tmp, CM_MAX_PROCS, &n) == 0 && n) {
                memcpy(g_procs, tmp, (size_t)n * sizeof(VgProcess)); g_nProcs = n;
            } }
          p = uiProc((uint32_t)op->target.pid);
          if (!p && attempt == 0) Sleep(500);
      }
      if (!p) { uiLog("HATA: hedef surec taramada bulunamadi (pid %d)", op->target.pid); goto done; }
      op->target = *p;
    }
    // 3) opa göre yürüt
    if (op->kind == OP_KILL) {
        uint64_t fnVa = 0; uint32_t rv = 0;
        CuModule mods[96]; int nMods = 0; char from[40] = {0}; uint64_t peb = 0;
        if (!cuGetModules(g_procs, g_nProcs, &op->target, mods, 96, &nMods, from, &peb)) {
            uiLog("HATA: modul listesi yok (kill icin kernel32 gerek)"); goto done;
        }
        uint64_t k32 = 0;
        for (int i = 0; i < nMods; i++) if (!_stricmp(mods[i].name, "kernel32.dll")) k32 = mods[i].base;
        if (!k32 || !cuFindExport(op->target.dtb, k32, "ExitProcess", &fnVa, &rv)) {
            uiLog("HATA: kernel32!ExitProcess cozumlenemedi"); goto done;
        }
        uiLog("kernel32!ExitProcess = 0x%llX — hedefin thread'inden cagrilacak", (unsigned long long)fnVa);
        HjArgs H; ZeroMemory(&H, sizeof(H));
        H.fnVa = fnVa; H.rcxV = 0; H.useCallSeq = true; H.yes = true;
        int rc = hjRun(&op->target, mods, nMods, "kernel32.dll", &H, 0, NULL, 0, 0);
        if (rc != 0) { uiLog("HATA: hijack basarisiz (rc=%d)", rc); goto done; }
        uiLog("KILL yamasi tamam — resume sonrasi surec kendi ExitProcess'iyle sonlanacak");
    } else if (op->kind == OP_MOVE) {
        wchar_t wsel2[64], w1[16], w2[24];
        _snwprintf(wsel2, 64, L"*%hs", op->target.name);
        _snwprintf(w1, 16, L"--rcx");
        _snwprintf(w2, 24, L"0x%llX", (unsigned long long)op->arg);
        // v1.7 KÖK DÜZELTME: --yes EKSİKTİ → hjRun [9]'da getchar() ile konsol
        // onayı istiyor, op thread'i (arka planda stdin yok) SONSUZA KADAR
        // asılı kalıyor, g_busy=1 kilitli kalıyor, "baska op suruyor" her şeye.
        // v2.4: op->addr doluysa -> --cave 0x... (elle mağara; boşsa otomatik:
        // bölüm-sonu slack ≥0x60 + exec bölüm içi ölü-dolgu koşusu taranır)
        static wchar_t wcav[24];
        wchar_t* av[7] = { (wchar_t*)L"move", wsel2, w1, w2, (wchar_t*)L"--yes", 0, 0 };
        int nav = 5;
        if (op->addr) {
            _snwprintf(wcav, 24, L"0x%llX", (unsigned long long)op->addr);
            av[nav++] = (wchar_t*)L"--cave"; av[nav++] = wcav;
        }
        uiLog("MovePlayer cagrisi: yon=%llu%s — orkestrasyon loglari asagida",
              (unsigned long long)op->arg, op->addr ? " (elle mağara)" : "");
        cmdMove(nav, av, 1);
    } else if (op->kind == OP_MSGBOX) {
        // MessageBoxW: jmp-rax kipi + mağara içi metinler
        uint64_t t1=0,t2=0;
        rdV(op->target.dtb, 0x7FFE0014, &t1, 8); Sleep(600); rdV(op->target.dtb, 0x7FFE0014, &t2, 8);
        if (t1 != t2) { uiLog("HATA: VM askida degil"); goto done; }
        CuModule mods[96]; int nMods = 0; char from[40] = {0}; uint64_t peb = 0;
        if (!cuGetModules(g_procs, g_nProcs, &op->target, mods, 96, &nMods, from, &peb)) {
            uiLog("HATA: modul listesi yok"); goto done;
        }
        uint64_t u32 = 0;
        for (int i = 0; i < nMods; i++) if (!_stricmp(mods[i].name, "user32.dll")) u32 = mods[i].base;
        uint64_t fnVa = 0; uint32_t rv = 0;
        if (!u32 || !cuFindExport(op->target.dtb, u32, "MessageBoxW", &fnVa, &rv)) {
            uiLog("HATA: user32!MessageBoxW cozumlenemedi"); goto done;
        }
        uint64_t cave = 0; uint32_t cl = 0; char co[40] = {0};
        if (!cuFindCave(op->target.dtb, mods, nMods, "user32.dll", &cave, &cl, co, op->addr)) {
            uiLog("HATA: mağara yok"); goto done;
        }
        uint64_t textVa = cave + 0x48, capVa = cave + 0x128;
        wchar_t wtext[160], wcap[96];
        int k = 0;
        for (; op->s1[k] && k < 155; k++) wtext[k] = (wchar_t)(unsigned char)op->s1[k];
        wtext[k] = 0;
        k = 0;
        for (; op->s2[k] && k < 92; k++) wcap[k] = (wchar_t)(unsigned char)op->s2[k];
        wcap[k] = 0;
        if (!wrV(op->target.dtb, textVa, wtext, (uint32_t)((wcslen(wtext)+1)*2)) ||
            !wrV(op->target.dtb, capVa, wcap, (uint32_t)((wcslen(wcap)+1)*2))) {
            uiLog("HATA: metin yazma basarisiz"); goto done;
        }
        HjArgs H; ZeroMemory(&H, sizeof(H));
        H.fnVa = fnVa; H.rcxV = 0; H.rdxV = textVa; H.r8V = capVa; H.r9V = 0x50040;
        H.useCallSeq = false; H.yes = true;
        int rc = hjRun(&op->target, mods, nMods, "user32.dll", &H, 0, NULL, op->addr ? op->addr : cave, 0);   // v2.4: metinlerin yazıldığı mağara (elle seçim = op->addr)
        if (rc != 0) { uiLog("HATA: hijack basarisiz (rc=%d)", rc); goto done;
        } else uiLog("MESAJ KUTUSU hazir — resume sonrasi gorunecek");
    } else if (op->kind == OP_VPROTECT || op->kind == OP_VFREE || op->kind == OP_VALLOC) {
        // v1.6 BÖLGE İŞLEMLERİ — hedef sürecin KENDİ kernel32 çağrısı, kendi
        // thread'inde (trap-frame hijack): VAD/PTE yönetimini konuk çekirdeği
        // kendisi yapar → TLB/VAD tutarlı kalır (RAM'den doğrudan PTE
        // kazımaktan güvenli — TLB bayat kalıntısı sorunu yaşamaz)
        CuModule mods[96]; int nMods = 0; char from[40] = {0}; uint64_t peb = 0;
        if (!cuGetModules(g_procs, g_nProcs, &op->target, mods, 96, &nMods, from, &peb)) {
            uiLog("HATA: modul listesi yok (kernel32 gerek)"); goto done;
        }
        uint64_t k32 = 0;
        for (int i = 0; i < nMods; i++) if (!_stricmp(mods[i].name, "kernel32.dll")) k32 = mods[i].base;
        if (!k32) { uiLog("HATA: kernel32.dll bulunamadi"); goto done; }
        const char* fn = op->kind == OP_VPROTECT ? "VirtualProtect" :
                         op->kind == OP_VFREE   ? "VirtualFree" : "VirtualAlloc";
        uint64_t fnVa = 0; uint32_t rv = 0;
        if (!cuFindExport(op->target.dtb, k32, fn, &fnVa, &rv)) {
            uiLog("HATA: kernel32!%s cozumlenemedi", fn); goto done;
        }
        uiLog("kernel32!%s = 0x%llX (hedefin kendi DLL'i, kendi tabanindan)",
              fn, (unsigned long long)fnVa);
        HjArgs H; ZeroMemory(&H, sizeof(H));
        H.fnVa = fnVa; H.callFull = true; H.storeRax = true; H.yes = true;
                H.touchRaxPage = true;   // v2.9.12: sayfayi konukta materialize et
        if (op->kind == OP_VPROTECT) {
            // VirtualProtect(addr, size, newProt, &oldProt)
            H.rcxV = op->addr; H.rdxV = op->size; H.r8V = op->prot; H.r9ToCave = true;
            uiLog("VirtualProtect(0x%llX, %llu bayt, koruma 0x%X) — hedef thread'inde cagrilacak",
                  (unsigned long long)op->addr, (unsigned long long)op->size, op->prot);
        } else if (op->kind == OP_VFREE) {
            // VirtualFree(addr, size, MEM_DECOMMIT)
            H.rcxV = op->addr; H.rdxV = op->size; H.r8V = 0x4000; H.r9V = 0;
            uiLog("VirtualFree(0x%llX, %llu bayt, MEM_DECOMMIT) — hedef thread'inde",
                  (unsigned long long)op->addr, (unsigned long long)op->size);
        } else {
            // VirtualAlloc(NULL, size, MEM_RESERVE|MEM_COMMIT, prot)
            H.rcxV = 0; H.rdxV = op->size; H.r8V = 0x3000; H.r9V = op->prot ? op->prot : 0x04;
            uiLog("VirtualAlloc(NULL, %llu bayt, RESERVE|COMMIT, koruma 0x%llX) — hedef thread'inde",
                  (unsigned long long)op->size, (unsigned long long)(op->prot ? op->prot : 0x04));
        }
        uint64_t dataCave = 0;
        int rc = hjRun(&op->target, mods, nMods, "kernel32.dll", &H, 64, &dataCave, 0, 0);
        if (rc != 0) { uiLog("HATA: hijack basarisiz (rc=%d) — detaylar yukarida", rc); goto done; }
        g_opResultCave = dataCave;      // sonuc slotlari: +0x10 out, +0x40 RAX
        g_opResultDtb  = op->target.dtb;
        uiLog("yama tamam — resume sonrasi konuk cagriyi kendi yurutur, sonucu yakalayacagiz");
    } else if (op->kind == OP_WINDOWS) {
        wcscpy(g_vmxPath, g_curVmx);          // cmdWindows kendi resume + yoklaması yapar
        cmdWindows(L"", true, false);
        if (uiVmIsRunning(g_curVmx)) uiReinitMode(false);
        wasRunning = false;                    // asagidaki resume adimini atla
    } else if (op->kind == OP_APIINST || op->kind == OP_AWREMOVE ||
               op->kind == OP_ETWSTART || op->kind == OP_ETWSTOP) {
        // ---- v2.5 x6 API İZLE: cok-turlu op'lar (kendi aski/devam donguleri) ----
        bool okDone = false;
        do {
            CuModule mods[96]; int nMods = 0; char from[40] = {0}; uint64_t peb = 0;
            if (!cuGetModules(g_procs, g_nProcs, &op->target, mods, 96, &nMods, from, &peb)) {
                uiLog("[x6] HATA: modul listesi yok"); break;
            }
            uint64_t ntdll = 0, k32 = 0;
            for (int i = 0; i < nMods; i++) {
                if (!_stricmp(mods[i].name, "ntdll.dll")) ntdll = mods[i].base;
                if (!_stricmp(mods[i].name, "kernel32.dll")) k32 = mods[i].base;
            }
            if (!ntdll) { uiLog("[x6] HATA: ntdll yok (x64 surec mi?)"); break; }
            uint64_t dtb = op->target.dtb;
            // SSN haritasi (ntdll paylasililir — konuk basina bir kez yeter)
            if (op->kind == OP_APIINST || op->kind == OP_ETWSTART) {
                if (!g_awNSsn || g_awSsnDtb != dtb) {
                    int n = awBuildSsnMap(dtb, mods, nMods);
                    uiLog("[x6] SSN haritasi: %d syscall stub (ntdll+win32u)", n);
                    if (n < 200) uiLog("[x6] UYARI: az stub — 18363 x64 ntdll'de ~440 beklenir");
                }
                if (g_awNMods != nMods) { memcpy(g_awMods, mods, (size_t)nMods * sizeof(CuModule)); g_awNMods = nMods; }
            }

            if (op->kind == OP_APIINST) {
                // ---- YOL 2 KUR: tur1 VirtualAlloc(RWX 64KB) → sayfa kur → etkinlestir ----
                if (g_awInstalled) { uiLog("[x6] HATA: Yol 2 zaten kurulu — once KALDIR"); break; }
                if (!k32) { uiLog("[x6] HATA: kernel32 yok"); break; }
                uint64_t fnVa = 0; uint32_t rr = 0;
                if (!cuFindExport(dtb, k32, "VirtualAlloc", &fnVa, &rr)) { uiLog("[x6] HATA: kernel32!VirtualAlloc yok"); break; }
                HjArgs H; ZeroMemory(&H, sizeof(H));
                H.fnVa = fnVa; H.callFull = true; H.storeRax = true; H.yes = true;
                H.touchRaxPage = true;   // v2.9.12: sayfayi konukta materialize et
                H.rcxV = 0; H.rdxV = AW_PAGE_SIZE; H.r8V = 0x3000; H.r9V = 0x40;    // RWX
                uint64_t dataCave = 0;
                int rc = hjRun(&op->target, mods, nMods, "kernel32.dll", &H, 64, &dataCave, 0, 0);
                if (rc != 0) { uiLog("[x6] HATA: VirtualAlloc hijack basarisiz (rc=%d)", rc); break; }
                uiLog("[Yol2] tur 1 tamam — VM devam + konuk VirtualAlloc yurutuyor (10 sn)");
                awResumeCycle("Yol2", 10000);
                if (!awSuspendCycle("Yol2")) break;
                // v2.9.10 uyandi-denetimi: slot cave'de kaldiysa thread hic
                // uyanmadi (sonsuz park) — VirtualAlloc=0'un sebebi bu olur
                if (g_hjRipSlotGpa) {
                    uint64_t slotNow = 0;
                    rdP(g_hjRipSlotGpa, &slotNow, 8);
                    uiLog("[Yol2] uyandi-denetimi: ripSlot=0x%llX (yama=0x%llX) — %s",
                          (unsigned long long)slotNow, (unsigned long long)g_hjCave,
                          slotNow == g_hjCave ? "HIÇ UYANMADI (slot yamada)"
                                              : (slotNow ? "uyandi (slot degisti — yeni syscall yazdi)" : "slot sifir (?)"));
                    g_hjRipSlotGpa = 0; g_hjCave = 0;
                }
                uint64_t page = 0;
                rdV(dtb, dataCave + 0x40, &page, 8);
                { uint64_t mk = 0; rdV(dtb, dataCave + 0x48, &mk, 8);
                  uiLog("[Yol2] kosma-imzasi: marker=0x%llX (%s) page=0x%llX", (unsigned long long)mk, mk == 0x600DCAFE ? "SHELLCODE KOSTU" : (mk ? "BASKA DEGER?!" : "KOSMADI"), (unsigned long long)page); }
                uiLog("[Yol2] VirtualAlloc = 0x%llX", (unsigned long long)page);
                if (!page || !isUserPtr(page)) { uiLog("[x6] HATA: sayfa yok (0 dondu)"); break; }
                // sayfa: hdr + stub + cbInfo
                uint64_t hdrVa = page, stubVa = page + AW_STUB_OFF, ringVa = page + AW_RING_OFF;
                uint8_t pg[AW_STUB_OFF + 0x100];
                ZeroMemory(pg, sizeof(pg));
                AwHdr* h = (AwHdr*)pg;
                h->magic = AW_MAGIC; h->stubVa = stubVa; h->ringVa = ringVa;
                h->ringEnts = AW_ENTS; h->entrySize = 32; h->writeIdx = 0;
                uint32_t sn = awEmitStub(pg + AW_STUB_OFF, hdrVa, ringVa);
                memcpy(pg + AW_CBINFO_OFF, &stubVa, 8);
                // v2.9.14: motorun DOSYA-MODU gorunumu taze materialize edilmis
                // sayfayi goremiyor (20:39: 'gercekten yazilmadi' ama CANLI okumada
                // 'CAMW2'+stubVa vardi — dosya-modu PTE onbellegi bayat). Cozum:
                // kisa CANLI pencere ac, sayfayi canlida yaz + dogrula, sonra tekrar
                // askiya al (etkinlestirme asamasi dosya modunda devam eder).
                {
                    uiLog("[Yol2] sayfa yazimi icin kisa canli pencere (dosya-modu onbellegi taze sayfayi gormuyor)");
                    awResumeCycle("Yol2", 1500);
                    bool wrote = wrV(dtb, hdrVa, pg, AW_STUB_OFF + sn);
                    if (!wrote) {
                        uint8_t* chk2 = (uint8_t*)HeapAlloc(GetProcessHeap(), 0, AW_STUB_OFF + sn + 8);
                        if (chk2) {
                            wrote = rdV(dtb, hdrVa, chk2, AW_STUB_OFF + sn)
                                    && memcmp(chk2, pg, AW_STUB_OFF + sn) == 0;
                            HeapFree(GetProcessHeap(), 0, chk2);
                        }
                        uiLog("[Yol2] canli-pencere yazim geri-dogrulama: %s", wrote ? "OK (VERI YERINDE)" : "yazilmadi");
                    }
                    uint8_t chk0[8] = {0};
                    bool stubOk = rdV(dtb, stubVa, chk0, 8) && memcmp(chk0, pg + AW_STUB_OFF, 8) == 0;
                    uiLog("[Yol2] stub geri okuma (canli): %s", stubOk ? "OK" : "HATA");
                    if (!wrote || !stubOk) {
                        awSuspendCycle("Yol2");       // hata yolu: kalan akis dosya modunda
                        uiLog("[x6] HATA: sayfa yazilamadi (canli pencere)"); break;
                    }
                    if (!awSuspendCycle("Yol2")) break;
                }
                uint8_t chk[8] = {0};
                if (!rdV(dtb, stubVa, chk, 8) || memcmp(chk, pg + AW_STUB_OFF, 8) != 0) {
                    // v2.9.14: canli pencerede zaten dogrulandi — dosya-modu onbelleği
                    // bayat olabilir; bu okuma sadece bilgi amacli, o lumcul degil
                    uiLog("[Yol2] not: dosya-modu stub geri okumasi dusuk (onbellek bayat olabilir) — canli dogrulama gecti");
                }
                uiLog("[Yol2] sayfa kuruldu: hdr 0x%llX stub 0x%llX (%u B) ring 0x%llX (%u girdi)",
                      (unsigned long long)hdrVa, (unsigned long long)stubVa, sn,
                      (unsigned long long)ringVa, AW_ENTS);
                // etkinlestir: once dogrudan KPROCESS+0x2D0 (18363), degilse hijack yedegi
                bool act = awKprocWrite(&op->target, stubVa);
                if (act) uiLog("[Yol2] KPROCESS+0x2D0 = stub (dogrudan yazim, 18363) — OK");
                else {
                    uiLog("[Yol2] dogrudan KPROCESS yazimi olmadı — hijack NtSetInformationProcess(0x28) yedegi");
                    uint64_t fnNsip = 0;
                    if (!cuFindExport(dtb, ntdll, "NtSetInformationProcess", &fnNsip, &rr)) {
                        uiLog("[x6] HATA: ntdll!NtSetInformationProcess yok"); break;
                    }
                    uint8_t sc[160];
                    uint32_t scn = awEmitDualCall(sc, false, 0,0,0,0,0,
                        fnNsip, (uint64_t)(uintptr_t)-1, 0x28, page + AW_CBINFO_OFF, 8, 0, 0,
                        page + 0x210);
                    HjArgs H2; ZeroMemory(&H2, sizeof(H2));
                    H2.custom = sc; H2.customLen = scn; H2.yes = true;
                    int rc2 = hjRun(&op->target, mods, nMods, "ntdll.dll", &H2, 0, NULL, 0, 0);
                    if (rc2 != 0) { uiLog("[x6] HATA: NtSetInformationProcess hijack (rc=%d)", rc2); break; }
                    awResumeCycle("Yol2", 10000);
                    if (!awSuspendCycle("Yol2")) break;
                    uint64_t st = 0;
                    rdV(dtb, page + 0x210, &st, 8);
                    if (st) { uiLog("[x6] HATA: NtSetInformationProcess NTSTATUS=0x%llX (yeni build CFG hedefi reddediyor olabilir)", (unsigned long long)st); break; }
                    uiLog("[Yol2] NtSetInformationProcess(0x28) OK — callback kayitli");
                    act = true;
                }
                g_awPage = page; g_awStub = stubVa; g_awRing = ringVa; g_awHdr = hdrVa;
                g_awDtb = dtb; g_awPid = (uint32_t)op->target.pid;
                strncpy(g_awName, op->target.name, 23); g_awName[23] = 0;
                g_awReadIdx = 0; g_awSeen = 0; g_awLost = 0; g_awShown = 0;
                InterlockedExchange(&g_awInstalled, 1);
                uiEv("x6 YOL 2 KURULDU: %s (pid %d) — her syscall donusu canlı akacak (x6 panelinden izleyin)",
                     op->target.name, op->target.pid);
                okDone = true;
            } else if (op->kind == OP_AWREMOVE) {
                // ---- YOL 2 KALDIR: KPROCESS=0 (dogrudan; degilse hijack ile sifirla) ----
                if (!g_awInstalled) { uiLog("[x6] HATA: Yol 2 kurulu degil"); break; }
                if ((uint32_t)op->target.pid != g_awPid)
                    uiLog("[Yol2] UYARI: farkli surec secili — hijack yedegi yalniz orijinal hedefte calisir");
                bool rm = false;
                if (g_awEprocVa) {
                    uint64_t sdtb = vgGetSystemDtb ? vgGetSystemDtb() : 0;
                    uint64_t zero = 0, chk = 1;
                    if (sdtb && wrV(sdtb, g_awEprocVa + 0x2D0, &zero, 8))
                        if (rdV(sdtb, g_awEprocVa + 0x2D0, &chk, 8)) rm = (chk == 0);
                }
                if (!rm && g_awPage && (uint32_t)op->target.pid == g_awPid) {
                    uiLog("[Yol2] dogrudan sifirlama olmadi — hijack yedegi (ayni hedef surecte)");
                    uint64_t fnNsip = 0; uint32_t rr = 0;
                    uint64_t zero = 0;
                    wrV(dtb, g_awPage + AW_CBINFO_OFF, &zero, 8);
                    if (cuFindExport(dtb, ntdll, "NtSetInformationProcess", &fnNsip, &rr)) {
                        uint8_t sc[160];
                        uint32_t scn = awEmitDualCall(sc, false, 0,0,0,0,0,
                            fnNsip, (uint64_t)(uintptr_t)-1, 0x28, g_awPage + AW_CBINFO_OFF, 8, 0, 0,
                            g_awPage + 0x210);
                        HjArgs H2; ZeroMemory(&H2, sizeof(H2));
                        H2.custom = sc; H2.customLen = scn; H2.yes = true;
                        int rc2 = hjRun(&op->target, mods, nMods, "ntdll.dll", &H2, 0, NULL, 0, 0);
                        if (rc2 == 0) {
                            awResumeCycle("Yol2", 10000);
                            if (awSuspendCycle("Yol2")) {
                                uint64_t st = 0;
                                rdV(dtb, g_awPage + 0x210, &st, 8);
                                rm = (st == 0);
                                if (!rm) uiLog("[x6] HATA: kaldirma NTSTATUS=0x%llX", (unsigned long long)st);
                            }
                        }
                    }
                }
                if (rm) {
                    InterlockedExchange(&g_awInstalled, 0);
                    uiEv("x6 YOL 2 KALDIRILDI — InstrumentationCallback kapatildi");
                } else uiLog("[x6] HATA: Yol 2 kaldirilamadi");
                okDone = rm;
            } else if (op->kind == OP_ETWSTART) {
                // ---- YOL 3 BAŞLAT: tur1 VirtualAlloc(RWX 8KB) → props → RtlAdjustPrivilege + NtTraceControl(Start) ----
                if (g_etwOn) { uiLog("[x6] HATA: Yol 3 oturumu zaten acik — once DURDUR"); break; }
                if (!k32) { uiLog("[x6] HATA: kernel32 yok"); break; }
                uint64_t fnVa = 0; uint32_t rr = 0;
                if (!cuFindExport(dtb, k32, "VirtualAlloc", &fnVa, &rr)) { uiLog("[x6] HATA: VirtualAlloc yok"); break; }
                HjArgs H; ZeroMemory(&H, sizeof(H));
                H.fnVa = fnVa; H.callFull = true; H.storeRax = true; H.yes = true;
                H.touchRaxPage = true;   // v2.9.12: sayfayi konukta materialize et
                H.rcxV = 0; H.rdxV = 0x2000; H.r8V = 0x3000; H.r9V = 0x40;
                uint64_t dataCave = 0;
                int rc = hjRun(&op->target, mods, nMods, "kernel32.dll", &H, 64, &dataCave, 0, 0);
                if (rc != 0) { uiLog("[x6] HATA: VirtualAlloc hijack (rc=%d)", rc); break; }
                awResumeCycle("Yol3", 10000);
                if (!awSuspendCycle("Yol3")) break;
                uint64_t page = 0;
                rdV(dtb, dataCave + 0x40, &page, 8);
                if (!page || !isUserPtr(page)) { uiLog("[x6] HATA: sayfa yok"); break; }
                uiLog("[Yol3] props sayfasi: 0x%llX", (unsigned long long)page);
                // props: Wnode.Guid=SystemTraceControlGuid, adi "NT Kernel Logger", REAL_TIME|SYSTEM_LOGGER
                uint8_t props[0x400];
                uint32_t eflags = op->arg ? (uint32_t)op->arg : 0x97;
                etwBuildProps(props, eflags);
                *(uint64_t*)(props + 0x98) = page + 0x100;   // LoggerName.Buffer (mutlak)
                *(uint64_t*)(props + 0x88) = page + 0x180;   // LogFileName.Buffer
                if (!wrV(dtb, page, props, 0x400)) { uiLog("[x6] HATA: props yazilamadi"); break; }
                uint64_t fnRtl = 0, fnNtc = 0;
                if (!cuFindExport(dtb, ntdll, "RtlAdjustPrivilege", &fnRtl, &rr) ||
                    !cuFindExport(dtb, ntdll, "NtTraceControl", &fnNtc, &rr)) {
                    uiLog("[x6] HATA: ntdll!RtlAdjustPrivilege/NtTraceControl yok"); break;
                }
                // shellcode: RtlAdjustPrivilege(11=SeSystemProfile,1,0,&en) + NtTraceControl(1=Start, props,0x400, props,0x400, &retLen)
                uint8_t sc[256];
                uint32_t scn = awEmitDualCall(sc, true, fnRtl, 11, 1, 0, page + 0x200,
                    fnNtc, 1, page, 0x400, page, 0x400, page + 0x208, page + 0x210);
                HjArgs H2; ZeroMemory(&H2, sizeof(H2));
                H2.custom = sc; H2.customLen = scn; H2.yes = true;
                int rc2 = hjRun(&op->target, mods, nMods, "ntdll.dll", &H2, 0, NULL, 0, 0);
                if (rc2 != 0) { uiLog("[x6] HATA: NtTraceControl hijack (rc=%d)", rc2); break; }
                uiLog("[Yol3] VM devam — RtlAdjustPrivilege + NtTraceControl(Start) yurutuluyor (10 sn)");
                awResumeCycle("Yol3", 10000);
                if (!awSuspendCycle("Yol3")) break;
                uint64_t st = 0, retLen = 0;
                rdV(dtb, page + 0x210, &st, 8);
                rdV(dtb, page + 0x208, &retLen, 8);
                if (st) {
                    uiLog("[x6] HATA: NtTraceControl NTSTATUS=0x%llX (0xC0000061=PRIVILEGE_NOT_HELD → hedef surec admin mi?)",
                          (unsigned long long)st);
                    break;
                }
                uiLog("[Yol3] NT Kernel Logger OTURUMU ACILDI (retLen=%llu, flags=0x%X)", (unsigned long long)retLen, eflags);
                g_etwPropsVa = page; g_etwDtb = dtb; g_etwPid = (uint32_t)op->target.pid;
                strncpy(g_etwName, op->target.name, 23); g_etwName[23] = 0;
                g_etwFlags = eflags; g_nEtwBufs = 0; ZeroMemory(g_cpuTid, sizeof(g_cpuTid));
                g_etwSeen = 0; g_etwSwLost = 0; g_etwBufWalks = 0;
                g_etwCtx = etwFindCtxByName();
                if (g_etwCtx) {
                    uint64_t sdtb = vgGetSystemDtb ? vgGetSystemDtb() : 0;
                    uint32_t nb = 0;
                    if (sdtb) rdV(sdtb, g_etwCtx + WLC_NUMBUFFERS, &nb, 4);
                    uiLog("[Yol3] WMI_LOGGER_CONTEXT: 0x%llX (dizi 0x%llX), tampon sayisi ~%u",
                          (unsigned long long)g_etwCtx, (unsigned long long)g_etwLoggerArray, nb);
                } else {
                    uiLog("[Yol3] UYARI: logger baglami henuz bulunamadi — ilk 'Tarama' ile tekrar denenecek");
                }
                InterlockedExchange(&g_etwOn, 1);
                uiEv("x6 YOL 3 ACILDI: NT Kernel Logger (flags 0x%X) — SysClEnter/CSwitch cekirdekten akacak", eflags);
                okDone = true;
            } else { // OP_ETWSTOP
                // ---- YOL 3 DURDUR: NtTraceControl(2=Stop, props...) ----
                if (!g_etwPropsVa || !g_etwOn) { uiLog("[x6] HATA: oturum kurulu degil"); break; }
                if ((uint32_t)op->target.pid != g_etwPid) {
                    uiLog("[x6] HATA: DURDUR tasiyici surecte calismali (x2'den %s pid %u'yi sec)",
                          g_etwName, g_etwPid);
                    break;
                }
                uint64_t fnRtl = 0, fnNtc = 0; uint32_t rr = 0;
                if (!cuFindExport(dtb, ntdll, "RtlAdjustPrivilege", &fnRtl, &rr) ||
                    !cuFindExport(dtb, ntdll, "NtTraceControl", &fnNtc, &rr)) {
                    uiLog("[x6] HATA: ntdll exportlari yok"); break;
                }
                uint8_t sc[256];
                uint32_t scn = awEmitDualCall(sc, true, fnRtl, 11, 1, 0, g_etwPropsVa + 0x200,
                    fnNtc, 2, g_etwPropsVa, 0x400, g_etwPropsVa, 0x400, g_etwPropsVa + 0x208,
                    g_etwPropsVa + 0x210);
                HjArgs H2; ZeroMemory(&H2, sizeof(H2));
                H2.custom = sc; H2.customLen = scn; H2.yes = true;
                int rc2 = hjRun(&op->target, mods, nMods, "ntdll.dll", &H2, 0, NULL, 0, 0);
                if (rc2 != 0) { uiLog("[x6] HATA: durdurma hijack (rc=%d)", rc2); break; }
                awResumeCycle("Yol3", 10000);
                if (!awSuspendCycle("Yol3")) break;
                uint64_t st = 0;
                rdV(dtb, g_etwPropsVa + 0x210, &st, 8);
                InterlockedExchange(&g_etwOn, 0);
                g_etwCtx = 0; g_nEtwBufs = 0;
                if (st) uiLog("[x6] UYARI: durdurma NTSTATUS=0x%llX (oturum duruyor olabilir)", (unsigned long long)st);
                else uiLog("[Yol3] oturum durduruldu");
                uiEv("x6 YOL 3 DURDURULDU (NTSTATUS 0x%llX)", (unsigned long long)st);
                okDone = true;
            }
        } while (0);
        (void)okDone;
        awResumeCycle("x6", 3000);
        uiReinitMode(false);
        wasRunning = false;                    // kendi dongumuzu yonettik
    }
done:
    // 4) devam ettir + canlı moda dön
    if (wasRunning && g_curVmx[0]) {
        char args[MAX_PATH + 32]; char vmxA[MAX_PATH]; int k = 0;
        for (; g_curVmx[k] && k < MAX_PATH-1; k++) vmxA[k] = (char)g_curVmx[k]; vmxA[k] = 0;
        _snprintf(args, sizeof(args), "start \"%s\"", vmxA);
        uiLog("VM devam ettiriliyor (vmrun start)...");
        char out[512]; DWORD ec;
        vmrunExec(args, out, sizeof(out), &ec);
        // v1.6 SONUÇ YAKALAMA (vprotect/vfree/valloc): konuk çağrıyı yürütsün
        // (10 sn), sonra tekrar askıya al → sonucu oku → tekrar devam ettir
        if (g_opResultCave) {
            uiLog("konugun cagriyi yurutmesi bekleniyor (10 sn)...");
            Sleep(10000);
            _snprintf(args, sizeof(args), "suspend \"%s\"", vmxA);
            uiLog("sonuc okumasi icin tekrar askiya aliniyor (vmrun suspend)...");
            vmrunExec(args, out, sizeof(out), &ec);
            Sleep(5000);
            if (uiFindVmemFor(g_curVmx) && uiReinitMode(true)) {
                uint64_t rax = 0, outv = 0;
                rdV(g_opResultDtb, g_opResultCave + 0x40, &rax, 8);
                rdV(g_opResultDtb, g_opResultCave + 0x10, &outv, 8);
                if (op->kind == OP_VALLOC)
                    uiLog("SONUC: VirtualAlloc = 0x%llX %s", (unsigned long long)rax,
                          rax ? "— OK, yeni bolge x3'te 'Yenile' ile gorunur" : "(0 — BASARISIZ)");
                else if (op->kind == OP_VPROTECT)
                    uiLog("SONUC: VirtualProtect donus=%llu (1=OK), eski koruma=0x%llX",
                          (unsigned long long)rax, (unsigned long long)outv);
                else
                    uiLog("SONUC: VirtualFree donus=%llu (1=OK — bolge decommit edildi, x3'te 'Yenile' ile kaybolur)",
                          (unsigned long long)rax);
                g_opResultCave = 0;
                _snprintf(args, sizeof(args), "start \"%s\"", vmxA);
                uiLog("VM tekrar devam ettiriliyor (vmrun start)...");
                vmrunExec(args, out, sizeof(out), &ec);
            } else {
                uiLog("HATA: sonuc icin .vmem alinamadi — VM'yi elle devam ettirin: vmrun -T ws start \"%s\"", vmxA);
                g_opResultCave = 0;
            }
            Sleep(2500);
        } else Sleep(2500);
        uiReinitMode(false);
    }
    uiLog("=== OP BITTI: %s ===", op->name);
    InterlockedExchange(&g_busy, 0);
    delete op;
    return 0;
}
// dönen: NULL = op başladı; aksi halde hata metni (UI'da gösterilir —
// v1.5'te hata yalnız LOG'a düşüyordu, kullanıcı niye hiçbir olmadığını sanıyordu)
static const char* uiOpStart(int kind, uint32_t pid, uint64_t arg, const char* s1, const char* s2,
                             uint64_t addr = 0, uint64_t size = 0, uint32_t prot = 0)
{
    if (g_busy) return "baska op suruyor — bitmesini bekle (durum cubugunda 'OP SURIYOR')";
    VgProcess* p = uiProc(pid);
    if (!p && kind != OP_WINDOWS) return "pid listede yok — once 'Surec Listesi Cek' yap ve tekrar dene";
    if (!p && kind == OP_WINDOWS) return "once bir surec sec (pencere listesi hedef surec ister)";
    if (!g_curVmx[0]) {
        // v1.6 OTOMATİK SEÇİM: çalışır VM varsa onu kullan — kullanıcı x1'de
        // SEÇ'e basmayı unuttu diye op sessizce reddedilmesin (geçmişte
        // "HATA: x1 panelinden once bir VM sec" yalnız log'a düşüyordu)
        EnterCriticalSection(&g_vmCs);
        for (int i = 0; i < g_nVms; i++) {
            if (g_vms[i].running) { wcscpy(g_curVmx, g_vms[i].vmx); break; }
        }
        LeaveCriticalSection(&g_vmCs);
        if (g_curVmx[0])
            uiLog("otomatik VM secimi yapildi (calisan VM — x1'de SEC'e basmak gerekmez)");
        else
            return "calisan VM yok — once x1'den bir VM'yi baslatin ve secin";
    }
    UiOp* op = new UiOp(); ZeroMemory(op, sizeof(UiOp));
    op->target = *p; op->kind = kind; op->arg = arg;
    if (s1) strncpy(op->s1, s1, 159);
    if (s2) strncpy(op->s2, s2, 95);
    op->addr = addr; op->size = size; op->prot = prot;
    strcpy(op->name, kind == OP_KILL ? "SONLANDIR" : kind == OP_MOVE ? "MOVEPLAYER" :
                 kind == OP_MSGBOX ? "MESAJ KUTUSU" : kind == OP_VPROTECT ? "KORUMA DEGISTIR" :
                 kind == OP_VFREE ? "BOLGE SIL" : kind == OP_VALLOC ? "BELLEK OLUSTUR" :
                 kind == OP_APIINST ? "API IZLE KUR (Yol 2)" : kind == OP_AWREMOVE ? "API IZLE KALDIR (Yol 2)" :
                 kind == OP_ETWSTART ? "ETW OTURUM BASLAT (Yol 3)" :
                 kind == OP_ETWSTOP ? "ETW OTURUM DURDUR (Yol 3)" : "PENCERE LISTESI");
    g_opResultCave = 0;
    // v2.6: op thread'ini TAKIP ET — KURTARMA düğmesi canlı op'u ikiye bölemesin
    // (02.12 saha: 12:53:25 kurtarma + 12:53:29 ikinci op = yarış = vmx çöküşü)
    if (g_opThread) CloseHandle(g_opThread);
    g_opThread = CreateThread(NULL, 0, uiOpThread, op, 0, NULL);
    g_opStartTick = GetTickCount64();
    return NULL;
}

// ---- first/next/new scan ----
static int uiScanFirst(VgProcess* p, ScanType t, const char* val, const char* regFilter)
{
    // 1) secim filtresi: modul araliklari / heap / all
    ScanRegion regions[120];
    int nR = uiScanRegions(p, regFilter, regions, 120);
    if (nR <= 0) return -1;
    int width = scanWidth(t, val);
    uint8_t pat[64]; uint8_t mask[64]; int patLen = 0;
    if (t == SC_AOB) {
        patLen = scanAobParse(val, pat, mask, 64);
        if (patLen <= 0) return -2;
        width = patLen;
    }
    if (width <= 0) return -2;
    g_nHits = 0; g_scanPid = (uint32_t)p->pid;
    // 2) sayfa tablosundan GERCEK bolgeler (COMMIT/STANDBY/LARGE) — delikleri atla.
    //    8192'lik HEAP dizisi: 1024 cap yuksek adresleri (ntdll 0x7FFEx) kesebiliyordu!
    VgRegionInfoUI* rg = (VgRegionInfoUI*)HeapAlloc(GetProcessHeap(), 0, 8192 * sizeof(VgRegionInfoUI));
    if (!rg) return -3;
    uint32_t nr = 0;
    EnterCriticalSection(&g_apiLock);
    int rcR;
    { EngLock EL; rcR = vgEnumRegions ? vgEnumRegions(p->dtb, rg, 8192, &nr) : -99; }   // v2.6
    LeaveCriticalSection(&g_apiLock);
    if (rcR != 0) { HeapFree(GetProcessHeap(), 0, rg); return -4; }
    // 3) bolgeleri secilen araliklarla kesistir (mod: secili modul; heap: modul disi)
    uint8_t* buf = (uint8_t*)HeapAlloc(GetProcessHeap(), 0, 0x10000 + 64);
    if (!buf) return -3;
    uint64_t total = 0;
    for (uint32_t r = 0; r < nr && g_nHits < 4096; r++) {
        if (rg[r].kind == VG_REGION_FREE) continue;
        if (rg[r].vaStart < 0x10000 || rg[r].vaStart >= 0x7FFFFFFFFFFFull) continue;
        // bu bolge hangi secim araligina duser?
        bool inSel = false; bool inModule = false;
        for (int s = 0; s < nR; s++) {
            if (rg[r].vaStart < regions[s].end && rg[r].vaEnd > regions[s].base) {
                inSel = true;
                if (strncmp(regions[s].label, "serbest/heap", 12) != 0) inModule = true;
            }
        }
        if (!inSel) continue;
        bool wantHeap = (regFilter && !strcmp(regFilter, "heap"));
        if (wantHeap && inModule) continue;         // heap modunda yalniz modul-disi
        // bolgeyi 64KB parcalarla oku ve tara
        uint64_t sz = rg[r].vaEnd - rg[r].vaStart;
        // v2.9.5: 64KB tek rdV cagrisi bir kotu sayfada BUTUN parcayi dusturuyordu
        // (02.12 19:5x saha: csrss .text canli okunurken AOB taramasi 0 isabet —
        // ~110/277 sayfa PTE=0/demand-zero oldugundan her 64KB parca >=1 kotu
        // sayfa iceriyor, hepsi atlaniyordu). Sifir icermeyen AOB desenlerinde
        // sayfa sayfa oku (kotu sayfa SIFIR dolar — desen eslesmez); deger
        // taramalari VE tumuyle sifir desenlerde eski davranis (parca atla —
        // sifir dolgu yanlis isabet uretir).
        bool canPageFill = false;
        if (t == SC_AOB) {
            // desen en az bir SIFIR OLMAYAN bayt iceriyor mu? (evet → sifir dolgu
            // eslesme uretmez → kotu sayfalari sifirla ve taramaya devam et)
            for (int k = 0; k < patLen; k++) if (pat[k]) { canPageFill = true; break; }
        }
        for (uint64_t off = 0; off < sz && g_nHits < 4096; off += 0x10000) {
            uint32_t chunk = (uint32_t)((sz - off) < 0x10000 ? (sz - off) : 0x10000);
            if (canPageFill) {
                uint32_t pf = rdVPages(p->dtb, rg[r].vaStart + off, buf, chunk);
                (void)pf;   // hatali sayfalar sifir doldu — desen sifir eslesmez
            } else {
                if (!rdV(p->dtb, rg[r].vaStart + off, buf, chunk)) continue;
            }
            total += chunk;
            for (uint32_t i = 0; i + (uint32_t)width <= chunk && g_nHits < 4096; i++) {
                bool match = false; char vout[64] = "";
                if (t == SC_AOB) {
                    match = true;
                    for (int k = 0; k < patLen; k++) {
                        if (mask[k] && buf[i + k] != pat[k]) { match = false; break; }
                    }
                    if (match) {
                        for (int k = 0; k < patLen && k < 60; k++) _snprintf(vout + k * 3, 4, "%02X ", buf[i + k]);
                    }
                } else match = scanValMatch(t, buf + i, chunk - i, val, vout, sizeof(vout));
                if (match) {
                    ScanHit& h = g_hits[g_nHits++];
                    h.addr = rg[r].vaStart + off + i;
                    strncpy(h.val, vout, 63); h.val[63] = 0;
                }
            }
        }
    }
    HeapFree(GetProcessHeap(), 0, buf);
    HeapFree(GetProcessHeap(), 0, rg);
    uiLog("FIRST SCAN: %d eslesme (%llu MB tarandi, %u bolge icinde)", g_nHits,
          (unsigned long long)(total >> 20), nr);
    return g_nHits;
}
static int uiScanNext(VgProcess* p, ScanType t, const char* val)
{
    if (!g_nHits || g_scanPid != (uint32_t)p->pid) return -1;
    int width = scanWidth(t, val);
    uint8_t pat[64]; uint8_t mask[64]; int patLen = 0;
    if (t == SC_AOB) {
        patLen = scanAobParse(val, pat, mask, 64);
        if (patLen <= 0) return -2;
        width = patLen;
    }
    if (width <= 0) return -2;
    ScanHit keep[4096]; int nKeep = 0;
    uint8_t b[256];
    for (int i = 0; i < g_nHits && nKeep < 4096; i++) {
        if (!rdV(p->dtb, g_hits[i].addr, b, 256)) continue;
        char vout[64] = "";
        bool match;
        if (t == SC_AOB) {
            match = true;
            for (int k = 0; k < patLen; k++) if (mask[k] && b[k] != pat[k]) { match = false; break; }
            if (match) for (int k = 0; k < patLen && k < 60; k++) _snprintf(vout + k * 3, 4, "%02X ", b[k]);
        } else match = scanValMatch(t, b, 256, val, vout, sizeof(vout));
        if (match) { keep[nKeep] = g_hits[i]; strncpy(keep[nKeep].val, vout, 63); nKeep++; }
    }
    memcpy(g_hits, keep, (size_t)nKeep * sizeof(ScanHit));
    g_nHits = nKeep;
    uiLog("NEXT SCAN: %d eslesme kaldi", g_nHits);
    return g_nHits;
}

// ============================================================================
// 15. API DAĞITIM + HTTP SUNUCU
// ============================================================================
static void apiResp(struct JS* j, int ok)
{
    char head[128];
    _snprintf(head, 128, "{\"ok\":%s,", ok ? "true" : "false");
    jsPut(j, head);
}
static void apiDone(struct JS* j)
{
    // ONCE fazlalik virgülü kırp, SONRA TEK "}" — eski kod iki "}" basıyordu
    // (her cevap "}}" ile bitiyor → tarayıcıda r.json() her seferinde patlıyordu!)
    while (j->n && (j->b[j->n-1] == ',')) { j->n--; j->b[j->n] = 0; }
    jsPut(j, "}");
}

static void uiHandleApi(const char* path, struct Q* q, struct JS* j)
{
    // ---- bağlantısızlar ----
    if (!strcmp(path, "/api/ping")) {
        apiResp(j, 1); jsNum(j, "port", g_port);
        jsStr(j, "ver", "v2.9.10");
        jsStr(j, "mode", g_fileMode ? "file" : "live");
        jsNum(j, "busy", g_busy); jsNum(j, "scanning", g_scanning);
        apiDone(j); return;
    }
    if (!strcmp(path, "/api/log")) {
        // bağlantı başına (önce static'ti — eşzamanlı /api/log'lar birbirini ezerdi)
        char* dump = (char*)malloc(256 * 1024);
        if (!dump) { apiResp(j, 0); jsStr(j, "error", "bellek yok"); apiDone(j); return; }
        unsigned long long since = 0;
        const char* sq = qGet(q, "seq");
        if (sq) since = strtoull(sq, NULL, 10);
        EnterCriticalSection(&g_logCs);
        if (since >= g_logSeq) {   // yeni sey yok — bos metin (1.5 sn'lik polling artik ucretsiz)
            uint64_t s2 = g_logSeq;
            LeaveCriticalSection(&g_logCs);
            apiResp(j, 1); jsNum(j, "seq", (long long)(since > s2 ? since : s2));
            jsSep(j); jsPut(j, "\"text\":\"\"");
            apiDone(j); free(dump); return;
        }
        strncpy(dump, g_logBuf, 256 * 1024 - 1); dump[256 * 1024 - 1] = 0;
        uint64_t seq = g_logSeq;
        LeaveCriticalSection(&g_logCs);
        size_t dl = strlen(dump);
        if (dl > 64 * 1024) memmove(dump, dump + dl - 64 * 1024, 64 * 1024 + 1);   // son 64KB — tarayici sekmesi donmasin
        apiResp(j, 1); jsNum(j, "seq", (long long)seq);
        jsSep(j); jsPut(j, "\"text\":\""); jsPutEsc(j, dump); jsPut(j, "\"");
        apiDone(j); free(dump); return;
    }

    // ---- v2.2 OLAY HALKASI DÖKÜMÜ — KİLİTSİZ + SALT BELLEK (01.12 13:54 DERSİ) ----
    // /api/events bir zamanlar g_apiLock bölgesinin İÇİNDEYDİ ve return öncesi
    // LeaveCriticalSection YOKTU → sayfa açıldıktan ~2 sn sonraki İLK olay
    // yoklaması kilidi SONSUZ sızdırıyordu → tarama thread'i (uiScanPsThread,
    // satır ~2713) kilidi sonsuz bekliyor (PHYS satırları HİÇ gelmiyordu),
    // x2 dahil her API çağrısı kilitte ölüyordu → "HATA: zaman aşımı (exe
    // meşgul?)" (13:33 + 13:54 saha logları). Ayrıca bu işleyici canlı VM
    // üstünde vgGuardReadTelem (karankutu DLL çağrısı) yapıyordu. ARTIK:
    // yalnız bellek içi halka dökümü (g_evCs) — motor/dosya/g_apiLock YOK,
    // tarama sürerken bile anında döner, tarayıcı bağlantı havuzunu da
    // şişirmez. Guard telem olayları /api/guard'a bindi (butonla tetiklenir).
    if (!strcmp(path, "/api/events")) {
        uint32_t sinceSeq = (uint32_t)strtoul(qGet(q, "seq") ? qGet(q, "seq") : "0", NULL, 10);
        apiResp(j, 1);
        jsStr(j, "ver", "v2.9.10");
        EnterCriticalSection(&g_evCs);
        uint32_t cur = g_evSeq;
        if (cur > sinceSeq && cur - sinceSeq > 256) sinceSeq = cur - 256;
        jsNum(j, "seq", cur);
        jsSep(j); jsPut(j, "\"events\":[");
        bool firstE = true;
        for (uint32_t v = sinceSeq + 1; v <= cur; v++) {
            int idx = (int)((v - 1) % 256);
            if (!g_evs[idx].txt[0]) continue;
            if (!firstE) jsPut(j, ",");
            firstE = false;
            jsPut(j, "{");
            jsNum(j, "seq", v);
            jsStr(j, "time", g_evs[idx].time);
            jsStr(j, "text", g_evs[idx].txt);
            jsPut(j, "}");
        }
        jsPut(j, "]");
        LeaveCriticalSection(&g_evCs);
        apiDone(j);
        return;
    }

    // ---- VM tarafı (x1) ----
    if (!strcmp(path, "/api/vms")) {
        // KILIT + ONBELLEK: birden cok /api/vms ayni anda uiVmRefresh'i yarislatabiliyordu
        // (g_nVms=0 yapilip liste yeniden kurulurken diger baglanti diziyi okuyup kirik JSON
        // uretiyordu → tarayicida r.json() patlar, x1 "baglanti yok" kalirdi).
        // Simdi: tek tek + 6 sn onbellek → cok sekme/retry makineli tufegi sorun degil.
        static ULONGLONG vmLast = 0;
        EnterCriticalSection(&g_vmCs);
        if (GetTickCount64() - vmLast > 6000) { uiVmRefresh(); vmLast = GetTickCount64(); }
        // v1.6: henüz VM seçilmemişse ÇALIŞAN VM otomatik seçilir (op'lar için —
        // kullanıcı x1'de SEÇ'e basmasa da MovePlayer/MessageBox/bölge-opları çalışsın)
        if (!g_curVmx[0]) {
            for (int i = 0; i < g_nVms; i++)
                if (g_vms[i].running) {
                    wcscpy(g_curVmx, g_vms[i].vmx);
                    uiLog("otomatik VM secimi: %ls (calisan VM)", g_vms[i].vmx);
                    break;
                }
        }
        apiResp(j, 1);
        jsNum(j, "vmwareRunning", uiVmxProcessCount());
        jsStr(j, "mode", g_fileMode ? "file" : "live");
        jsSep(j); jsPut(j, "\"vms\":[");
        for (int i = 0; i < g_nVms; i++) {
            if (i) jsPut(j, ",");
            jsPut(j, "{");
            jsStrW(j, "name", g_vms[i].name);
            jsStrW(j, "vmx", g_vms[i].vmx);
            jsStr(j, "os", g_vms[i].gos);
            jsNum(j, "running", g_vms[i].running ? 1 : 0);
            jsPut(j, "}");
        }
        jsPut(j, "]");
        LeaveCriticalSection(&g_vmCs);
        apiDone(j); return;
    }
    if (!strcmp(path, "/api/vm") ) {
        const char* op = qGet(q, "op");
        const char* vmx = qGet(q, "vmx");
        if (!op || !vmx) { apiResp(j, 0); jsStr(j, "error", "op/vmx eksik"); apiDone(j); return; }
        // seçili VM'i hatırla
        wchar_t wvmx[MAX_PATH]; int k = 0;
        for (; vmx[k] && k < MAX_PATH-1; k++) wvmx[k] = (wchar_t)(unsigned char)vmx[k];
        wvmx[k] = 0;
        wcscpy(g_curVmx, wvmx);
        char args[MAX_PATH + 48];
        char opA[16]; strncpy(opA, op, 15); opA[15] = 0;
        if (!strcmp(opA, "select")) {          // yalnız seçim — vmrun yok, kilit gerekmez
            apiResp(j, 1); jsStrW(j, "selected", wvmx); apiDone(j);
            uiLog("SECILI VM: %ls", wvmx);
            return;
        }
        // v1.7 DERS (01.12 saha — vmware cokusu): op zinciri ortasinda VM'i
        // elle BASLATMA op'i bozuyor (op askidaki VM'e patch yazar; canli moda
        // gecis motoru zincirin altindan halıyı cekiyor → vmware-vmx cokuyor).
        // Op surerken VM kontrol dugmeleri RED edilir (secim serbest).
        if (g_busy) {
            apiResp(j, 0);
            jsStr(j, "error", "op zinciri suruyor — VM'i simdi elle baslatmak/durdurmak op'i ve VMware'i bozuyor. LOG'dan '=== OP BITTI' satirini bekle ya da MISC'ten 'Op Kurtarma' ile kilidi ac");
            apiDone(j);
            uiLog("RED: VM op reddedildi — op zinciri suruyor (x1 kilidi)");
            return;
        }
        if (!strcmp(opA, "stop")) strcpy(opA, "stop hard");
        if (!strcmp(opA, "shutdown")) strcpy(opA, "stop");           // soft: guest kapanması
        if (!strcmp(opA, "play") || !strcmp(opA, "resume")) strcpy(opA, "start");
        _snprintf(args, sizeof(args), "%s \"%s\"", opA, vmx);
        char out[2048] = ""; DWORD ec = 0;
        bool ok = vmrunExec(args, out, sizeof(out), &ec);
        apiResp(j, ok && ec == 0 ? 1 : 0);
        jsStr(j, "vmrun", args);
        jsNum(j, "exitCode", ec);
        jsSep(j); jsPut(j, "\"out\":\""); jsPutEsc(j, out); jsPut(j, "\"");
        apiDone(j);
        uiLog("VM op: %s (exit=%lu)", args, ec);
        // durum değişti: mod tazele
        CreateThread(NULL, 0, [](LPVOID) -> DWORD {
            Sleep(4000);
            bool running = g_curVmx[0] && uiVmIsRunning(g_curVmx);
            if (running) { wcscpy(g_vmxPath, g_curVmx); uiReinitMode(false); }
            else if (g_curVmx[0] && uiFindVmemFor(g_curVmx)) uiReinitMode(true);
            return 0;
        }, NULL, 0, NULL);
        return;
    }
    if (!strcmp(path, "/api/vmkillui")) { // VMware UI kapat (.vmem yazma kilidi için)
        char cmd[256]; strcpy(cmd, "/c taskkill /f /im vmware.exe & taskkill /f /im vmware-tray.exe & taskkill /f /im vmware-unity-helper.exe");
        STARTUPINFOA si; PROCESS_INFORMATION pi;
        ZeroMemory(&si, sizeof(si)); si.cb = sizeof(si); si.dwFlags = STARTF_USESHOWWINDOW; si.wShowWindow = SW_HIDE;
        ZeroMemory(&pi, sizeof(pi));
        BOOL ok = CreateProcessA("C:\\Windows\\System32\\cmd.exe", cmd, NULL, NULL, FALSE,
                                  CREATE_NO_WINDOW, NULL, NULL, &si, &pi);
        if (ok) { WaitForSingleObject(pi.hProcess, 15000); CloseHandle(pi.hProcess); CloseHandle(pi.hThread); }
        apiResp(j, ok ? 1 : 0); jsStr(j, "did", "vmware UI kapatildi"); apiDone(j);
        uiLog("VMware UI kapatildi (aski testleri icin .vmem kilidi birakir)");
        return;
    }

    // ---- konuk tarafı: DLL kilidiyle ----
    EnterCriticalSection(&g_apiLock);
    if (!strcmp(path, "/api/g/ps")) {
        if (qGet(q, "refresh") && !g_scanning) uiStartScan();
        apiResp(j, 1);
        jsNum(j, "scanning", g_scanning);
        jsNum(j, "ageMs", (long long)(g_psTime ? (GetTickCount64() - g_psTime) : -1));
        jsNum(j, "fileMode", g_fileMode);
        jsSep(j); jsPut(j, "\"procs\":[");
        for (uint32_t i = 0; i < g_nProcs; i++) {
            if (i) jsPut(j, ",");
            VgProcess* p = &g_procs[i];
            uint64_t commitPages = 0, virtSize = 0, createTime = 0;
            rdP(p->eprocessPhys + 0x4F0, &commitPages, 8);
            rdP(p->eprocessPhys + 0x340, &virtSize, 8);
            rdP(p->eprocessPhys + 0x310, &createTime, 8);
            const char* wt = uiWinTitle((uint32_t)p->pid);
            jsPut(j, "{");
            jsNum(j, "pid", p->pid); jsNum(j, "ppid", p->ppid);
            jsStr(j, "name", p->name);
            jsStr(j, "win", wt ? wt : "");
            jsNum(j, "active", p->active);
            jsHex(j, "eproc", p->eprocessPhys);
            jsHex(j, "dtb", p->dtb);
            jsNum(j, "commitKB", (long long)(commitPages * 4096 / 1024));
            jsNum(j, "virtMB", (long long)(virtSize / (1024 * 1024)));
            jsNum(j, "createTime", (long long)createTime);
            jsPut(j, "}");
        }
        jsPut(j, "]");
        apiDone(j);
        uiWatchProcessBirths();
        LeaveCriticalSection(&g_apiLock);
        return;
    }
    if (!strcmp(path, "/api/g/mods")) {
        uint32_t pid = (uint32_t)strtoul(qGet(q, "pid") ? qGet(q, "pid") : "0", NULL, 10);
        VgProcess* p = uiProc(pid);
        if (!p) { apiResp(j, 0); jsStr(j, "error", "pid yok"); apiDone(j); LeaveCriticalSection(&g_apiLock); return; }
        CuModule mods[96]; int nMods = 0;
        uiModsFor(p, mods, &nMods);
        ULONGLONG t0 = GetTickCount64(); int nCaves = 0;
        apiResp(j, 1);
        jsNum(j, "peb", 0); // (yalnız liste)
        jsSep(j); jsPut(j, "\"mods\":[");
        for (int i = 0; i < nMods; i++) {
            if (i) jsPut(j, ",");
            jsPut(j, "{");
            jsStr(j, "name", mods[i].name);
            jsHex(j, "base", mods[i].base);
            jsHex(j, "end", mods[i].base + mods[i].size);
            jsNum(j, "sizeKB", (long long)(mods[i].size / 1024));
            jsPut(j, "}");
        }
        jsPut(j, "],\"caves\":[");
        // exec bölüm sonu ölü-dolgu mağaraları
        for (int i = 0; i < nMods; i++) {
            int32_t e = 0;
            if (!cuReadNtHeaders(p->dtb, mods[i].base, &e)) continue;
            uint16_t nSec = 0, szOpt = 0;
            rdV(p->dtb, mods[i].base + e + 6, &nSec, 2);
            rdV(p->dtb, mods[i].base + e + 0x14, &szOpt, 2);
            if (!nSec || nSec > 16) continue;
            uint64_t secTab = mods[i].base + e + 0x18 + szOpt;
            for (uint16_t s = 0; s < nSec; s++) {
                uint8_t sec[40];
                if (!rdV(p->dtb, secTab + 40ull * s, sec, 40)) continue;
                uint32_t vsize, vaddr, chars;
                memcpy(&vsize, sec + 8, 4); memcpy(&vaddr, sec + 12, 4); memcpy(&chars, sec + 36, 4);
                if (!(chars & 0x20000000)) continue;
                uint32_t slack = (0x1000 - (vsize & 0xFFF)) & 0xFFF;
                if (slack < 0x60) continue;
                if (j->b[j->n-1] != '[') jsPut(j, ",");
                jsPut(j, "{");
                jsStr(j, "name", mods[i].name);
                jsHex(j, "base", mods[i].base + vaddr + vsize);
                jsNum(j, "size", slack);
                jsPut(j, "}");
                nCaves++;
            }
        }
        jsPut(j, "]");
        apiDone(j);
        uiLog("x3 moduller+magaralar: pid %u (%s) → %d modul, %d magara (%u ms)",
              pid, p->name, nMods, nCaves, (unsigned)(GetTickCount64() - t0));
        LeaveCriticalSection(&g_apiLock);
        return;
    }
    if (!strcmp(path, "/api/g/regions")) {
        uint32_t pid = (uint32_t)strtoul(qGet(q, "pid") ? qGet(q, "pid") : "0", NULL, 10);
        VgProcess* p = uiProc(pid);
        if (!p) { apiResp(j, 0); jsStr(j, "error", "pid yok"); apiDone(j); LeaveCriticalSection(&g_apiLock); return; }
        apiResp(j, 1);
        jsSep(j); jsPut(j, "\"regions\":[");
        VgRegionInfoUI rg[1024]; uint32_t nr = 0;
        int rcR;
        { EngLock EL; rcR = vgEnumRegions ? vgEnumRegions(p->dtb, rg, 1024, &nr) : -99; }   // v2.6
        if (rcR == 0) {
            for (uint32_t i = 0; i < nr; i++) {
                if (i) jsPut(j, ",");
                const char* kind = rg[i].kind == VG_REGION_FREE ? "FREE" :
                                  rg[i].kind == VG_REGION_COMMIT ? "COMMIT" :
                                  rg[i].kind == VG_REGION_STANDBY ? "STANDBY" : "LARGE";
                jsPut(j, "{");
                jsStr(j, "state", kind);
                jsHex(j, "base", rg[i].vaStart);
                jsHex(j, "end", rg[i].vaEnd);
                jsNum(j, "sizeKB", (long long)((rg[i].vaEnd - rg[i].vaStart) / 1024));
                jsNum(j, "pages", rg[i].pageCount);
                jsPut(j, "}");
            }
        }
        jsPut(j, "]");
        jsNum(j, "rc", rcR);
        jsNum(j, "total", nr);
        apiDone(j);
        // DKKAT: rg YIGIN dizisidir (VgRegionInfoUI rg[1024]) — HeapFree BURAYA YAZILAMAZ.
        // Eskiden burada 'HeapFree(GetProcessHeap(), 0, rg)' vardi: yigin adresi heap'e iade
        // ediliyordu → 0xC0000374 heap bozulmasi → surec SECTIGI AN cokuyordu (regions
        // istegi secimde otomatik atiliyor). Yigin dizisi fonksiyon bitince kendiliginden gider.
        uiLog("x3 bolgeler: pid %u → %u bolge, rc=%d", pid, nr, rcR);
        LeaveCriticalSection(&g_apiLock);
        return;
    }
    if (!strcmp(path, "/api/g/threads")) {
        uint32_t pid = (uint32_t)strtoul(qGet(q, "pid") ? qGet(q, "pid") : "0", NULL, 10);
        VgProcess* p = uiProc(pid);
        if (!p) { apiResp(j, 0); jsStr(j, "error", "pid yok"); apiDone(j); LeaveCriticalSection(&g_apiLock); return; }
        // v1.7: fresh=1 → taze tara (eski oturumdan kalan taramayi at);
        // tarama once surec listesini de yeniler (uiScanThreadsThread icinde)
        if (qGet(q, "fresh") && !g_threadScan) { g_threadsTime = 0; g_threadFresh = 1; }
        if (!g_threadsTime && !g_threadScan) CreateThread(NULL, 0, uiScanThreadsThread, NULL, 0, NULL);
        apiResp(j, 1);
        jsNum(j, "scanning", g_threadScan);
        // v1.7: tarama baglami — kac thread tarandi, kaci bu surece ait
        jsNum(j, "totalScanned", g_nThreads);
        jsNum(j, "scanAgeMs", g_threadsTime ? (long long)(GetTickCount64() - g_threadsTime) : 0);
        jsSep(j); jsPut(j, "\"threads\":[");
        // ana thread: en düşük createTime
        uint64_t minCt = (uint64_t)-1;
        for (uint32_t i = 0; i < g_nThreads; i++)
            if (g_threads[i].pid == (int32_t)pid && g_threads[i].createTime && g_threads[i].createTime < minCt)
                minCt = g_threads[i].createTime;
        CuModule mods[96]; int nMods = 0;
        uiModsFor(p, mods, &nMods);
        bool firstThr = true; uint32_t nMatch = 0;
        for (uint32_t i = 0; i < g_nThreads; i++) {
            if (g_threads[i].pid != (int32_t)pid) continue;
            nMatch++;
            if (!firstThr) jsPut(j, ",");
            firstThr = false;
            uint64_t sa = g_threads[i].win32StartAddress ? g_threads[i].win32StartAddress : g_threads[i].startAddress;
            char mod[48]; strcpy(mod, "?");
            for (int m = 0; m < nMods; m++)
                if (sa >= mods[m].base && sa < mods[m].base + mods[m].size) {
                    _snprintf(mod, 48, "%s+0x%llX", mods[m].name, (unsigned long long)(sa - mods[m].base));
                    break;
                }
            if (g_threads[i].teb == 0 && sa == 0) strcpy(mod, "sistem thread'i");
            jsPut(j, "{");
            jsNum(j, "tid", g_threads[i].tid);
            jsStr(j, "kind", g_threads[i].createTime == minCt ? "ANA" : (g_threads[i].teb ? "sonradan" : "sistem"));
            jsStr(j, "start", mod);
            jsHex(j, "startAddr", sa);
            jsHex(j, "teb", g_threads[i].teb);
            jsNum(j, "state", g_threads[i].state);
            jsNum(j, "waitReason", g_threads[i].waitReason);
            jsNum(j, "priority", g_threads[i].priority);
            jsPut(j, "}");
        }
        jsPut(j, "]");
        apiDone(j);
        uiLog("x4 threadler: pid %u (%s) → %u thread%s", pid, p->name, nMatch,
              g_threadScan ? " (tarama suruyor — 4 sn sonra tekrar cekilir)" : "");
        LeaveCriticalSection(&g_apiLock);
        return;
    }
    if (!strcmp(path, "/api/g/handles")) {
        uint32_t pid = (uint32_t)strtoul(qGet(q, "pid") ? qGet(q, "pid") : "0", NULL, 10);
        VgProcess* p = uiProc(pid);
        if (!p) { apiResp(j, 0); jsStr(j, "error", "pid yok"); apiDone(j); LeaveCriticalSection(&g_apiLock); return; }
        apiResp(j, 1);
        jsSep(j); jsPut(j, "\"handles\":[");
        VgHandleInfoUI ha[512]; uint32_t nh = 0;
        ULONGLONG t0 = GetTickCount64();
        // v1.6: ilk deneme basarisizsa KISA bir bekleme + tekrar deneme
        // (canli VM'de handle tablosu sayfasi gecici olarak cevrilemeyebilir;
        // motor v1.6 kalibre ofsetle ikinci denemede cok daha hizli yakalar)
        int rcH;
        { EngLock EL;   // v2.6: motor serilestirme
          rcH = vgDumpHandles2 ? vgDumpHandles2(p, ha, 512, &nh, 0) : -1;
          if (rcH != 0) { LeaveCriticalSection(&g_engineCs); Sleep(700);
                         EnterCriticalSection(&g_engineCs);
                         rcH = vgDumpHandles2 ? vgDumpHandles2(p, ha, 512, &nh, 0) : -1; }
        }
        if (rcH == 0) {
            for (uint32_t i = 0; i < nh; i++) {
                if (i) jsPut(j, ",");
                jsPut(j, "{");
                jsHex(j, "handle", ha[i].handle);
                jsStr(j, "type", ha[i].typeName[0] ? ha[i].typeName : "?");
                jsHex(j, "object", ha[i].object);
                jsNum(j, "access", ha[i].grantedAccess);
                jsNum(j, "refs", ha[i].pointerCount);
                jsNum(j, "hrefs", ha[i].hdrHandleCount);
                jsPut(j, "}");
            }
        }
        jsPut(j, "]");
        apiDone(j);
        uiLog("x4 handlelar: pid %u (%s) → %u handle (%u ms)", pid, p->name, nh,
              (unsigned)(GetTickCount64() - t0));
        LeaveCriticalSection(&g_apiLock);
        return;
    }
    if (!strcmp(path, "/api/g/path")) {
        uint32_t pid = (uint32_t)strtoul(qGet(q, "pid") ? qGet(q, "pid") : "0", NULL, 10);
        VgProcess* p = uiProc(pid);
        char path[512] = "";
        char cmdl[512] = "";
        if (p) {
            uint64_t peb = 0; uint32_t off = 0; CuModule mods[96]; int nm = 0;
            if (cuFindPebAndModules(p->eprocessPhys, p->dtb, mods, 96, &nm, &peb, &off)) {
                uint64_t params = 0;
                if (rdV(p->dtb, peb + 0x20, &params, 8) && isUserPtr(params)) {
                    uint16_t len = 0; uint64_t buf = 0;
                    rdV(p->dtb, params + 0x60, &len, 2);
                    rdV(p->dtb, params + 0x68, &buf, 8);
                    if (len && len < 1000 && isUserPtr(buf)) {
                        wchar_t w[500] = {0};
                        rdV(p->dtb, buf, w, len < 998 ? len : 998);
                        w[499] = 0;
                        for (int i = 0; w[i] && i < 499; i++) if (w[i] >= 0x20 && w[i] < 0x80) { char c = (char)w[i]; strncat(path, &c, 1); }
                    }
                    rdV(p->dtb, params + 0x70, &len, 2);
                    rdV(p->dtb, params + 0x78, &buf, 8);
                    if (len && len < 1000 && isUserPtr(buf)) {
                        wchar_t w[500] = {0};
                        rdV(p->dtb, buf, w, len < 998 ? len : 998);
                        w[499] = 0;
                        for (int i = 0; w[i] && i < 499; i++) if (w[i] >= 0x20 && w[i] < 0x80) { char c = (char)w[i]; strncat(cmdl, &c, 1); }
                    }
                }
            }
        }
        apiResp(j, p ? 1 : 0);
        jsStr(j, "path", path); jsStr(j, "cmdline", cmdl);
        apiDone(j);
        if (p) uiLog("x2 yol: pid %u (%s) → %s", pid, p->name, path[0] ? path : "okunamadi (PEB pagefile'da?)");
        LeaveCriticalSection(&g_apiLock);
        return;
    }
    if (!strcmp(path, "/api/g/read")) {
        uint32_t pid = (uint32_t)strtoul(qGet(q, "pid") ? qGet(q, "pid") : "0", NULL, 10);
        uint64_t va = _strtoui64(qGet(q, "va") ? qGet(q, "va") : "0", NULL, 16);
        uint32_t len = (uint32_t)strtoul(qGet(q, "len") ? qGet(q, "len") : "64", NULL, 0);
        if (len > 512) len = 512;
        VgProcess* p = uiProc(pid);
        if (!p) { apiResp(j, 0); jsStr(j, "error", "pid yok"); apiDone(j); LeaveCriticalSection(&g_apiLock); return; }
        uint8_t* b = (uint8_t*)HeapAlloc(GetProcessHeap(), 0, len + 16);
        bool ok = b && rdV(p->dtb, va, b, len);
        char hex[1032] = "";
        if (ok) {
            for (uint32_t i = 0; i < len && i * 3 < 1020; i++) _snprintf(hex + i * 3, 4, "%02X ", b[i]);
        }
        if (b) HeapFree(GetProcessHeap(), 0, b);
        apiResp(j, ok ? 1 : 0);
        jsHex(j, "va", va);
        jsStr(j, "hex", hex);
        apiDone(j);
        LeaveCriticalSection(&g_apiLock);
        return;
    }
    if (!strcmp(path, "/api/g/write")) {
        uint32_t pid = (uint32_t)strtoul(qGet(q, "pid") ? qGet(q, "pid") : "0", NULL, 10);
        uint64_t va = _strtoui64(qGet(q, "va") ? qGet(q, "va") : "0", NULL, 16);
        const char* hex = qGet(q, "hex");
        // v1.6: TİPLİ YAZMA — tip seçicisi (u8/u16/u32/u64/f32/f64/aob/bytes)
        const char* wt  = qGet(q, "type");
        const char* val = qGet(q, "val");
        VgProcess* p = uiProc(pid);
        uint8_t bytes[256];
        int n = -1;
        // hex-bayt çözümleyici (bytes / aob kipleri)
        auto parseHex = [&](const char* s) -> int {
            int m = 0; int hi = -1;
            for (; s && *s && m < 256; s++) {
                int v;
                if (*s >= '0' && *s <= '9') v = *s - '0';
                else if (*s >= 'a' && *s <= 'f') v = *s - 'a' + 10;
                else if (*s >= 'A' && *s <= 'F') v = *s - 'A' + 10;
                else if (*s == ' ' || *s == ',') continue;
                else return -1;
                if (hi < 0) hi = v; else { bytes[m++] = (uint8_t)((hi << 4) | v); hi = -1; }
            }
            if (hi >= 0) bytes[m++] = (uint8_t)(hi << 4);
            return m;
        };
        if (!wt || !strcmp(wt, "bytes")) {
            n = parseHex(hex);
        } else if (!strcmp(wt, "aob")) {
            n = parseHex(hex ? hex : val);
        } else {
            long long iv = _strtoi64(val ? val : "0", NULL, 0);
            double dv = atof(val ? val : "0");
            if (!strcmp(wt, "u8"))  { bytes[0] = (uint8_t)iv; n = 1; }
            else if (!strcmp(wt, "u16")) { uint16_t v = (uint16_t)iv; memcpy(bytes, &v, 2); n = 2; }
            else if (!strcmp(wt, "u32")) { uint32_t v = (uint32_t)iv; memcpy(bytes, &v, 4); n = 4; }
            else if (!strcmp(wt, "u64")) { uint64_t v = (uint64_t)iv; memcpy(bytes, &v, 8); n = 8; }
            else if (!strcmp(wt, "f32")) { float f = (float)dv; memcpy(bytes, &f, 4); n = 4; }
            else if (!strcmp(wt, "f64")) { memcpy(bytes, &dv, 8); n = 8; }
            else n = -1;
        }
        if (!p || n <= 0) { apiResp(j, 0); jsStr(j, "error", "pid/deger gecersiz (tip: u8/u16/u32/u64/f32/f64/aob/bytes)"); apiDone(j); LeaveCriticalSection(&g_apiLock); return; }
        bool ok = wrV(p->dtb, va, bytes, n);
        apiResp(j, ok ? 1 : 0);
        jsHex(j, "va", va); jsNum(j, "written", n);
        apiDone(j);
        if (ok) {
            char tb[80] = "";
            for (int i = 0; i < n && i < 24; i++) _snprintf(tb + i * 3, 4, "%02X ", bytes[i]);
            uiLog("WRITE: pid %u VA 0x%llX <- %d bayt (%s) [%s]", pid, (unsigned long long)va, n,
                  wt ? wt : "bytes", tb);
        }
        LeaveCriticalSection(&g_apiLock);
        return;
    }
    if (!strcmp(path, "/api/g/scan")) {
        const char* actS = qGet(q, "act"); const char* typeS = qGet(q, "type");
        const char* val = qGet(q, "val"); const char* reg = qGet(q, "reg");
        uint32_t pid = (uint32_t)strtoul(qGet(q, "pid") ? qGet(q, "pid") : "0", NULL, 10);
        VgProcess* p = uiProc(pid);
        if (!p) { apiResp(j, 0); jsStr(j, "error", "pid yok"); apiDone(j); LeaveCriticalSection(&g_apiLock); return; }
        ScanType t = SC_I32;
        if (typeS) {
            if (!strcmp(typeS, "i8")) t = SC_I8; else if (!strcmp(typeS, "i16")) t = SC_I16;
            else if (!strcmp(typeS, "i32")) t = SC_I32; else if (!strcmp(typeS, "i64")) t = SC_I64;
            else if (!strcmp(typeS, "f32")) t = SC_F32; else if (!strcmp(typeS, "f64")) t = SC_F64;
            else if (!strcmp(typeS, "str")) t = SC_STR; else if (!strcmp(typeS, "u16str")) t = SC_U16STR;
            else if (!strcmp(typeS, "aob")) t = SC_AOB;
        }
        const char* act = actS ? actS : "first";
        if (!strcmp(act, "new")) {
            g_nHits = 0;
            apiResp(j, 1); jsNum(j, "hits", 0); apiDone(j);
            uiLog("NEW SCAN: temizlendi");
        } else {
            if (!val || !val[0]) { apiResp(j, 0); jsStr(j, "error", "deger bos"); apiDone(j); LeaveCriticalSection(&g_apiLock); return; }
            int rc;
            if (!strcmp(act, "first")) rc = uiScanFirst(p, t, val, reg ? reg : "all");
            else rc = uiScanNext(p, t, val);
            if (rc < 0) {
                apiResp(j, 0);
                jsStr(j, "error", rc == -2 ? "deger/desen gecersiz" : "bolge/okuma yok (once sure cek + VM askida mi?)");
                apiDone(j);
            } else {
                apiResp(j, 1);
                jsNum(j, "hits", rc);
                jsSep(j); jsPut(j, "\"list\":[");
                int lim = rc < 200 ? rc : 200;
                for (int i = 0; i < lim; i++) {
                    if (i) jsPut(j, ",");
                    jsPut(j, "{");
                    jsHex(j, "addr", g_hits[i].addr);
                    jsStr(j, "val", g_hits[i].val);
                    jsPut(j, "}");
                }
                jsPut(j, "]");
                apiDone(j);
            }
        }
        LeaveCriticalSection(&g_apiLock);
        return;
    }

    // ---- ops (x2/x5/misc — uzun işler, arka planda; sonuç logda) ----
    if (!strcmp(path, "/api/op")) {
        // v1.7 KURTARMA: asili kalan bir op (01.12: getchar asilmasi) g_busy'yi
        // sonsuza kadar kilitli tutuyordu — elle kilit acma anahtari.
        // Asili thread hicbir kilit tutmuyorsa (konsol beklemede) guvenlidir.
        if (qGet(q, "reset")) {
            // v2.6 (02.12 saha dersi — KRİTİK): eski kod canlı op thread'ini
            // uyurken yarıda bırakıp yeni op'a izin veriyordu. 12:53:25'te
            // kullanıcı bunu yaptı → 12:53:29'da ikinci op paralel koştu →
            // iki motor yarışı → .vmem sharing violation + vmx 0xc0000005
            // (12:54:49 vmware-0.log). Artık canlı+genç op VARSA KURTARMA RED.
            if (g_opThread && WaitForSingleObject(g_opThread, 0) == WAIT_TIMEOUT) {
                uint64_t age = GetTickCount64() - g_opStartTick;
                if (age < 240000ULL) {
                    apiResp(j, 0);
                    jsStr(j, "error", "OP THREAD HALA CALISIYOR — KURTARMA REDDEDILDI");
                    jsStr(j, "note", "x6 op'lari 2-4 dk surer (birden fazla askiya al/devam dongusu; LOG'da ilerlemeyi izle). Cift op = motor yarisi = .vmem bozulmasi = VM cokusu (02.12 saha kaniti: Internal checkpoint error + vmx 0xc0000005). Bekle; gercekten 4 dk'dan uzun surduyse tekrar dene.");
                    apiDone(j);
                    uiLog("OP KURTARMA REDDEDILDI: op thread'i hala calisiyor (%.0f sn) — cok fazla op yarisi VM'i bozar",
                          (double)age / 1000.0);
                    LeaveCriticalSection(&g_apiLock);
                    return;
                }
                uiLog("OP KURTARMA: op 4+ dk'dir calisiyor — gercekten asilmis olabilir, kilit aciliyor (riskli)");
            }
            InterlockedExchange(&g_busy, 0);
            apiResp(j, 1);
            jsStr(j, "reset", "ok");
            jsStr(j, "note", "g_busy kilidi acildi — artik yeni op baslayabilir (eski op thread'i bitmis olmali)");
            apiDone(j);
            uiLog("OP KURTARMA: busy kilidi elle acildi (MISC panel)");
            LeaveCriticalSection(&g_apiLock);
            return;
        }
        const char* kind = qGet(q, "kind");
        uint32_t pid = (uint32_t)strtoul(qGet(q, "pid") ? qGet(q, "pid") : "0", NULL, 10);
        if (!kind || !pid) { apiResp(j, 0); jsStr(j, "error", "kind/pid eksik"); apiDone(j); LeaveCriticalSection(&g_apiLock); return; }
        int k = -1;
        if (!strcmp(kind, "kill")) k = OP_KILL;
        else if (!strcmp(kind, "move")) k = OP_MOVE;
        else if (!strcmp(kind, "msgbox")) k = OP_MSGBOX;
        else if (!strcmp(kind, "windows")) k = OP_WINDOWS;
        else if (!strcmp(kind, "vprotect")) k = OP_VPROTECT;   // v1.6: bölge işlemleri
        else if (!strcmp(kind, "vfree"))    k = OP_VFREE;      // (x3 koruma/sil/oluştur)
        else if (!strcmp(kind, "valloc"))   k = OP_VALLOC;
        else if (!strcmp(kind, "apiinst"))  k = OP_APIINST;    // v2.5 x6: Yol 2 kur
        else if (!strcmp(kind, "awremove")) k = OP_AWREMOVE;   // x6: Yol 2 kaldır
        else if (!strcmp(kind, "etwstart")) k = OP_ETWSTART;   // x6: Yol 3 başlat
        else if (!strcmp(kind, "etwstop"))  k = OP_ETWSTOP;    // x6: Yol 3 durdur
        if (k < 0) { apiResp(j, 0); jsStr(j, "error", "bilinmeyen kind"); apiDone(j); LeaveCriticalSection(&g_apiLock); return; }
        // v2.5: dir taban-0 (0x97 ETW bayrakları); move yönleri 1-4 etkilenmez
        uint64_t arg = _strtoui64(qGet(q, "dir") ? qGet(q, "dir") : "1", NULL, 0);
        // v1.6 bölge-op parametreleri (addr hex, size/prot ondalık)
        uint64_t addr = _strtoui64(qGet(q, "addr") ? qGet(q, "addr") : "0", NULL, 16);
        uint64_t size = _strtoui64(qGet(q, "size") ? qGet(q, "size") : "0", NULL, 0);
        uint32_t prot = (uint32_t)strtoul(qGet(q, "prot") ? qGet(q, "prot") : "0", NULL, 0);
        const char* opErr = uiOpStart(k, pid, arg, qGet(q, "text"), qGet(q, "caption"), addr, size, prot);
        if (opErr) { apiResp(j, 0); jsStr(j, "error", opErr); apiDone(j); LeaveCriticalSection(&g_apiLock); return; }
        apiResp(j, 1);
        jsStr(j, "op", kind);
        jsStr(j, "note", "arka planda basladi — ilerlemeyi LOG panelinden izle");
        apiDone(j);
        LeaveCriticalSection(&g_apiLock);
        return;
    }

    // ---- x6 API İZLE (v2.5): Yol 2 (instrumentation callback) + Yol 3 (ETW) ----
    if (!strcmp(path, "/api/aw")) {
        const char* aop = qGet(q, "op");
        if (!aop) aop = "status";
        if (!strcmp(aop, "status")) {
            apiResp(j, 1);
            jsNum(j, "y2", g_awInstalled ? 1 : 0);
            if (g_awInstalled) {
                jsHex(j, "page", g_awPage);
                jsHex(j, "stub", g_awStub);
                jsHex(j, "ring", g_awRing);
                jsNum(j, "pid", g_awPid);
                jsStr(j, "name", g_awName);
                jsNum(j, "ssnMap", g_awNSsn);
                jsNum(j, "seen", (long long)g_awSeen);
                jsNum(j, "lost", (long long)g_awLost);
            }
            jsSep(j);
            jsNum(j, "y3", g_etwOn ? 1 : 0);
            if (g_etwOn) {
                jsHex(j, "ctx", g_etwCtx);
                jsNum(j, "bufs", g_nEtwBufs);
                jsNum(j, "seen3", (long long)g_etwSeen);
                jsNum(j, "exit3", (long long)g_etwSwLost);
                jsNum(j, "flags", g_etwFlags);
                jsNum(j, "pid3", g_etwPid);
            }
            apiDone(j);
        } else if (!strcmp(aop, "poll") || !strcmp(aop, "etwpoll")) {
            bool y2 = !strcmp(aop, "poll");
            int n = y2 ? awPollYol2() : etwPollYol3();
            if (n < 0) {
                apiResp(j, 0);
                jsStr(j, "error", n == -1 ? "kurulu degil" :
                                  n == -2 ? "hedef sayfa gitti (surec kapandi mi?)" :
                                  n == -3 ? "logger baglami yok — oturum baslatildi mi? (x6 'Tarama' ile yeniden dene)" :
                                            "okuma hatasi");
                apiDone(j);
            } else {
                apiResp(j, 1);
                jsNum(j, "n", n);
                jsSep(j);
                jsPut(j, "\"rows\":[");
                for (int i = 0; i < n; i++) {
                    AwRow& R = g_awRows[i];
                    if (i) jsPut(j, ",");
                    jsPut(j, "{");
                    jsNum(j, "kind", R.kind);
                    jsNum(j, "tid", R.tid);
                    jsNum(j, "pid", R.pid);
                    jsNum(j, "cpu", R.cpu);
                    if (R.ssn != 0xFFFFFFFF) jsNum(j, "ssn", R.ssn);
                    jsStr(j, "api", R.api);
                    if (R.nts) jsHex(j, "nts", R.nts); else jsNum(j, "nts", 0);
                    jsStr(j, "extra", R.extra);
                    jsStr(j, "proc", R.proc);
                    if (R.ts) jsNum(j, "ts", (long long)R.ts);
                    jsPut(j, "}");
                }
                jsPut(j, "]");
                if (y2) { jsNum(j, "seen", (long long)g_awSeen); jsNum(j, "lost", (long long)g_awLost); }
                else    { jsNum(j, "seen", (long long)g_etwSeen); jsNum(j, "exit", (long long)g_etwSwLost); }
                apiDone(j);
            }
        } else if (!strcmp(aop, "etwscan")) {
            g_etwLoggerArray = 0; g_etwCtx = 0;
            uint64_t c = etwFindCtxByName();
            if (c) {
                g_etwCtx = c;
                apiResp(j, 1);
                jsHex(j, "ctx", c);
                jsHex(j, "arr", g_etwLoggerArray);
            } else {
                apiResp(j, 0);
                jsStr(j, "error", "EtwpLoggerContext/NT Kernel Logger bulunamadi (oturum acik mi? nt 18363 mi?)");
            }
            apiDone(j);
        } else {
            apiResp(j, 0);
            jsStr(j, "error", "bilinmeyen op (status|poll|etwpoll|etwscan)");
            apiDone(j);
        }
        LeaveCriticalSection(&g_apiLock);
        return;
    }

    // ---- guard (misc: OpenProcess engelleyici) ----
    gfLoaded = stateLoad(&gf);
    if (!strcmp(path, "/api/guard")) {
        const char* op = qGet(q, "op");
        ensureDtb();
        if (op && !strcmp(op, "install")) {
            if (gfLoaded) {
                uint32_t cur = 0;
                uint64_t ssdtArray = gf.ssdtEntryVa - (uint64_t)gf.entrySize * gf.index;
                uint64_t expected = ((gf.stubVa - ssdtArray) << 4) | (gf.originalEntry & 0xF);
                if (vgReadVirt && vgGetSystemDtb() &&
                    vgReadVirt(vgGetSystemDtb(), gf.ssdtEntryVa, &cur, 4) == 0 &&
                    gf.entrySize == 4 && cur == (uint32_t)expected) {
                    apiResp(j, 1); jsStr(j, "note", "zaten kurulu"); apiDone(j);
                    LeaveCriticalSection(&g_apiLock); return;
                }
                ZeroMemory(&gf, sizeof(gf));
            }
            VgGuardConfig gc; ZeroMemory(&gc, sizeof(gc));
            gc.structSize = sizeof(gc);
            const char* mode = qGet(q, "mode");
            if (mode && !strcmp(mode, "all")) gc.blockAll = 1;
            else strncpy(gc.namePrefix, "chea", 7);
            VgGuardState st; ZeroMemory(&st, sizeof(st));
            int rc;
            { EngLock EL; rc = vgGuardInstall(&gc, &st); }   // v2.6: motor serilestirme
            if (rc == 0) {
                gf.stubVa=st.stubVa; gf.dataVa=st.dataVa; gf.ssdtEntryVa=st.ssdtEntryVa;
                gf.originalEntry=st.originalEntry; gf.index=st.index; gf.entrySize=st.entrySize;
                gf.installed=1; strcpy(gf.prefix, gc.blockAll ? "all" : "chea");
                stateSave(&gf); gfLoaded = true;
                apiResp(j, 1);
                jsStr(j, "mode", gc.blockAll ? "ALL" : "CE");
                jsNum(j, "index", st.index);
                jsHex(j, "stub", st.stubVa);
                apiDone(j);
                uiLog("GUARD kuruldu (mod: %s, SSDT[%u], stub 0x%llX) — PG riski bilinen",
                      gc.blockAll ? "ALL" : "CE", st.index, (unsigned long long)st.stubVa);
            } else {
                apiResp(j, 0); jsStr(j, "error", "kurulum basarisiz"); apiDone(j);
            }
        } else if (op && !strcmp(op, "remove")) {
            uint64_t blocked = 0;
            int rc;
            { EngLock EL; rc = vgGuardRemove(&blocked); }   // v2.6
            ZeroMemory(&gf, sizeof(gf)); stateSave(&gf); gfLoaded = false;
            apiResp(j, rc == 0 ? 1 : 0);
            jsNum(j, "blocked", (long long)blocked);
            apiDone(j);
            uiLog("GUARD kaldirildi (toplam engellenen: %llu)", (unsigned long long)blocked);
        } else {
            // status / on / off / prefix
            if (gfLoaded) {
                uint32_t cur = 0;
                uint64_t ssdtArray = gf.ssdtEntryVa - (uint64_t)gf.entrySize * gf.index;
                uint64_t expected = ((gf.stubVa - ssdtArray) << 4) | (gf.originalEntry & 0xF);
                if (vgReadVirt && vgGetSystemDtb() &&
                    vgReadVirt(vgGetSystemDtb(), gf.ssdtEntryVa, &cur, 4) == 0 &&
                    gf.entrySize == 4 && cur == (uint32_t)expected) {
                    if (op && !strcmp(op, "on")) { vgGuardSetPrefix2(gf.dataVa, gf.prefix); vgGuardSetMode2(gf.dataVa, 1); }
                    else if (op && !strcmp(op, "off")) { vgGuardSetMode2(gf.dataVa, 0); }
                    else if (op && !strcmp(op, "prefix") && qGet(q, "p")) {
                        char np[8] = {0}; const char* npv = qGet(q, "p");
                        for (int i = 0; npv[i] && i < 4; i++) np[i] = npv[i];
                        strcpy(g_pfx, np);
                        if (gfLoaded && vgGuardSetPrefix2(gf.dataVa, np) == 0) { strcpy(gf.prefix, np); stateSave(&gf); }
                    }
                } else {
                    apiResp(j, 0); jsStr(j, "error", "guard OLMUS (reboot/PatchGuard) — tekrar kur"); apiDone(j);
                    LeaveCriticalSection(&g_apiLock); return;
                }
            }
            VgGuardStats st; ZeroMemory(&st, sizeof(st));
            bool have = gfLoaded && vgGuardReadTelem(gf.dataVa, &st) == 0;
            // v2.2 OLAY PANELİ: guard telemetri FARKI buraya bindi. /api/events
            // artık salt bellek dökümü olduğundan "kim ne yaptı" NtOpenProcess
            // olayları BURADA üretilir — /api/guard'a her gelişte (guard paneli
            // Durum/Kur/Kapat/Önek + OLAY PANELİ 'Guard Telem Oku' düğmesi;
            // arka planda otomatik motor çağrısı YOK) sayaç farkından olay düşer.
            static uint64_t gEvSeen = 0, gEvCaught = 0;
            static bool gEvFirst = true;
            if (have) {
                if (gEvFirst || st.seenCount < gEvSeen) { gEvSeen = st.seenCount; gEvCaught = st.blockedCount; gEvFirst = false; }
                else if (st.seenCount > gEvSeen) {
                    char cname[24] = "?"; uint32_t cpid = 0;
                    uint64_t sdtb = vgGetSystemDtb ? vgGetSystemDtb() : 0;
                    if (sdtb && vgVirt2Phys && st.lastCallerEprocess) {
                        uint64_t gpa = 0;
                        if (vgVirt2Phys(sdtb, st.lastCallerEprocess, &gpa) == 0)
                            for (uint32_t i2 = 0; i2 < g_nProcs; i2++)
                                if (g_procs[i2].eprocessPhys == gpa) {
                                    _snprintf(cname, 24, "%s", g_procs[i2].name);
                                    cpid = (uint32_t)g_procs[i2].pid; break;
                                }
                    }
                    if (cname[0] == '?')
                        uiEv("NtOpenProcess +%llu cagri (cagiran cozumlenemedi, erisim 0x%llX)",
                             (unsigned long long)(st.seenCount - gEvSeen),
                             (unsigned long long)st.lastDesiredAccess);
                    else
                        uiEv("%s (pid %u) → NtOpenProcess +%llu (erisim 0x%llX)",
                             cname, cpid, (unsigned long long)(st.seenCount - gEvSeen),
                             (unsigned long long)st.lastDesiredAccess);
                    if (st.blockedCount > gEvCaught)
                        uiEv("%s (pid %u) → OPENPROCESS ENGELLENDI (guard, +%llu)",
                             cname, cpid, (unsigned long long)(st.blockedCount - gEvCaught));
                    gEvSeen = st.seenCount; gEvCaught = st.blockedCount;
                }
            } else gEvFirst = true;   // telem okunamadı → kurulum kalktı olabilir
            char p4[5]; printPrefix4(st.prefixDword, p4);
            apiResp(j, have ? 1 : 0);
            jsNum(j, "installed", have ? 1 : 0);
            jsStr(j, "prefix", have ? p4 : "-");
            jsStr(j, "mode", have ? (st.mode ? "ENFORCE" : "IZLEME") : "-");
            jsNum(j, "seen", have ? (long long)st.seenCount : -1);
            jsNum(j, "caught", have ? (long long)st.blockedCount : -1);
            jsHex(j, "lastCaller", st.lastCallerEprocess);
            jsNum(j, "lastAccess", (long long)st.lastDesiredAccess);
            apiDone(j);
        }
        LeaveCriticalSection(&g_apiLock);
        return;
    }

    // ---- v1.7 OLAY PANELİ: kim ne yaptı ----
    // ---- Ob envanter / gerçek-zamanlı izleme (propanel) ----
    if (!strcmp(path, "/api/ob")) {
        const char* op = qGet(q, "op");
        if (op && !strcmp(op, "start")) {
            if (InterlockedCompareExchange(&g_obMonitor, 1, 0) == 0)
                CreateThread(NULL, 0, uiMonitorThread, NULL, 0, NULL);
            apiResp(j, 1); jsStr(j, "monitor", "on"); apiDone(j);
            LeaveCriticalSection(&g_apiLock); return;
        }
        if (op && !strcmp(op, "stop")) {
            InterlockedExchange(&g_obMonitor, 0);
            apiResp(j, 1); jsStr(j, "monitor", "off"); apiDone(j);
            LeaveCriticalSection(&g_apiLock); return;
        }
        ObNode nd[32];
        int n = uiObSnapshot(NULL, nd, 32);
        apiResp(j, n >= 0 ? 1 : 0);
        jsNum(j, "count", n);
        jsSep(j); jsPut(j, "\"nodes\":[");
        for (int i = 0; i < n && i < 32; i++) {
            if (i) jsPut(j, ",");
            jsPut(j, "{");
            jsHex(j, "entry", nd[i].entry);
            jsNum(j, "ops", nd[i].ops);
            jsStr(j, "opsS", ((nd[i].ops & 1) && (nd[i].ops & 2)) ? "CREATE|DUPLICATE" :
                            (nd[i].ops & 1) ? "CREATE" : (nd[i].ops & 2) ? "DUPLICATE" : "-");
            jsHex(j, "pre", nd[i].pre);
            jsHex(j, "post", nd[i].post);
            jsStr(j, "mod", nd[i].preMod[0] ? nd[i].preMod : "cozulmedi");
            jsPut(j, "}");
        }
        jsPut(j, "]");
        jsNum(j, "monitor", g_obMonitor);
        apiDone(j);
        LeaveCriticalSection(&g_apiLock);
        return;
    }
    if (!strcmp(path, "/api/kinfo")) {
        char buf[4096] = "";
        if (cmInitKernel()) {
            _snprintf(buf, sizeof(buf),
                "ntBase=0x%llX build=%u SSDT=0x%llX (%u girdi) KPCR=0x%llX PsProcessType=0x%llX "
                "ObTypeIndexTable=0x%llX (%u tip) cave=0x%llX (%u bayt)",
                (unsigned long long)g_kinfo.ntBase, g_kinfo.ntBuild,
                (unsigned long long)g_kinfo.ssdtArrayVa, g_kinfo.ssdtLimit,
                (unsigned long long)g_kinfo.kpcrVa, (unsigned long long)g_kinfo.psProcessTypeVa,
                (unsigned long long)g_kinfo.obTypeIndexTableVa, g_kinfo.obTypeCount,
                (unsigned long long)g_kinfo.kernelCaveVa, g_kinfo.kernelCaveLen);
        }
        apiResp(j, buf[0] ? 1 : 0);
        jsStr(j, "kinfo", buf);
        apiDone(j);
        LeaveCriticalSection(&g_apiLock);
        return;
    }

    // ---- mod değiştirme ----
    if (!strcmp(path, "/api/mode")) {
        const char* m = qGet(q, "m");
        if (m && !strcmp(m, "file")) {
            if (!g_curVmx[0] || !uiFindVmemFor(g_curVmx)) {
                apiResp(j, 0); jsStr(j, "error", ".vmem bulunamadi (once VM sec/askiya al)"); apiDone(j);
                LeaveCriticalSection(&g_apiLock); return;
            }
            bool ok = uiReinitMode(true);
            apiResp(j, ok ? 1 : 0);
            jsStrW(j, "vmem", g_vmemPath);
            apiDone(j);
        } else {
            bool ok = uiReinitMode(false);
            apiResp(j, ok ? 1 : 0); jsStr(j, "mode", "live");
            apiDone(j);
        }
        LeaveCriticalSection(&g_apiLock);
        return;
    }

    // bilinmeyen
    apiResp(j, 0);
    jsStr(j, "error", "bilinmeyen api");
    jsStr(j, "path", path);
    apiDone(j);
    LeaveCriticalSection(&g_apiLock);
}

// ---- HTTP sunucu ----
static void uiSendAll(SOCKET s, const char* data, int len)
{
    int off = 0;
    while (off < len) {
        int n = send(s, data + off, len - off, 0);
        if (n <= 0) break;
        off += n;
    }
}
static void uiHttpConn(SOCKET cs)
{
    char req[8192] = "";
    int rn = 0;
    // istek başlığı (ve mümkünse gövde) oku
    for (;;) {
        int n = recv(cs, req + rn, (int)(sizeof(req) - 1 - rn), 0);
        if (n <= 0) break;
        rn += n; req[rn] = 0;
        if (strstr(req, "\r\n\r\n")) break;
        if (rn >= (int)sizeof(req) - 2) break;
    }
    char method[8] = "", fullPath[2048] = "";
    sscanf(req, "%7s %2047s", method, fullPath);
    char path[512]; char* qm = strchr(fullPath, '?');
    if (qm) { strncpy(path, fullPath, (size_t)(qm - fullPath)); path[qm - fullPath] = 0; }
    else { strncpy(path, fullPath, 511); path[511] = 0; }
    if (!strcmp(path, "/")) strcpy(path, "/ui");

    if (!strcmp(path, "/ui")) {
        // HTML dosyadan (ui.html — exe'nin yanında; yeniden derlemeden düzenlenebilir).
        // CWD'de yoksa EXE'NIN KENDI dizininde ara (agent/kisayol ile farkli CWD'de
        // baslatilinca "ui.html bulunamadi" hatasi veriyordu).
        HANDLE hf = CreateFileW(g_html, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        if (hf == INVALID_HANDLE_VALUE) {
            wchar_t exeDir[MAX_PATH];
            if (GetModuleFileNameW(NULL, exeDir, MAX_PATH)) {
                wchar_t* s = wcsrchr(exeDir, L'\\');
                if (s) {
                    wchar_t cand[MAX_PATH + 40];
                    _snwprintf(cand, MAX_PATH + 40, L"%.*s\\%ls", (int)(s - exeDir), exeDir, g_html);
                    hf = CreateFileW(cand, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
                    if (hf != INVALID_HANDLE_VALUE) wcscpy(g_html, cand);
                }
            }
        }
        if (hf == INVALID_HANDLE_VALUE) {
            const char* body = "<html><body><h3>ui.html bulunamadi</h3>"
                "<p>Bu dosyayi ControlManagerUI.exe'nin yanina koyun.</p></body></html>";
            char head[256];
            _snprintf(head, 256, "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n"
                     "Content-Length: %d\r\nConnection: close\r\n\r\n", (int)strlen(body));
            uiSendAll(cs, head, (int)strlen(head));
            uiSendAll(cs, body, (int)strlen(body));
        } else {
            char head[256];
            DWORD sz = GetFileSize(hf, NULL);
            _snprintf(head, 256, "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n"
                     "Content-Length: %lu\r\nConnection: close\r\n\r\n", sz);
            uiSendAll(cs, head, (int)strlen(head));
            char buf[16384]; DWORD rd;
            while (ReadFile(hf, buf, sizeof(buf), &rd, NULL) && rd) uiSendAll(cs, buf, (int)rd);
            CloseHandle(hf);
        }
    } else if (!strncmp(path, "/api/", 5)) {
        struct Q q; qParse(&q, qm ? qm + 1 : "");
        // BAGLANTI BASINA tampon (önce static'ti: eşzamanlı bağlantılar aynı buffer'ı
        // ezip birbirinin JSON'unu bozuyordu → tarayıcıda r.json() patlardı)
        char* jbuf = (char*)malloc(512 * 1024);
        if (!jbuf) { closesocket(cs); return; }
        struct JS j = { jbuf, 0, 512 * 1024 - 1 };
        jbuf[0] = 0;
        uiHandleApi(path, &q, &j);
        char head[256];
        _snprintf(head, 256, "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\n"
                 "Content-Length: %zu\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n", j.n);
        uiSendAll(cs, head, (int)strlen(head));
        uiSendAll(cs, jbuf, (int)j.n);
        free(jbuf);
    } else {
        const char* nf = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        uiSendAll(cs, nf, (int)strlen(nf));
    }
    closesocket(cs);
}
static DWORD WINAPI uiAcceptThread(LPVOID)
{
    WSADATA wd;
    if (WSAStartup(MAKEWORD(2, 2), &wd) != 0) { uiLog("WSAStartup hatasi"); return 1; }
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (ls == INVALID_SOCKET) { uiLog("socket hatasi"); return 1; }
    sockaddr_in a; ZeroMemory(&a, sizeof(a));
    a.sin_family = AF_INET; a.sin_port = htons((u_short)g_port);
    a.sin_addr.s_addr = htonl(0x7F000001);   // yalnız 127.0.0.1
    if (bind(ls, (sockaddr*)&a, sizeof(a)) == SOCKET_ERROR) {
        uiLog("BIND hatasi (port %u mesgul mi? --port ile degistir)", g_port);
        return 1;
    }
    listen(ls, 16);
    uiLog("HTTP sunucu hazir: http://127.0.0.1:%u/  (tarayici otomatik acilacak)", g_port);
    for (;;) {
        SOCKET cs = accept(ls, NULL, NULL);
        if (cs == INVALID_SOCKET) continue;
        CreateThread(NULL, 0, [](LPVOID p) -> DWORD { uiHttpConn((SOCKET)(intptr_t)p); return 0; },
                     (LPVOID)(intptr_t)cs, 0, NULL);
    }
    return 0;
}

int wmain(int argc, wchar_t** argv)
{
    uint32_t vmxPid = 0;
    int argi = 1;
    bool cliMode = false;
    for (; argi < argc; argi++) {
        if (!wcscmp(argv[argi], L"--vmid") && argi+1 < argc)
            vmxPid = (uint32_t)wcstoul(argv[++argi], NULL, 10);
        else if (!wcscmp(argv[argi], L"--vmx") && argi+1 < argc)
            wcsncpy_s(g_vmxPath, MAX_PATH, argv[++argi], MAX_PATH-1);
        else if (!wcscmp(argv[argi], L"--vmem") && argi+1 < argc)
            wcsncpy_s(g_vmemPath, 512, argv[++argi], 511);
        else if (!wcscmp(argv[argi], L"--port") && argi+1 < argc)
            g_port = (int)wcstoul(argv[++argi], NULL, 10);
        else if (!wcscmp(argv[argi], L"--html") && argi+1 < argc)
            wcsncpy_s(g_html, 512, argv[++argi], 511);
        else if (!wcscmp(argv[argi], L"--cli")) cliMode = true;
        else break;
    }

    // v2.6 TEK ÖRNEK KİLİDİ (02.12 saha dersi): iki ControlManagerUI aynı anda
    // açılırsa iki ayrı motor aynı .vmem'e yazar → sharing violation (gle=32) +
    // "Internal checkpoint error" → vmx 0xc0000005. İkinci örnek AÇILAMAZ.
    {
        HANDLE single = CreateMutexW(NULL, TRUE, L"Local\\ControlManagerUI_SingleInstance");
        if (single && GetLastError() == ERROR_ALREADY_EXISTS) {
            MessageBoxW(NULL,
                L"ControlManagerUI ZATEN ÇALIŞIYOR!\n\n"
                L"İki örnek aynı anda = iki motor aynı .vmem'e yazar = vmx çöker\n"
                L"(02.12 saha kanıtı: Internal checkpoint error + 0xc0000005).\n\n"
                L"Önce çalışan örneği kapatın.",
                L"ControlManager — tek örnek", MB_ICONERROR | MB_OK);
            return 1;
        }
    }

    InitializeCriticalSection(&g_logCs);
    InitializeCriticalSection(&g_apiLock);
    InitializeCriticalSection(&g_vmCs);
    InitializeCriticalSection(&g_evCs);      // v1.7: olay halkasi (OLAY PANELI)
    InitializeCriticalSection(&g_engineCs);   // v2.6: motor (vmxgate3.dll) serileştirme

    // kalici log dosyasi (exe'nin yaninda): her satir aninda flush — cokus olsa bile
    // "neden coktu" sorusunun cevabi dosyada kalir (GENEL LOG paneli = bunun aynasi)
    {
        wchar_t self[MAX_PATH];
        if (GetModuleFileNameW(NULL, self, MAX_PATH)) {
            wchar_t* sl = wcsrchr(self, L'\\');
            if (sl) *(sl + 1) = 0; else self[0] = 0;
            _snwprintf(g_logPath, MAX_PATH, L"%sControlManagerUI.log", self);
        }
        g_logFile = _wfopen(g_logPath, L"a");
        SYSTEMTIME tm; GetLocalTime(&tm);
        if (g_logFile) {
            fprintf(g_logFile, "\n=== ControlManagerUI oturumu %04u-%02u-%02u %02u:%02u — kalici log (cokus sonrasi icin) ===\n",
                    tm.wYear, tm.wMonth, tm.wDay, tm.wHour, tm.wMinute);
            fflush(g_logFile);
        }
    }
    SetUnhandledExceptionFilter(uiCrashFilter);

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
    vgScanThreads     = (PFN_vgScanThreads)GetProcAddress(h, "vgScanThreads");
    vgScanThreads2    = (PFN_vgScanThreads2)GetProcAddress(h, "vgScanThreads2");
    vgDumpHandles2    = (PFN_vgDumpHandles2)GetProcAddress(h, "vgDumpHandles2");
    vgEnumRegions     = (PFN_vgEnumRegions)GetProcAddress(h, "vgEnumRegions");
    if (!vgInit || !vgReadVirt || !vgScanProcs) {
        printf("[HATA] vmxgate3.dll eski (v6 API yok)\n"); return 1;
    }

    // CLI modu: eski komut satiri arayuzu (argümanlar runCmd'ye)
    if (cliMode || (argi < argc && wcscmp(argv[argi], L"serve") != 0)) {
        VGConfig cfg; ZeroMemory(&cfg, sizeof(cfg));
        cfg.structSize = sizeof(VGConfig);
        cfg.logLevel = 1;
        cfg.vmxPid = vmxPid;
        if (g_vmemPath[0]) { cfg.vmemMode = 1; cfg.vmemPath = g_vmemPath; }
        if (vgInit(&cfg) != 0) { printf("[HATA] baglanti yok\n"); return 1; }
        gfLoaded = stateLoad(&gf);
        int rc = (argi < argc) ? runCmd(argc, argv, argi) : 0;
        if (vgShutdown) vgShutdown();
        return rc;
    }
    // UI modu: (argüman verildiyse atla — yukarıda ele alındı)
    if (argi < argc) argi = argc;

    // v1.7: UI sunucu kipindeyiz — hijack onayı tarayıcıdaki confirm()
    // kutusunda verilir; hjRun konsoldan getchar() ile BEKLEMEZ (op thread'ini
    // sonsuza kadar asardi — 01.12 saha dersi)
    g_hjNeverAsk = true;

    // sunucu: canlı moda bağlan (çalışmıyorsa dosya modu denenir)
    VGConfig cfg; ZeroMemory(&cfg, sizeof(cfg));
    cfg.structSize = sizeof(VGConfig);
    cfg.logLevel = 1;
    cfg.vmxPid = vmxPid;
    int rcInit = vgInit(&cfg);
    if (rcInit != 0 && g_vmemPath[0]) {
        cfg.vmemMode = 1; cfg.vmemPath = g_vmemPath;
        rcInit = vgInit(&cfg);
        g_fileMode = rcInit == 0;
    }
    gfLoaded = stateLoad(&gf);

    uiCaptureStdout();
    uiLog("ControlManagerUI v2.9 basladi (vmxgate v6 uzerinde)");   // v2.2: hangi exe calisiyor log'dan gorunsun
    uiLog("kalici log: %ls — cokus olsa bile GENEL LOG buraya yansir, son satirlar dosyada kalir", g_logPath);
    uiLog("baglanti: %s", rcInit == 0 ? (g_fileMode ? "dosya modu (.vmem)" : "canli (vmware-vmx)") : "YOK — VM baslatinca tekrar dene (/api/mode?m=live)");

    CreateThread(NULL, 0, uiAcceptThread, NULL, 0, NULL);
    Sleep(400);
    wchar_t url[64];
    _snwprintf(url, 64, L"http://127.0.0.1:%u/", g_port);
    ShellExecuteW(NULL, L"open", url, NULL, NULL, SW_SHOWNORMAL);
    uiLog("tarayici acildi: %ls — (kapatmak icin Ctrl+C)", url);

    for (;;) Sleep(60000);
    return 0;
}
