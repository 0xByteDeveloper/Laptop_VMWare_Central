// ============================================================================
//  vmxgate — core/vg_eprocess.cpp
//  Adım 7b: konuk süreçlerinin keşfi — konuğa HİÇBİR şey kurmadan.
//
//  Yöntem (MemProcFS/Volatility pslist+psscan yaklaşımının mini hali):
//    a) Konuk fiziksel RAM'ini 'Proc' pool tag'i için tara
//       (_POOL_HEADER x64: tag başlık+0x04'te, başlık 0x10 bayt →
//        EPROCESS = tagAdres + 0x0C, tag ≡ 4 (mod 16))
//    b) Adayları çoklu ofset setiyle DOĞRULA (links yürüyüş tutarlılığı)
//    c) Kazanan set ile süreç listesini kur (pid = links-8 değişmezi)
//    d) System (PID 4) DTB'si ile pslist zincirini yürü — aktifleri işaretle
//
//  Ofset tabloları x64 içindir; otomatik kalibrasyon + --offs ile el yolu.
// ============================================================================
#include "vg_internal.hpp"
#include <string.h>
#include <stdio.h>

#define POOL_TAG_PROC   0x636F7250u          // 'Proc' (LE DWORD)
#define TAG_TO_EPROC    0x0Cu                // x64: POOL_HEADER 0x10 bayt, tag@+0x04
#define KPROC_DTB_OFF   0x28u                // KPROCESS+DirectoryTableBase (tüm x64)
#define MAX_WALK_STEPS  4096u

// DTB/CR3 denetimi — PCID'ye toleranslı:
// CR3'ün alt 12 biti PCID taşır (VMware konuklarında standart); bunlar
// reddedilemez. Taban sıfır olmamalı ve konuk RAM sınırı içinde kalmalı.
static bool validDtb(uint64_t dtb)
{
    uint64_t base = dtb & 0x000FFFFFFFFFF000ull;
    return base != 0 && base < g_vg.guestRamSize;
}

struct OffSet {
    const char* name;
    uint32_t links;      // EPROCESS + ActiveProcessLinks
    uint32_t nameOff;    // EPROCESS + ImageFileName
    uint32_t ppid;       // EPROCESS + InheritedFromUniqueProcessId
};

// Aday ofset setleri — kazanan, doğrulama skoruna göre otomatik seçilir.
// NOT: bazı sistemlerde pool tag'ler sıfırlanır/etiketsiz kalır; bu yüzden
// tarama TAG DEĞİL yapı imzasıyla yapılır (Type=3 + DTB + links).
static const OffSet g_offsetSets[] = {
    { "Win10 2004+/Win11 (links=0x448)", 0x448, 0x458, 0x540 },
    { "Win10 1903-1909 (links=0x2f0)",   0x2f0, 0x450, 0x3c0 },
    { "Win10 1703-1809 (links=0x2e8)",   0x2e8, 0x450, 0x3c0 },
    { "Win7 uyumluluk (links=0x188)",    0x188, 0x2e0, 0x338 },
};
static const uint32_t g_nameCandidates[] = { 0x450, 0x458, 0x2f8, 0x2e0, 0x2e8, 0x300, 0x460, 0x2c8 };
static const uint32_t g_ppidCandidates[] = { 0x3c0, 0x540, 0x398, 0x338, 0x3e0, 0x2e0, 0x3e8 };

static bool isCanonicalKernelVa(uint64_t va)
{
    return va >= 0xFFFF800000000000ull && va < 0xFFFFFFFFFFFFFFF0ull;
}

static bool readNameAt(uint64_t eprocPhys, uint32_t off, char out[VG_NAME_LEN])
{
    char buf[VG_NAME_LEN + 1];
    if (VgReadPhys(eprocPhys + off, buf, VG_NAME_LEN) != VG_OK) return false;
    buf[VG_NAME_LEN] = 0;
    size_t len = strnlen(buf, VG_NAME_LEN);
    if (len < 3) return false;                    // çok kısa
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)buf[i];
        if (c < 0x20 || c > 0x7E) return false;   // yazdırılabilir olmalı
    }
    memcpy(out, buf, VG_NAME_LEN);
    return true;
}

// ---------------------------------------------------------------------------
// RAM taraması — YAPI İMZASI ile EPROCESS adayları (tag'sız!)
//   EPROCESS+0x00 : DISPATCHER_HEADER — Type=0x03 (Process), Size=0x30..0x100
//   EPROCESS+0x28 : DirectoryTableBase — PML4 GPA (PCID düşük bitleri serbest,
//                   yalnız bit63 no-flush bayrağına izin verilir)
//   EPROCESS+links: ActiveProcessLinks — Flink/Blink kernel-canonical VA
// Bazı sistemlerde pool tag sıfırlanır; imza taraması buna bağlı değildir.
// ---------------------------------------------------------------------------
struct TagHit { uint64_t eprocPhys; uint64_t dtb; };

static bool dtbLooksReal(uint64_t dtb)
{
    if (dtb & 0x7FFF000000000000ull) return false;      // yalnız bit63'e izin
    uint64_t base = dtb & 0x000FFFFFFFFFF000ull;
    return base != 0 && base < g_vg.guestRamSize;
}

static int scanEprocessCandidates(TagHit** outHits)
{
    const uint32_t CHUNK = 1u << 20;              // 1 MB
    const uint32_t OVER = 0xA00;                  // links+isim alanı taşması
    uint8_t* buf = (uint8_t*)HeapAlloc(GetProcessHeap(), 0, CHUNK + OVER);
    if (!buf) return -1;

    size_t cap = 1024, cnt = 0;
    TagHit* hits = (TagHit*)HeapAlloc(GetProcessHeap(), 0, cap * sizeof(TagHit));
    if (!hits) { HeapFree(GetProcessHeap(), 0, buf); return -1; }

    VGINF("PROC", "Konuk RAM'i EPROCESS yapi imzasiyla taraniyor (Type3 + DTB)...");
    VGINF("PROC", "(pool tag'e guvenilmiyor — bazi sistemlerde tag sifirlaniyor)");

    for (uint32_t r = 0; r < g_vg.rangeCount; r++) {
        const VgGpaRange& rg = g_vg.ranges[r];
        uint64_t total = rg.gpaEnd - rg.gpaStart;
        uint64_t offset = 0;
        uint64_t reported = 0;

        while (offset < total) {
            uint64_t left = total - offset;
            uint32_t n = (uint32_t)(CHUNK < left ? CHUNK : left);
            uint32_t want = n + OVER;
            if (total - offset < want) want = (uint32_t)(total - offset);
            if (VgReadPhys(rg.gpaStart + offset, buf, want) != VG_OK) {
                offset += n;
                continue;
            }
            for (uint32_t p = 0; (uint32_t)p + 0x460 <= want; p += 16) {
                // DISPATCHER_HEADER: Type=3 (Process), Size makul aralıkta
                if (buf[p] != 0x03 || buf[p + 1] != 0x00) continue;
                uint32_t sz = buf[p + 2];
                if (sz < 0x30 || sz > 0x100) continue;
                // DTB: gerçek PML4 fiziksel adresi
                uint64_t dtb = *(uint64_t*)(buf + p + 0x28);
                if (!dtbLooksReal(dtb)) continue;
                if (cnt == cap) {
                    cap *= 2;
                    TagHit* nb = (TagHit*)HeapAlloc(GetProcessHeap(), 0, cap * sizeof(TagHit));
                    if (!nb) { HeapFree(GetProcessHeap(), 0, buf); *outHits = hits; return (int)cnt; }
                    memcpy(nb, hits, cnt * sizeof(TagHit));
                    HeapFree(GetProcessHeap(), 0, hits); hits = nb;
                }
                hits[cnt].eprocPhys = rg.gpaStart + offset + p;
                hits[cnt].dtb = dtb;
                cnt++;
            }
            offset += n;
            if ((offset >> 20) >= reported + 128) {
                reported = offset >> 20;
                VGDBG("PROC", "  tarama: %llu / %llu MB (yapi adayi: %zu)",
                      (unsigned long long)reported, (unsigned long long)(total >> 20), cnt);
            }
        }
    }
    HeapFree(GetProcessHeap(), 0, buf);
    *outHits = hits;
    VGINF("PROC", "Toplam %zu EPROCESS yapi adayi bulundu", cnt);
    return (int)cnt;
}

// ---------------------------------------------------------------------------
// Tek aday EPROCESS'i bir ofset setiyle doğrula:
//   links->Flink bir sonraki EPROCESS'i göstermeli (kendi DTB'si ile çevrilince
//   orada da geçerli bir EPROCESS başlığı olmalı). Yanlış seti elemede anahtar.
// ---------------------------------------------------------------------------
static int validateCandidate(const TagHit* hit, const OffSet* os)
{
    uint64_t eproc = hit->eprocPhys;
    uint64_t dtb = hit->dtb;

    uint64_t flink = 0, blink = 0;
    if (!VgReadPhys64(eproc + os->links, &flink)) return 0;
    if (!VgReadPhys64(eproc + os->links + 8, &blink)) return 0;
    if (!isCanonicalKernelVa(flink) || !isCanonicalKernelVa(blink)) return 0;
    if (flink == blink) return 0;                 // boş/kendi-kendine zincir değil

    // flink = sonraki EPROCESS + links → çevir, başlığı orada doğrula
    uint64_t nextEprocVa = flink - os->links;
    uint64_t nextEprocGpa = 0;
    if (!VgVirtToPhys(dtb, nextEprocVa, &nextEprocGpa, NULL)) return 0;

    uint8_t hdr[0x30];
    if (VgReadPhys(nextEprocGpa, hdr, 0x30) != VG_OK) return 0;
    if (hdr[0] != 0x03 || hdr[1] != 0x00) return 0;         // Type=Process
    if (hdr[2] < 0x30 || hdr[2] > 0x100) return 0;          // Size makul

    uint64_t nextDtb = 0;
    if (!VgReadPhys64(nextEprocGpa + KPROC_DTB_OFF, &nextDtb)) return 0;
    if (!validDtb(nextDtb)) return 0;

    return 1;
}

// ---------------------------------------------------------------------------
// Elle zorlanmış ofsetler (--offs): kalibrasyonu atla, doğrudan uygula
// ---------------------------------------------------------------------------
void VgForceOffsets(uint32_t links, uint32_t name, uint32_t ppid)
{
    g_vg.offsDtb   = KPROC_DTB_OFF;
    g_vg.offsLinks = links;
    g_vg.offsPid   = links - 8;
    g_vg.offsName  = name ? name : (links + 8);
    g_vg.offsPpid  = ppid;
    g_vg.offsetsCalibrated = true;
    g_vg.forcedOffsets = true;
    strncpy_s(g_vg.offsetSetName, sizeof(g_vg.offsetSetName), "elle zorlandi (--offs)", _TRUNCATE);
    VGINF("PROC", "Ofsetler elle zorlandi: links=0x%X pid=0x%X name=0x%X ppid=0x%X",
          g_vg.offsLinks, g_vg.offsPid, g_vg.offsName, g_vg.offsPpid);
}

// ---------------------------------------------------------------------------
// Kalibrasyon: hangi ofset seti en çok adayı doğruluyorsa o kazanır
// ---------------------------------------------------------------------------
int VgCalibrateOffsets(void)
{
    if (g_vg.offsetsCalibrated) return VG_OK;

    VGINF("PROC", "EPROCESS ofset kalibrasyonu (%zu aday set):", sizeof(g_offsetSets) / sizeof(g_offsetSets[0]));
    for (size_t i = 0; i < sizeof(g_offsetSets) / sizeof(g_offsetSets[0]); i++)
        VGINF("PROC", "  set %zu: %-42s links=0x%X name=0x%X ppid=0x%X", i,
              g_offsetSets[i].name, g_offsetSets[i].links, g_offsetSets[i].nameOff, g_offsetSets[i].ppid);

    TagHit* hits = NULL;
    int nHits = scanEprocessCandidates(&hits);
    if (nHits <= 0 || !hits) {
        if (hits) HeapFree(GetProcessHeap(), 0, hits);
        VGERR("PROC", "Hic EPROCESS yapi adayi bulunamadi — konuk Windows x64 mu calisiyor?");
        return g_vg.lastError = VG_ERR_NO_PROCESSES;
    }

    int bestScore = 0, bestIdx = -1;
    for (size_t s = 0; s < sizeof(g_offsetSets) / sizeof(g_offsetSets[0]); s++) {
        int score = 0;
        for (int i = 0; i < nHits; i++)
            score += validateCandidate(&hits[i], &g_offsetSets[s]);
        VGINF("PROC", "  set %zu dogrulama skoru: %d / %d aday", s, score, nHits);
        if (score > bestScore) { bestScore = score; bestIdx = (int)s; }
    }

    if (bestIdx < 0 || bestScore == 0) {
        HeapFree(GetProcessHeap(), 0, hits);
        VGERR("PROC", "HICBIR ofset seti dogrulama gecemedi!");
        VGERR("PROC", "Bilinen Win10 x64 ofsetleriyle mi denediniz? --offs ile elle zorlayin.");
        return g_vg.lastError = VG_ERR_NO_PROCESSES;
    }

    const OffSet* os = &g_offsetSets[bestIdx];
    g_vg.offsDtb   = KPROC_DTB_OFF;
    g_vg.offsLinks = os->links;
    g_vg.offsPid   = os->links - 8;      // değişmez: UniqueProcessId = Links-8
    g_vg.offsName  = os->nameOff;
    g_vg.offsPpid  = os->ppid;
    strncpy_s(g_vg.offsetSetName, sizeof(g_vg.offsetSetName), os->name, _TRUNCATE);
    g_vg.offsetsCalibrated = true;

    VGINF("PROC", "KAZANAN SET: %s (skor %d)", os->name, bestScore);
    VGINF("PROC", "  pid=0x%X links=0x%X name=0x%X ppid=0x%X dtb=0x%X",
          g_vg.offsPid, g_vg.offsLinks, g_vg.offsName, g_vg.offsPpid, g_vg.offsDtb);

    HeapFree(GetProcessHeap(), 0, hits);
    return VG_OK;
}

// ---------------------------------------------------------------------------
// Süreç listesi: psscan (fiziksel tarama) + pslist (zincir yürüyüşü)
// ---------------------------------------------------------------------------
// v1.5: pslist yuruyusunden toplanan (GPA -> EPROCESS VA) haritasi
static uint64_t g_mapGpa[2048];
static uint64_t g_mapVa[2048];
static uint32_t g_nMapVa = 0;

int VgScanProcesses(VgProcess* out, uint32_t max, uint32_t* actual)
{
    *actual = 0;
    g_nMapVa = 0;
    int rc = VgCalibrateOffsets();
    if (rc != VG_OK) return rc;

    TagHit* hits = NULL;
    int nHits = scanEprocessCandidates(&hits);
    if (nHits <= 0 || !hits) {
        if (hits) HeapFree(GetProcessHeap(), 0, hits);
        return g_vg.lastError = VG_ERR_NO_PROCESSES;
    }

    VgProcess list[VG_MAX_PROCESSES];
    uint32_t count = 0;

    // 1. geçiş: yapısal olarak geçerli adayları topla (dtb/links/pid)
    struct Cand { uint64_t eproc, dtb, flink; uint32_t pid; };
    static Cand cands[VG_MAX_PROCESSES];
    uint32_t nc = 0;

    for (int i = 0; i < nHits && nc < VG_MAX_PROCESSES; i++) {
        uint64_t eproc = hits[i].eprocPhys;
        uint64_t dtb = hits[i].dtb;

        uint64_t flink = 0, pidQ = 0;
        if (!VgReadPhys64(eproc + g_vg.offsLinks, &flink)) continue;
        if (!isCanonicalKernelVa(flink)) continue;
        if (!VgReadPhys64(eproc + g_vg.offsPid, &pidQ)) continue;
        if (pidQ == 0 || pidQ > 0x7FFFFFFFull) continue;   // makul PID aralığı

        bool dup = false;
        for (uint32_t d = 0; d < nc; d++)
            if (cands[d].eproc == eproc) { dup = true; break; }
        if (dup) continue;

        cands[nc].eproc = eproc;
        cands[nc].dtb = dtb;
        cands[nc].flink = flink;
        cands[nc].pid = (uint32_t)pidQ;
        nc++;
    }
    HeapFree(GetProcessHeap(), 0, hits);

    if (nc == 0) {
        VGERR("PROC", "Dogrulanan EPROCESS kalmadi (yapi adaylari alanlarla tutarsiz).");
        return g_vg.lastError = VG_ERR_NO_PROCESSES;
    }

    // 2. geçiş: isim ofseti oylaması — hangi ofset en çok geçerli isim veriyor?
    uint32_t bestNameOff = g_vg.offsName, bestNameVotes = 0;
    for (size_t c = 0; c < sizeof(g_nameCandidates) / sizeof(g_nameCandidates[0]); c++) {
        uint32_t votes = 0;
        for (uint32_t i = 0; i < nc; i++) {
            char tmp[VG_NAME_LEN];
            if (readNameAt(cands[i].eproc, g_nameCandidates[c], tmp)) votes++;
        }
        VGDBG("PROC", "  isim ofseti 0x%X -> %u/%u gecerli isim",
              g_nameCandidates[c], votes, nc);
        if (votes > bestNameVotes) { bestNameVotes = votes; bestNameOff = g_nameCandidates[c]; }
    }
    if (bestNameVotes == 0) {
        VGERR("PROC", "Hicbir isim ofseti gecerli isim vermedi — konuk Windows x64 mu?");
        return g_vg.lastError = VG_ERR_NO_PROCESSES;
    }
    g_vg.offsName = bestNameOff;
    VGINF("PROC", "Isim ofseti kalibrasyonu: 0x%X (%u/%u surecte gecerli isim)",
          bestNameOff, bestNameVotes, nc);

    // 3. geçiş: ppid ofseti oylaması — hangi ofset bilinen PID'lere işaret ediyor?
    // NOT: 0 saymak yanlış ofseti ödüllendirir (herhangi bir sıfır alan kazanır);
    // yalnız 4 (System) ve BİLİNEN PID eşleşmeleri oy sayılır.
    uint32_t bestPpidVotes = 0;
    for (size_t c = 0; c < sizeof(g_ppidCandidates) / sizeof(g_ppidCandidates[0]); c++) {
        uint32_t votes = 0;
        for (uint32_t i = 0; i < nc; i++) {
            uint64_t pp = 0;
            if (!VgReadPhys64(cands[i].eproc + g_ppidCandidates[c], &pp)) continue;
            if (pp == 4) { votes++; continue; }
            if (pp == 0 || pp > 0x7FFFFFFFull) continue;
            for (uint32_t j = 0; j < nc; j++)
                if ((uint64_t)cands[j].pid == pp) { votes++; break; }
        }
        VGDBG("PROC", "  ppid ofseti 0x%X -> %u/%u makul deger", g_ppidCandidates[c], votes, nc);
        if (votes > bestPpidVotes) {
            bestPpidVotes = votes;
            g_vg.offsPpid = g_ppidCandidates[c];
        }
    }
    VGINF("PROC", "ppid ofseti: 0x%X (%u/%u makul deger)", g_vg.offsPpid, bestPpidVotes, nc);

    // 4. geçiş: süreç listesini kur
    for (uint32_t i = 0; i < nc && count < VG_MAX_PROCESSES; i++) {
        VgProcess p;
        ZeroMemory(&p, sizeof(p));
        p.eprocessPhys = cands[i].eproc;
        p.dtb = cands[i].dtb;
        p.linksVa = cands[i].flink;
        p.pid = (int32_t)cands[i].pid;
        p.ppid = -1;
        p.active = 0;

        if (!readNameAt(cands[i].eproc, g_vg.offsName, p.name)) continue;

        uint64_t ppidQ = 0;
        if (VgReadPhys64(cands[i].eproc + g_vg.offsPpid, &ppidQ) && ppidQ <= 0x7FFFFFFFull)
            p.ppid = (int32_t)ppidQ;

        list[count++] = p;
    }

    if (count == 0) {
        VGERR("PROC", "Isim okunamadi — liste kurulamadi.");
        return g_vg.lastError = VG_ERR_NO_PROCESSES;
    }

    // ---- System (PID 4) → kernel DTB + pslist zincir yürüyüşü -------------
    uint32_t sysIdx = UINT32_MAX;
    for (uint32_t i = 0; i < count; i++)
        if (list[i].pid == 4) { sysIdx = i; break; }

    if (sysIdx != UINT32_MAX) {
        g_vg.systemDtb = list[sysIdx].dtb;
        VGINF("PROC", "System (PID 4) EPROCESS @GPA 0x%llX, kernel DTB=0x%llX",
              list[sysIdx].eprocessPhys, g_vg.systemDtb);
        VGINF("PROC", "pslist zinciri yurunuyor (ActiveProcessLinks)...");

        // v1.5 KOK-NEDEN DUZELTMESI:
        //   oncesinde p.linksVa alanina surecin KENDI links alanindan okunan
        //   deger (yani FLINK = bir SONRAKI surecin links VA'si) yaziliyordu.
        //   "linksVa - offsLinks" bu yuzden BIR SONRAKI surecin EPROCESS VA'si
        //   uretiyordu — thread/handle/kernel capalari hep bir kayiydi.
        //   Cozum: yuruyus sirasinda (eprocGpa -> eprocVa) haritasi topla,
        //   sonra her surece KENDI links VA'sini ata.
        static uint64_t mapGpa[MAX_WALK_STEPS > 2048 ? 2048 : MAX_WALK_STEPS];
        static uint64_t mapVa[MAX_WALK_STEPS > 2048 ? 2048 : MAX_WALK_STEPS];
        uint32_t nMap = 0;

        uint64_t curLinks = list[sysIdx].linksVa;   // System'in flink'i
        for (uint32_t step = 0; step < MAX_WALK_STEPS; step++) {
            uint64_t eprocVa = curLinks - g_vg.offsLinks;
            uint64_t eprocGpa = 0;
            if (!VgVirtToPhys(g_vg.systemDtb, eprocVa, &eprocGpa, NULL)) {
                VGWRN("PROC", "pslist: VA 0x%llX cevrilemedi, zincir kesildi", eprocVa);
                break;
            }
            for (uint32_t i = 0; i < count; i++)
                if (list[i].eprocessPhys == eprocGpa) list[i].active = 1;

            if (nMap < 2048) { mapGpa[nMap] = eprocGpa; mapVa[nMap] = eprocVa; nMap++; }
            if (g_nMapVa < 2048) { g_mapGpa[g_nMapVa] = eprocGpa; g_mapVa[g_nMapVa] = eprocVa; g_nMapVa++; }

            uint64_t next = 0;
            if (!VgReadPhys64(eprocGpa + g_vg.offsLinks, &next)) break;
            if (next == list[sysIdx].linksVa) break;        // zincir kapandi
            curLinks = next;
        }
        uint32_t act = 0;
        for (uint32_t i = 0; i < count; i++) act += (list[i].active ? 1 : 0);
        VGINF("PROC", "pslist: %u aktif surec isaretlendi (psscan toplam: %u)", act, count);
        (void)nMap;   // harita asagida, birlestirmeden SONRA uygulanir
    } else {
        VGWRN("PROC", "System (PID 4) bulunamadi — pslist yuruyusu atlandi");
    }

    // ---- v1.5: her surece KENDI EPROCESS VA'sindan linksVa ata ----------
    // (mapGpa/mapVa yuruyus tarafindan dolduruldu; burada dosya kapsaminda)
    {
        for (uint32_t i = 0; i < count; i++) {
            bool hit = false;
            for (uint32_t m = 0; m < g_nMapVa; m++) {
                if (g_mapGpa[m] == list[i].eprocessPhys) {
                    list[i].linksVa = g_mapVa[m] + g_vg.offsLinks;   // KENDI links VA'si
                    hit = true;
                    break;
                }
            }
            if (!hit) list[i].linksVa = 0;   // zincirde yok (psscan-only) -> VA bilinmiyor
        }
    }

    // ---- aynı PID'li kopyaları birleştir (pslist-aktif olan tercih edilir) --
    // psscan, sonlanmış süreçlerin eski EPROCESS kopyalarını da bulur; aynı
    // PID birden çok satır olmasın: aktif kopya kazanır, yoksa ilk kopya.
    {
        uint32_t w = 0;
        for (uint32_t i = 0; i < count; i++) {
            bool better = false;
            uint32_t dupIdx = UINT32_MAX;
            for (uint32_t j = 0; j < w; j++) {
                if (list[j].pid == list[i].pid) { dupIdx = j; break; }
            }
            if (dupIdx == UINT32_MAX) {
                list[w++] = list[i];                  // yeni PID
                continue;
            }
            // kopya: yerinde kalan aktifse dokunma; gelen aktifse onunla değiştir
            if (list[dupIdx].active) continue;
            if (list[i].active) { list[dupIdx] = list[i]; continue; }
            // ikisi de pasif: DTB'si geçerli olanı tut
            if (validDtb(list[i].dtb) && !validDtb(list[dupIdx].dtb))
                list[dupIdx] = list[i];
        }
        if (w < count)
            VGINF("PROC", "ayni PID'li eski kopyalar birlestirildi: %u -> %u surec", count, w);
        count = w;
    }

    uint32_t n = count < max ? count : max;
    memcpy(out, list, n * sizeof(VgProcess));
    *actual = n;
    g_vg.processCount = count;
    if (count > max)
        VGWRN("PROC", "Tampon kucuk: %u / %u surec donduruldu", n, count);
    return VG_OK;
}

// ---------------------------------------------------------------------------
// DİAGNOSTİK — canlı veriden geometri/ofset tespiti (kör tahmin yerine):
//   Faz 1: PML4 sayımı (kendi-kendine işaret eden sayfa = DTB adayı)
//   Faz 2: 'KDBG' imza taraması (KdDebuggerDataBlock)
//   Faz 3: 'Proc' tag geometri oylaması (delta × links çapraz tablo)
// ---------------------------------------------------------------------------
int VgDiagnose(void)
{
    if (!g_vg.initialized) return g_vg.lastError = VG_ERR_NOT_INIT;

    const uint32_t CHUNK = 1u << 20;
    uint8_t* buf = (uint8_t*)HeapAlloc(GetProcessHeap(), 0, CHUNK + 0x1000);
    if (!buf) return g_vg.lastError = VG_ERR_NO_PROCESSES;

    // ---------------- Faz 1: PML4 sayımı ----------------
    VGINF("DIAG", "FAZ 1: PML4 sayimi (self-reference'li 4KB sayfalar = DTB adaylari)...");
    struct Pml4Info { uint64_t pa; uint32_t selfIdx; uint32_t kern; uint32_t user; };
    Pml4Info best[8] = {};
    uint32_t pml4Total = 0;

    for (uint32_t r = 0; r < g_vg.rangeCount; r++) {
        const VgGpaRange& rg = g_vg.ranges[r];
        uint64_t total = rg.gpaEnd - rg.gpaStart;
        for (uint64_t off = 0; off < total; off += CHUNK) {
            uint64_t left = total - off;
            uint32_t n = (uint32_t)(CHUNK < left ? CHUNK : left);
            if (VgReadPhys(rg.gpaStart + off, buf, n) != VG_OK) continue;
            for (uint64_t po = 0; po + 0x1000 <= n; po += 0x1000) {
                const uint64_t* q = (const uint64_t*)(buf + po);
                uint64_t pagePa = rg.gpaStart + off + po;
                uint32_t kern = 0, user = 0;
                for (uint32_t i = 0; i < 512; i++) {
                    if (q[i] & 1) { if (i >= 256) kern++; else user++; }
                }
                if (kern < 4) continue;                   // kernel yarısında en az birkaç girdi
                for (uint32_t i = 0; i < 512; i++) {
                    if ((q[i] & 0x1ull) && (q[i] & 0x000FFFFFFFFFF000ull) == pagePa) {
                        pml4Total++;
                        // en dolu 8'lik listeye sok
                        Pml4Info pi = { pagePa, i, kern, user };
                        for (uint32_t s = 0; s < 8; s++) {
                            if (best[s].kern == 0 || pi.kern > best[s].kern) {
                                for (uint32_t m = 7; m > s; m--) best[m] = best[m-1];
                                best[s] = pi; break;
                            }
                        }
                        break;
                    }
                }
            }
        }
    }
    VGINF("DIAG", "FAZ 1 sonuc: %u PML4 sayfasi bulundu. En dolu adaylar:", pml4Total);
    for (uint32_t s = 0; s < 8 && best[s].kern; s++)
        VGINF("DIAG", "  PML4 GPA=0x%llX selfIdx=%u kernelEntries=%u userEntries=%u",
              best[s].pa, best[s].selfIdx, best[s].kern, best[s].user);

    // ---------------- Faz 2: KDBG taraması ----------------
    VGINF("DIAG", "FAZ 2: 'KDBG' (KdDebuggerDataBlock) imza taramasi...");
    uint32_t kdbgFound = 0;
    for (uint32_t r = 0; r < g_vg.rangeCount && kdbgFound < 3; r++) {
        const VgGpaRange& rg = g_vg.ranges[r];
        uint64_t total = rg.gpaEnd - rg.gpaStart;
        for (uint64_t off = 0; off < total && kdbgFound < 3; off += CHUNK) {
            uint64_t left = total - off;
            uint32_t n = (uint32_t)(CHUNK < left ? CHUNK : left);
            uint32_t want = n + 0x18;                     // liste başı için bindirme
            if (VgReadPhys(rg.gpaStart + off, buf, want) != VG_OK) continue;
            for (uint64_t p = 8 - ((rg.gpaStart + off) & 7); p + 4 <= n; p += 8) {
                if (*(uint32_t*)(buf + p) != 0x4742444Bu) continue;   // 'KDBG'
                uint64_t hitPa = rg.gpaStart + off + p;
                if (p < 0x10) continue;
                uint64_t flink = *(uint64_t*)(buf + p - 0x10);
                uint64_t blink = *(uint64_t*)(buf + p - 0x08);
                // self-loop filtresi gevşek: ikisi de kernel-canonical olsun
                if (!isCanonicalKernelVa(flink) || !isCanonicalKernelVa(blink)) continue;
                kdbgFound++;
                VGINF("DIAG", "  KDBG adayi @GPA 0x%llX (List self-loop VA=0x%llX):",
                      hitPa, flink);
                // 0x60 baytlık döküm — alanları elle inceleyeceğiz
                uint8_t dmp[0x60];
                if (VgReadPhys(hitPa - 0x10, dmp, sizeof dmp) == VG_OK) {
                    for (uint32_t row = 0; row < sizeof dmp; row += 16) {
                        char line[160]; size_t w = 0;
                        w += snprintf(line + w, sizeof line - w, "    +%03x:", row);
                        for (uint32_t b = 0; b < 16; b++)
                            w += snprintf(line + w, sizeof line - w, " %02X", dmp[row + b]);
                        VGINF("DIAG", "%s", line);
                    }
                }
                // KernBase denemesi: KDBG+0x20'deki VA'yı PML4'lerle çevir
                uint64_t kernBase = 0;
                if (VgReadPhys64(hitPa + 0x10, &kernBase) && isCanonicalKernelVa(kernBase)) {
                    for (uint32_t s = 0; s < 8 && best[s].kern; s++) {
                        uint64_t g = 0;
                        if (VgVirtToPhys(best[s].pa, kernBase, &g, NULL)) {
                            uint16_t mz = 0;
                            VgReadPhys(g, &mz, 2);
                            VGINF("DIAG", "    KernBase? 0x%llX -> GPA 0x%llX (PML4 0x%llX) ilk2='%c%c'",
                                  kernBase, g, best[s].pa,
                                  (char)(mz & 0xFF), (char)(mz >> 8));
                            break;
                        }
                    }
                }
            }
        }
    }
    if (!kdbgFound) VGWRN("DIAG", "FAZ 2: KDBG bulunamadi (self-loop filtresi sıkı olabilir)");

    // ---------------- Faz 3: 'Proc' geometri keşfi ----------------
    // Win10 object ayırması: [POOL_HEADER]['Proc'][OBJECT_HEADER?][EPROCESS]
    // OBJECT_HEADER değişken boyda → sabit delta YOK, KEŞFEDILIR:
    // her tag için 0x08..0x208 penceresinde Type==3 + geçerli DTB ara.
    VGINF("DIAG", "FAZ 3: 'Proc' geometri KEŞFI (Type3+DTB pencere taramasi)...");
    uint32_t deltaHist[0x50] = {0};          // ofset 0x08..0x208 (8'er adım)
    uint32_t linksHist[0x180] = {0};         // links ofset 0x100..0xBF8 (8'er adım)
    uint32_t dumped = 0;
    uint32_t tagged = 0, orientP = 0, orientC = 0;

    for (uint32_t r = 0; r < g_vg.rangeCount; r++) {
        const VgGpaRange& rg = g_vg.ranges[r];
        uint64_t total = rg.gpaEnd - rg.gpaStart;
        for (uint64_t off = 0; off < total; off += CHUNK) {
            uint64_t left = total - off;
            uint32_t n = (uint32_t)(CHUNK < left ? CHUNK : left);
            uint32_t want = n + 0xA00;
            if (want > CHUNK + 0x1000) want = CHUNK + 0x1000;
            if (total - off < want) want = (uint32_t)(total - off);
            if (VgReadPhys(rg.gpaStart + off, buf, want) != VG_OK) continue;
            for (uint32_t p = 0; p + 4 <= n; p += 4) {
                uint32_t tv = *(uint32_t*)(buf + p);
                bool isP = (tv == 0x636F7250u);          // "Proc"
                bool isC = (tv == 0x50726F63u);          // "corP"
                if (!isP && !isC) continue;
                tagged++;
                if (isP) orientP++; else orientC++;
                uint64_t tagPa = rg.gpaStart + off + p;
                if (p + 0xA00 > want) continue;
                for (uint32_t o = 0x08; o <= 0x208; o += 8) {
                    uint64_t e = tagPa + o;
                    uint8_t hdr[0x30];
                    if (VgReadPhys(e, hdr, 0x30) != VG_OK) continue;
                    if (hdr[0] != 0x03 || hdr[2] < 0x30 || hdr[2] > 0x100) continue;
                    uint64_t dtb = 0;
                    if (!VgReadPhys64(e + 0x28, &dtb)) continue;
                    if (!validDtb(dtb)) continue;
                    deltaHist[(o - 0x08) >> 3]++;
                    // links histogramı
                    for (uint32_t lo = 0x100; lo <= 0xBF8; lo += 8) {
                        uint64_t f = 0, b = 0;
                        if (!VgReadPhys64(e + lo, &f)) continue;
                        if (!VgReadPhys64(e + lo + 8, &b)) continue;
                        if (!isCanonicalKernelVa(f) || !isCanonicalKernelVa(b)) continue;
                        if (f == b) continue;
                        linksHist[(lo - 0x100) >> 3]++;
                    }
                    // aday dökümü (ilk 3)
                    if (dumped < 3) {
                        dumped++;
                        VGINF("DIAG", "  ADAY: tag@0x%llX yon=%S eproc=tag+0x%X dtb=0x%llX",
                              tagPa, isP ? L"Proc" : L"corP", o, dtb);
                        uint8_t row[16];
                        for (uint32_t ro = 0; ro < 0x480; ro += 16) {
                            if (VgReadPhys(e + ro, row, 16) != VG_OK) break;
                            char line[160]; size_t w = 0;
                            w += snprintf(line + w, sizeof line - w, "    +%03x:", ro);
                            for (uint32_t b2 = 0; b2 < 16; b2++)
                                w += snprintf(line + w, sizeof line - w, " %02X", row[b2]);
                            VGINF("DIAG", "%s", line);
                        }
                    }
                }
            }
        }
    }
    VGINF("DIAG", "FAZ 3: toplam tag=%u (Proc:%u corP:%u), Type3+DTB'li aday=%u",
          tagged, orientP, orientC, dumped);
    for (uint32_t k = 0; k < 0x50; k++)
        if (deltaHist[k])
            VGINF("DIAG", "  EPROCESS delta tag+0x%X: %u aday", 0x08 + k * 8, deltaHist[k]);
    for (uint32_t k = 0; k < 0x180; k++)
        if (linksHist[k] >= 2)
            VGINF("DIAG", "  links ofseti +0x%X: %u aday", 0x100 + k * 8, linksHist[k]);

    // ---------------- Faz 4: canlılık testi (KUSER_SHARED_DATA) ----------------
    // KUSER_SHARED_DATA her süreçte SABİT VA'da: kullanıcı 0x7FFE0000.
    // TickCountQuad (~+0x330) sürekli artar → iki okuma arasında değişirse
    // okuduğumuz RAM CANLIdır (yoksa: .vmem görüntüsü bayat/eskidir).
    if (best[0].kern) {
        VGINF("DIAG", "FAZ 4: canlilik testi (SharedUserData @VA 0x7FFE0000, TickCountQuad)...");
        for (uint32_t s = 0; s < 3 && best[s].kern; s++) {
            uint64_t gpa = 0;
            if (!VgVirtToPhys(best[s].pa, 0x7FFE0000ull, &gpa, NULL)) {
                VGINF("DIAG", "  PML4 0x%llX: 0x7FFE0000 cevrilemedi", best[s].pa);
                continue;
            }
            uint64_t t1 = 0, t2 = 0;
            VgReadPhys64(gpa + 0x330, &t1);
            Sleep(1500);
            VgReadPhys64(gpa + 0x330, &t2);
            VGINF("DIAG", "  PML4 0x%llX: SharedUserData GPA=0x%llX tick1=%llu tick2=%llu %s",
                  best[s].pa, gpa, t1, t2,
                  (t2 > t1 && t2 - t1 < 100000ull) ? "-> CANLI (artiyor)" :
                  (t2 == t1 ? "-> DURUYOR (bayat goruntu?)" : "-> anlamsiz"));
        }
    }
    // ---------------- Faz 5: DTB geri-araması (kesin EPROCESS bulma) ----------------
    // EPROCESS+0x28 (DirectoryTableBase) = süreç kendi PML4 GPA'sını içerir.
    // Bilinen PML4 adresini RAM'de qword olarak ara → EPROCESS konumunu BUL.
    if (best[0].kern) {
        VGINF("DIAG", "FAZ 5: DTB geri-aramasi (PML4 GPA'sini iceren qwordlar)...");
        for (uint32_t s = 0; s < 1 && best[s].kern; s++) {
            uint32_t found = 0;
            for (uint32_t r = 0; r < g_vg.rangeCount && found < 6; r++) {
                const VgGpaRange& rg = g_vg.ranges[r];
                uint64_t total = rg.gpaEnd - rg.gpaStart;
                for (uint64_t off = 0; off < total && found < 6; off += CHUNK) {
                    uint64_t left = total - off;
                    uint32_t n = (uint32_t)(CHUNK < left ? CHUNK : left);
                    if (VgReadPhys(rg.gpaStart + off, buf, n) != VG_OK) continue;
                    for (uint64_t p = 0; p + 8 <= n; p += 8) {
                        uint64_t q = *(uint64_t*)(buf + p);
                        if ((q & 0x000FFFFFFFFFF000ull) != best[s].pa) continue;
                        uint64_t hitGpa = rg.gpaStart + off + p;
                        found++;
                        VGINF("DIAG", "  BULUNDU: qword@0x%llX = 0x%llX (PML4 0x%llX + 0x%llX)",
                              hitGpa, q, best[s].pa, q & 0xFFFull);
                        // EPROCESS muhtemelen hit-0x28: cevresini dök
                        uint64_t dumpBase = hitGpa >= 0x100 ? hitGpa - 0x100 : hitGpa;
                        uint8_t row[16];
                        for (uint32_t ro = 0; ro < 0x600; ro += 16) {
                            if (VgReadPhys(dumpBase + ro, row, 16) != VG_OK) break;
                            char line[160]; size_t w = 0;
                            w += snprintf(line + w, sizeof line - w, "    q%llx-%03x:",
                                          (unsigned long long)(hitGpa - dumpBase), ro);
                            for (uint32_t b2 = 0; b2 < 16; b2++)
                                w += snprintf(line + w, sizeof line - w, " %02X", row[b2]);
                            VGINF("DIAG", "%s", line);
                        }
                    }
                }
            }
            if (!found) VGINF("DIAG", "  PML4 0x%llX icin geri-arama sonuc yok", best[s].pa);
        }
    }
    HeapFree(GetProcessHeap(), 0, buf);
    VGINF("DIAG", "DIAG tamam.");
    return VG_OK;
}

// ---------------------------------------------------------------------------
// DENEYSEL: handle tablosu dökümü
//   ObjectTable ofsetini otomatik bul: links sonrası kernel-canonical işaretçi
//   arar, TableCode'un (alt 2 bit = seviye) sayfa çevirisi tutarlıysa kabul
//   eder. Win10 girdi kodlaması: nesne = 0xFFFF000000000000 | (Q0 >> 16).
// ---------------------------------------------------------------------------
int VgDumpHandles(uint64_t eprocessPhys, uint64_t systemDtb,
                  VgHandleEntry* entries, uint32_t max, uint32_t* actual)
{
    *actual = 0;
    if (!systemDtb) { VGERR("HANDLE", "System DTB bilinmiyor (once surec taramasi gerek)"); return g_vg.lastError = VG_ERR_NOT_INIT; }

    VGINF("HANDLE", "ObjectTable otomatik tespiti (DENEYSEL) @EPROCESS GPA 0x%llX", eprocessPhys);
    uint64_t tableCode = 0, objTableOff = 0;
    bool found = false;

    for (uint32_t off = g_vg.offsLinks; off < g_vg.offsLinks + 0x400; off += 8) {
        uint64_t p = 0;
        if (!VgReadPhys64(eprocessPhys + off, &p)) continue;
        if (!isCanonicalKernelVa(p)) continue;

        uint64_t g = 0;
        if (!VgVirtToPhys(systemDtb, p, &g, NULL)) continue;

        // HANDLE_TABLE başında TableCode benzeri qword ara
        for (uint32_t tco = 0; tco <= 0x20; tco += 8) {
            uint64_t tc = 0;
            if (!VgReadPhys64(g + tco, &tc)) continue;
            uint32_t level = (uint32_t)(tc & 3);
            if (level > 2) continue;
            uint64_t baseVa = tc & ~7ull;
            if (!isCanonicalKernelVa(baseVa)) continue;
            uint64_t baseGpa = 0;
            if (!VgVirtToPhys(systemDtb, baseVa, &baseGpa, NULL)) continue;

            // ilk girdi kutlansa da decode edilebilir mi?
            uint64_t q0 = 0;
            if (!VgReadPhys64(baseGpa, &q0)) continue;
            if (q0 == 0) continue;
            uint64_t obj = 0xFFFF000000000000ull | (q0 >> 16);
            if (!isCanonicalKernelVa(obj)) continue;

            tableCode = tc; objTableOff = off;
            found = true;
            VGDBG("HANDLE", "  aday: EPROCESS+0x%X -> tablo GPA 0x%llX, TableCode=0x%llX (seviye %u)",
                  off, g, tc, level);
            break;
        }
        if (found) break;
    }

    if (!found) {
        VGERR("HANDLE", "ObjectTable bulunamadi (ofsetler bu build ile uyusmayabilir)");
        return g_vg.lastError = VG_ERR_NOT_FOUND;
    }

    VGINF("HANDLE", "ObjectTable @EPROCESS+0x%llu, TableCode=0x%llX, seviye=%u",
          (unsigned long long)objTableOff, tableCode, (uint32_t)(tableCode & 3));

    uint32_t level = (uint32_t)(tableCode & 3);
    uint64_t baseVa = tableCode & ~3ull;

    VGINF("HANDLE", "Tablo tabani VA=0x%llX — girdiler kernel DTB ile cevrilerek okunacak", baseVa);

    uint32_t count = 0;
    uint32_t maxSlots = 0x40000;                    // ~256K handle üst sınır

    // Yardımcı: konuk kernel VA'dan qword oku (sayfa sınırlarını doğru işler)
    #define RDV64(va, out) (VgReadVirt(systemDtb, (va), (out), 8) == VG_OK)

    for (uint32_t slot = 0; slot < maxSlots && count < max; slot++) {
        uint64_t entryVa = 0;

        if (level == 0) {
            entryVa = baseVa + (uint64_t)slot * 0x10;
        } else if (level == 1) {
            uint64_t subVa = 0;
            if (!RDV64(baseVa + (uint64_t)(slot >> 9) * 8, &subVa)) continue;
            if (!isCanonicalKernelVa(subVa)) continue;
            entryVa = (subVa & ~7ull) + (uint64_t)(slot & 0x1FF) * 0x10;
        } else {
            uint64_t l1Va = 0, l2Va = 0;
            if (!RDV64(baseVa + (uint64_t)(slot >> 18) * 8, &l1Va)) continue;
            if (!isCanonicalKernelVa(l1Va)) continue;
            if (!RDV64((l1Va & ~7ull) + (uint64_t)((slot >> 9) & 0x1FF) * 8, &l2Va)) continue;
            if (!isCanonicalKernelVa(l2Va)) continue;
            entryVa = (l2Va & ~7ull) + (uint64_t)(slot & 0x1FF) * 0x10;
        }

        uint64_t q0 = 0, q1 = 0;
        if (!RDV64(entryVa, &q0)) continue;          // sayfa ekli değil → boş
        if (!RDV64(entryVa + 8, &q1)) q1 = 0;

        if (q0 == 0 && q1 == 0) continue;           // boş slot

        VgHandleEntry e;
        e.handleValue = (uint64_t)slot * 4;         // handle = slot*4 (alt 2 bit bayrak)
        e.rawEntryQ0 = q0;
        e.rawEntryQ1 = q1;
        e.objectPtr  = 0xFFFF000000000000ull | (q0 >> 16);
        e.grantedAccess = (uint32_t)(q1 & 0x1FFFFFFFull);
        e.typeIndex     = (uint32_t)((q1 >> 58) & 0x3Full);

        // nesne işaretçisi makul görünmüyorsa atla
        if (!isCanonicalKernelVa(e.objectPtr)) continue;

        entries[count++] = e;
    }

    #undef RDV64
    *actual = count;
    VGINF("HANDLE", "%u gecerli handle girdisi cozumlendi (DENEYSEL)", count);
    return VG_OK;
}
