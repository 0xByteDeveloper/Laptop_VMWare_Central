// ============================================================================
//  vmxgate — core/vg_handles.cpp   (v1.5)
//  Handle tablosu çözücü v2 — "kodlamayı RAM'den öğrenerek" çözümleme.
//
//  Neden v2? Win8+ x64'te _HANDLE_TABLE_ENTRY 16 bayttır ve nesne işaretçisi
//  SIKIŞTIRILMIŞ/SHIFTED olarak saklanır; derlemeye göre değişen kodlama
//  formülleri vardır (Volatility bunu PDB sembolleriyle çözer). Biz PDB
//  olmadan, CANLI ÇAPA ile çözüyoruz:
//
//    ÇAPA: süreç listesi bize tüm gerçek EPROCESS VA'larını verir.
//    Bazı handle'lar (csrss/explorer/svchost...) süreç NESNELERİNE açıktır.
//    Hangi çözüm formülü ham girdiyi BİLİNEN bir EPROCESS VA'sına
//    dönüştürüyorsa, doğru formül odur. (Yanlış formülün 2^48 aday
//    arasında bilinen 75 adrese denk gelme şansı ~0.)
//
//  Ayrıca v2, v1'deki tablo indeksleme hatasını düzeltir: 16 baytlık
//  girdilerde sayfa başına 256 slot vardır (v1, 8 baytlık girdi varsayıp
//  512 kullanıyordu → level-1+ tablolarda yanlış hücreler okunuyordu).
//
//  OBJECT_HEADER tip çözümü de aynı üslupla:
//    - EPROCESS nesnelerinin gerçek tip indeksi sabittir → (hdrSize,
//      tiOff, cookie) kombinasyonu, tüm EPROCESS çapalarında TUTARLI
//      indeks üretmelidir; cookie, ObTypeIndexTable[?] == PsProcessType
//      eşitliğiyle kesinleşir (kernel keşfi yapılmışsa).
// ============================================================================
#include "vg_internal.hpp"
#include <string.h>
#include <stdio.h>

// ---------------------------------------------------------------------------
// yardımcılar
// ---------------------------------------------------------------------------
static bool hkKernPtr(uint64_t v)
{ return v >= 0xFFFF800000000000ull && v < 0xFFFFFFFFFFFFFFF0ull; }

struct RawEnt { uint32_t slot; uint64_t q0, q1; };

// ---------------------------------------------------------------------------
// ObjectTable bul: EPROCESS+links..+0x400 içindeki kernel işaretçisi,
// hedefinde geçerli bir TableCode taşıyan yapı (v1 yöntemi, güçlendirilmiş)
// v1.6: (a) bulunan ofset KALİTİLİR (sonraki aramalar tek ofsette anında),
//       (b) boş handle tablolarında ilk slot 0 olabilir → ilk 4 qword'dan
//           herhangi biri doluysa tablo geçerli sayılır (önce yalnız q0'ı
//           istiyordu — küçük süreçlerde bu yüzden "bulunamadi" diyordu).
// ---------------------------------------------------------------------------
static uint32_t g_offObjectTable = 0;   // bir kez bulununca kalır (kalibrasyon)

static bool findObjectTableScan(uint64_t eprocPhys, uint32_t fromOff, uint32_t toOff,
                                uint64_t* tableVaOut, uint64_t* tableCodeOut,
                                uint64_t sysDtb, uint32_t* offOut)
{
    for (uint32_t off = fromOff; off < toOff; off += 8) {
        uint64_t p = 0;
        if (!VgReadPhys64(eprocPhys + off, &p)) continue;
        if (!hkKernPtr(p)) continue;

        uint64_t g = 0;
        if (!VgVirtToPhys(sysDtb, p, &g, NULL)) continue;

        // HANDLE_TABLE başında TableCode benzeri qword ara
        for (uint32_t tco = 0; tco <= 0x40; tco += 8) {
            uint64_t tc = 0;
            if (!VgReadPhys64(g + tco, &tc)) continue;
            uint32_t level = (uint32_t)(tc & 3);
            if (level > 2) continue;
            uint64_t baseVa = tc & ~7ull;
            if (!hkKernPtr(baseVa)) continue;
            if (baseVa & 0xFFF) continue;                 // sayfa hizali degil -> red
            uint64_t baseGpa = 0;
            if (!VgVirtToPhys(sysDtb, baseVa, &baseGpa, NULL)) continue;

            // v1.6 gevşek doluluk: ilk 4 qword'dan biri doluysa yeter
            for (uint32_t k = 0; k < 4; k++) {
                uint64_t q0 = 0;
                if (VgReadPhys64(baseGpa + (uint64_t)k * 8, &q0) && q0 != 0) {
                    *tableVaOut = p;
                    *tableCodeOut = tc;
                    if (offOut) *offOut = off;
                    return true;
                }
            }
        }
    }
    return false;
}

static bool findObjectTable(uint64_t eprocPhys, uint64_t* tableVaOut,
                            uint64_t* tableCodeOut, uint64_t sysDtb)
{
    // 1) önceden kalibre edilen ofset (tek deneme — anında)
    if (g_offObjectTable &&
        findObjectTableScan(eprocPhys, g_offObjectTable, g_offObjectTable + 8,
                            tableVaOut, tableCodeOut, sysDtb, NULL))
        return true;
    // 2) tam aralık (bulunan ofset kalibre edilir)
    uint32_t found = 0;
    if (findObjectTableScan(eprocPhys, g_vg.offsLinks + 0x10, g_vg.offsLinks + 0x400,
                            tableVaOut, tableCodeOut, sysDtb, &found)) {
        g_offObjectTable = found;
        VGINF("HANDLE", "ObjectTable ofseti kalibre edildi: EPROCESS+0x%X", found);
        return true;
    }
    return false;
}

// ---------------------------------------------------------------------------
// Girdileri topla (16 bayt/girdi; sayfa başına 256 slot)
// ---------------------------------------------------------------------------
static int collectEntries(uint64_t tableCode, uint64_t sysDtb,
                          RawEnt* out, uint32_t max)
{
    uint32_t level = (uint32_t)(tableCode & 3);
    uint64_t baseVa = tableCode & ~7ull;
    uint32_t count = 0;

    // kernel VA'dan qword (sayfa sınırlarını VgReadVirt işler)
    #define RDV64(va, out) (VgReadVirt(sysDtb, (va), (out), 8) == VG_OK)

    if (level == 0) {
        for (uint32_t slot = 0; slot < 256 && count < max; slot++) {
            uint64_t q0 = 0, q1 = 0;
            if (!RDV64(baseVa + (uint64_t)slot * 0x10, &q0)) break;
            if (!RDV64(baseVa + (uint64_t)slot * 0x10 + 8, &q1)) q1 = 0;
            if (q0 == 0) continue;
            out[count].slot = slot; out[count].q0 = q0; out[count].q1 = q1;
            count++;
        }
    } else if (level == 1) {
        for (uint32_t mid = 0; mid < 512 && count < max; mid++) {
            uint64_t sub = 0;
            if (!RDV64(baseVa + (uint64_t)mid * 8, &sub)) continue;
            if (!hkKernPtr(sub)) continue;
            uint64_t pageVa = sub & ~7ull;
            for (uint32_t slot = 0; slot < 256 && count < max; slot++) {
                uint64_t q0 = 0, q1 = 0;
                if (!RDV64(pageVa + (uint64_t)slot * 0x10, &q0)) break;
                if (!RDV64(pageVa + (uint64_t)slot * 0x10 + 8, &q1)) q1 = 0;
                if (q0 == 0) continue;
                out[count].slot = mid * 256 + slot;
                out[count].q0 = q0; out[count].q1 = q1;
                count++;
            }
        }
    } else {
        for (uint32_t top = 0; top < 512 && count < max; top++) {
            uint64_t l1 = 0;
            if (!RDV64(baseVa + (uint64_t)top * 8, &l1)) continue;
            if (!hkKernPtr(l1)) continue;
            for (uint32_t mid = 0; mid < 512 && count < max; mid++) {
                uint64_t sub = 0;
                if (!RDV64((l1 & ~7ull) + (uint64_t)mid * 8, &sub)) continue;
                if (!hkKernPtr(sub)) continue;
                uint64_t pageVa = sub & ~7ull;
                for (uint32_t slot = 0; slot < 256 && count < max; slot++) {
                    uint64_t q0 = 0, q1 = 0;
                    if (!RDV64(pageVa + (uint64_t)slot * 0x10, &q0)) break;
                    if (!RDV64(pageVa + (uint64_t)slot * 0x10 + 8, &q1)) q1 = 0;
                    if (q0 == 0) continue;
                    out[count].slot = (top * 512 + mid) * 256 + slot;
                    out[count].q0 = q0; out[count].q1 = q1;
                    count++;
                }
            }
        }
    }
    #undef RDV64
    return (int)count;
}

// ---------------------------------------------------------------------------
// Çözücü kalibrasyonu: dönüşümleri bilinen EPROCESS VA setine karşı puanla
// ---------------------------------------------------------------------------
struct HkCtx {
    uint64_t* eprocVas; uint32_t nEproc;
    uint64_t sysDtb;
    RawEnt* ents; uint32_t nEnts;
    // kazananlar
    int bestT; uint64_t bestHi;
    uint32_t hdrSize, tiOff;
    uint8_t cookieVal; bool cookieSolved;
    uint8_t procTypeIndex;
};

static bool hkKnown(const HkCtx* c, uint64_t va)
{
    for (uint32_t i = 0; i < c->nEproc; i++)
        if (c->eprocVas[i] == va) return true;
    return false;
}

// dönüşüm uygula:
//   t=0: q0 & ~0xF                          (ham isaretci — bazi derlemeler)
//   t=1: HI | ((q0 >> 16) & 0xFFFFFFFFFFFF) (18363 KANITLANMIS: VA<<16|bayrak)
//   t=2: HI | (q0 & 0xFFFFFFFF)             (dusek-32 sikistirma)
//   t=3: HI | ((q0 >> 4) & 0xFFFFFFFF)
//   t=4: HI | ((q0 << 4) & 0xFFFFFFFF)
static uint64_t hkXform(int t, uint64_t hi, uint64_t q0)
{
    switch (t) {
        case 0:  return q0 & ~0xFull;
        case 1:  return hi | ((q0 >> 16) & 0xFFFFFFFFFFFFull);
        case 2:  return hi | (q0 & 0xFFFFFFFFull);
        case 3:  return hi | ((q0 >> 4) & 0xFFFFFFFFull);
        case 4:  return hi | ((q0 << 4) & 0xFFFFFFFFull);
        default: return 0;
    }
}

// tek nesnenin OBJECT_HEADER plausibility'si: 4 aday hdrSize'tan biri
// makul PointerCount (1..64M) ve HandleCount (<1M) veriyorsa true
__attribute__((unused)) static bool hkHdrPlausible(HkCtx* c, uint64_t obj, uint32_t* hdrSizeOut)
{
    static const uint32_t sizes[4] = { 0x30, 0x28, 0x20, 0x38 };
    for (int k = 0; k < 4; k++) {
        uint64_t g = 0;
        if (!VgVirtToPhys(c->sysDtb, obj - sizes[k], &g, NULL)) continue;
        uint64_t pc = 0; uint32_t hc = 0;
        if (!VgReadPhys64(g, &pc)) continue;
        if (!VgReadPhys(g + 8, &hc, 4)) continue;
        if (pc >= 1 && pc < 0x4000000ull && hc < 0x100000ull) {
            if (hdrSizeOut) *hdrSizeOut = sizes[k];
            return true;
        }
    }
    return false;
}

// örnek girdi kümesi üzerinde skor:
//   +100  çözülen adres BİLİNEN bir EPROCESS VA'sı (en güçlü kanıt)
//   +1    kernel-canonical + 16 bayt hizalı + System DTB ile çevrilebilir
//         (hizalama: çekirdek nesneleri 16-hizalıdır; yanlış dönüşümler
//          FF..FF bayrak bitleri yüzünden hizasız çıkar — ayrıştırıcı)
static int hkScore(HkCtx* c, int t, uint64_t hi)
{
    int score = 0;
    uint32_t sample = c->nEnts < 96 ? c->nEnts : 96;
    for (uint32_t i = 0; i < sample; i++) {
        uint64_t obj = hkXform(t, hi, c->ents[i].q0);
        if (!hkKernPtr(obj)) continue;
        if (hkKnown(c, obj)) { score += 100; continue; }
        if (obj & 0xF) continue;
        uint64_t g = 0;
        if (VgVirtToPhys(c->sysDtb, obj, &g, NULL)) score += 1;
    }
    return score;
}

// ---------------------------------------------------------------------------
// v2 ana giriş
// ---------------------------------------------------------------------------
int VgDumpHandles2(const VgProcess* procs, uint32_t nProcs,
                   const VgProcess* target, VgHandleInfo* out, uint32_t max,
                   uint32_t* actual, uint32_t rawMode)
{
    *actual = 0;
    if (!g_vg.initialized) return g_vg.lastError = VG_ERR_NOT_INIT;

    static VgProcess plist[VG_MAX_PROCESSES];
    if (!procs || !nProcs) {
        uint32_t n = 0;
        if (VgScanProcesses(plist, VG_MAX_PROCESSES, &n) != VG_OK || !n)
            return g_vg.lastError = VG_ERR_NO_PROCESSES;
        procs = plist; nProcs = n;
    }
    uint64_t sysDtb = g_vg.systemDtb;
    if (!sysDtb) {
        for (uint32_t i = 0; i < nProcs; i++)
            if (procs[i].pid == 4) { sysDtb = procs[i].dtb; break; }
        if (!sysDtb) return g_vg.lastError = VG_ERR_NOT_INIT;
    }

    // EPROCESS VA seti (çapa)
    uint64_t* eprocVas = (uint64_t*)HeapAlloc(GetProcessHeap(), 0,
                                              sizeof(uint64_t) * (nProcs + 4));
    if (!eprocVas) return g_vg.lastError = VG_ERR_INTERNAL;
    uint32_t nEproc = 0;
    for (uint32_t i = 0; i < nProcs; i++)
        if (procs[i].linksVa > g_vg.offsLinks)
            eprocVas[nEproc++] = procs[i].linksVa - g_vg.offsLinks;

    HkCtx c; ZeroMemory(&c, sizeof(c));
    c.eprocVas = eprocVas; c.nEproc = nEproc; c.sysDtb = sysDtb;
    c.hdrSize = 0x30; c.tiOff = 0x18; c.cookieSolved = false; c.procTypeIndex = 0;

    // 1) ObjectTable
    uint64_t tableVa = 0, tableCode = 0;
    VGINF("HANDLE", "ObjectTable araniyor (EPROCESS+links..+0x400, TableCode dogrulamali)...");
    if (!findObjectTable(target->eprocessPhys, &tableVa, &tableCode, sysDtb)) {
        HeapFree(GetProcessHeap(), 0, eprocVas);
        VGERR("HANDLE", "ObjectTable bulunamadi");
        return g_vg.lastError = VG_ERR_NOT_FOUND;
    }
    VGINF("HANDLE", "ObjectTable VA=0x%llX  TableCode=0x%llX (seviye %u)",
          tableVa, tableCode, (uint32_t)(tableCode & 3));

    // 2) ham girdiler
    RawEnt* ents = (RawEnt*)HeapAlloc(GetProcessHeap(), 0, sizeof(RawEnt) * 4096);
    if (!ents) { HeapFree(GetProcessHeap(), 0, eprocVas); return g_vg.lastError = VG_ERR_INTERNAL; }
    int nEnts = collectEntries(tableCode, sysDtb, ents, 4096);
    VGINF("HANDLE", "%d ham girdi toplandi (bos slotlar haric)", nEnts);
    if (nEnts <= 0) {
        HeapFree(GetProcessHeap(), 0, ents); HeapFree(GetProcessHeap(), 0, eprocVas);
        return g_vg.lastError = VG_ERR_NOT_FOUND;
    }
    c.ents = ents; c.nEnts = (uint32_t)nEnts;

    // DEBUG: ilk 5 ham girdi (kalibrasyon araci)
    for (int i = 0; i < 5 && i < nEnts; i++)
        VGINF("HANDLE", "  [dbg] slot=%u q0=0x%016llX q1=0x%016llX",
              ents[i].slot, (unsigned long long)ents[i].q0,
              (unsigned long long)ents[i].q1);

    // 3) dönüşüm kalibrasyonu
    //    HI adayları: bilinen EPROCESS VA'larının üst-32'leri + klasik tabanlar
    uint64_t his[16]; uint32_t nHis = 0;
    {
        his[nHis++] = 0;                                     // t=0 için önemsiz
        for (uint32_t i = 0; i < nEproc && nHis < 10; i++) {
            uint64_t hi = eprocVas[i] & 0xFFFFFFFF00000000ull;
            bool dup = false;
            for (uint32_t j = 1; j < nHis; j++) if (his[j] == hi) { dup = true; break; }
            if (!dup) his[nHis++] = hi;
        }
        his[nHis++] = 0xFFFF000000000000ull;   // 18363: VA<<16 kodlamasinin tabani
        his[nHis++] = 0xFFFF800000000000ull;
        his[nHis++] = 0xFFFF900000000000ull;
        his[nHis++] = 0xFFFFF00000000000ull;
    }

    int bestScore = -1;
    for (int t = 0; t <= 4; t++) {
        for (uint32_t h = 0; h < nHis; h++) {
            int s = (t == 0 && h > 0) ? -1 : hkScore(&c, t, his[h]); // t=0 HI'sız
            if (s > bestScore) { bestScore = s; c.bestT = t; c.bestHi = his[h]; }
        }
    }
    VGINF("HANDLE", "Cozucu kazanan: donusum T%d%s  skor=%d",
          c.bestT, c.bestT ? "" : " (ham isaretci)",
          bestScore);
    if (bestScore < 40) {
        VGWRN("HANDLE", "Guven dusuk (skor %d) — EPROCESS capasi yakalanamadi;"
              " cozumlemeler olasiliksal olabilir", bestScore);
    }

    // 4) OBJECT_HEADER kalibrasyonu (hdrSize, tiOff)
    //    a) EPROCESS çapaları varsa: stored ^ ((obj>>8)&0xFF) tüm çapalarda
    //       sabit olmalı (tip kodlaması tutarlılık testi)
    //    b) çapa yoksa: plausibility oylaması (en çok makul başlık veren boyut)
    {
        uint32_t bestAgree = 0;
        static const uint32_t hdrSizes[] = { 0x30, 0x28, 0x20, 0x38 };
        static const uint32_t tiOffs[]   = { 0x18, 0x0C, 0x19, 0x0D };
        for (uint32_t a = 0; a < 4; a++) for (uint32_t b = 0; b < 4; b++) {
            uint32_t agree = 0; int32_t magic = -1;
            for (uint32_t i = 0; i < c.nEnts; i++) {
                uint64_t obj = hkXform(c.bestT, c.bestHi, ents[i].q0);
                if (!hkKnown(&c, obj)) continue;
                uint64_t g = 0;
                if (!VgVirtToPhys(sysDtb, obj - hdrSizes[a], &g, NULL)) continue;
                uint8_t ti = 0;
                if (VgReadPhys(g + tiOffs[b], &ti, 1) != VG_OK) continue;
                int32_t m = (int32_t)(ti ^ ((obj >> 8) & 0xFF));
                if (magic < 0) magic = m;
                else if (magic != m) continue;
                agree++;
            }
            if (agree > bestAgree) {
                bestAgree = agree;
                c.hdrSize = hdrSizes[a]; c.tiOff = tiOffs[b];
            }
        }
        if (!bestAgree) {
            // çapa yok: plausibility ile hdrSize seç (tiOff varsayılan 0x18)
            uint32_t bestPlaus = 0;
            for (uint32_t a = 0; a < 4; a++) {
                uint32_t plaus = 0;
                for (uint32_t i = 0; i < c.nEnts && i < 128; i++) {
                    uint64_t obj = hkXform(c.bestT, c.bestHi, ents[i].q0);
                    if (!hkKernPtr(obj)) continue;
                    uint64_t g = 0;
                    if (!VgVirtToPhys(sysDtb, obj - hdrSizes[a], &g, NULL)) continue;
                    uint64_t pc = 0; uint32_t hc = 0;
                    if (!VgReadPhys64(g, &pc)) continue;
                    if (!VgReadPhys(g + 8, &hc, 4)) continue;
                    if (pc >= 1 && pc < 0x4000000ull && hc < 0x100000ull) plaus++;
                }
                if (plaus > bestPlaus) { bestPlaus = plaus; c.hdrSize = hdrSizes[a]; }
            }
            VGINF("HANDLE", "hdrSize plausibility oylamasi: 0x%X (%u/128 makul)",
                  c.hdrSize, bestPlaus);
        }
        VGINF("HANDLE", "OBJECT_HEADER: hdrSize=0x%X tiOff=0x%X (%u capada tutarli)",
              c.hdrSize, c.tiOff, bestAgree);
    }

    // 5) cookie + tip isimleri (kernel keşfi yapılmışsa)
    if (g_vg.kernelInit && g_vg.kernel.obTypeIndexTableVa && g_vg.kernel.psProcessTypeVa) {
        // ObTypeIndexTable içinde PsProcessType'ı ara → Process indeksi
        for (uint32_t idx = 0; idx < g_vg.kernel.obTypeCount && idx < 0x100; idx++) {
            uint64_t t = 0;
            if (!VgReadVirt(sysDtb, g_vg.kernel.obTypeIndexTableVa + (uint64_t)idx * 8, &t, 8))
                continue;
            if (t == g_vg.kernel.psProcessTypeVa) {
                c.procTypeIndex = (uint8_t)idx;
                // cookie = stored ^ (obj>>8) ^ index
                for (uint32_t i = 0; i < c.nEnts; i++) {
                    uint64_t obj = hkXform(c.bestT, c.bestHi, ents[i].q0);
                    if (!hkKnown(&c, obj)) continue;
                    uint64_t g = 0;
                    if (!VgVirtToPhys(sysDtb, obj - c.hdrSize, &g, NULL)) continue;
                    uint8_t ti = 0;
                    if (VgReadPhys(g + c.tiOff, &ti, 1) != VG_OK) continue;
                    c.cookieVal = (uint8_t)(ti ^ ((obj >> 8) & 0xFF) ^ idx);
                    c.cookieSolved = true;
                    break;
                }
                break;
            }
        }
        if (c.cookieSolved)
            VGINF("HANDLE", "ObHeaderCookie=0x%02X, Process tip indeksi=%u",
                  c.cookieVal, c.procTypeIndex);
        else
            VGWRN("HANDLE", "cookie cozulemedi (ObTypeIndexTable capasi yok?)");
    } else {
        VGINF("HANDLE", "(kernel keşfi yapılmamış — tip isimleri sınırlı; "
              "önce 'kernel' komutunu çalıştırmak zenginleştirir)");
    }

    // 6) tam çözümleme
    uint32_t count = 0;
    for (uint32_t i = 0; i < (uint32_t)nEnts && count < max; i++) {
        VgHandleInfo h; ZeroMemory(&h, sizeof(h));
        h.handle = (uint64_t)ents[i].slot * 4;
        h.rawQ0 = ents[i].q0;
        h.rawQ1 = ents[i].q1;
        h.object = hkXform(c.bestT, c.bestHi, ents[i].q0);
        h.grantedAccess = (uint32_t)(ents[i].q1 & 0x1FFFFFFFull);

        if (!hkKernPtr(h.object)) continue;

        if (!rawMode) {
            uint64_t g = 0;
            if (VgVirtToPhys(sysDtb, h.object, &g, NULL)) {
                h.objectGpa = g;
                uint64_t hg = 0;
                if (VgVirtToPhys(sysDtb, h.object - c.hdrSize, &hg, NULL)) {
                    uint8_t hdr[0x18];
                    if (VgReadPhys(hg, hdr, sizeof(hdr)) == VG_OK) {
                        uint64_t pc = 0; uint32_t hc = 0;
                        memcpy(&pc, hdr, 8);
                        memcpy(&hc, hdr + 8, 4);
                        h.pointerCount = (uint32_t)(pc & 0xFFFFFFFFull);
                        h.hdrHandleCount = hc;
                        h.typeIndexRaw = hdr[c.tiOff];
                        h.typeIndexDec = (uint8_t)(h.typeIndexRaw ^
                                       ((h.object >> 8) & 0xFF) ^ c.cookieVal);
                        h.flags = (uint16_t)((ents[i].q0 >> 48) & 0xFF);
                    }
                }
            }
            // tip adı
            if (hkKnown(&c, h.object)) {
                strncpy(h.typeName, "Process", VG_TYPE_LEN - 1);
            } else if (c.cookieSolved && g_vg.kernel.obTypeIndexTableVa &&
                       h.typeIndexDec < g_vg.kernel.obTypeCount) {
                uint64_t typeObj = 0;
                if (VgReadVirt(sysDtb, g_vg.kernel.obTypeIndexTableVa +
                               (uint64_t)h.typeIndexDec * 8, &typeObj, 8) == VG_OK &&
                    hkKernPtr(typeObj)) {
                    // OBJECT_TYPE.Name +0x10 (UNICODE_STRING: Len(2) Max(2) pad(4) Buf(8))
                    uint8_t nb[16];
                    if (VgReadVirt(sysDtb, typeObj + 0x10, nb, 16) == VG_OK) {
                        uint16_t len = 0; uint64_t buf = 0;
                        memcpy(&len, nb, 2);
                        memcpy(&buf, nb + 8, 8);
                        if (len && len < 48 && buf) {
                            wchar_t w[24] = {0};
                            uint32_t rl = len < 44 ? len : 44;
                            if (VgReadVirt(sysDtb, buf, w, rl) == VG_OK) {
                                w[rl / 2] = 0;
                                for (int k = 0; k < VG_TYPE_LEN - 1 && w[k]; k++)
                                    h.typeName[k] = (w[k] < 0x80) ? (char)w[k] : '?';
                            }
                        }
                    }
                }
            }
            if (!h.typeName[0] && h.typeIndexDec)
                snprintf(h.typeName, VG_TYPE_LEN, "Type#%u", h.typeIndexDec);
        }

        out[count++] = h;
    }

    HeapFree(GetProcessHeap(), 0, ents);
    HeapFree(GetProcessHeap(), 0, eprocVas);
    *actual = count;
    VGINF("HANDLE", "%u handle cozumlendi (T%d donusumu, hdr=0x%X ti=%X cookie=%s)",
          count, c.bestT, c.hdrSize, c.tiOff, c.cookieSolved ? "cozuldu" : "-");
    return VG_OK;
}
