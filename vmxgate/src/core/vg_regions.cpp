// ============================================================================
//  vmxgate — core/vg_regions.cpp   (v1.5)
//  Süreç VA uzayı bölge haritası — SAYFA TABLOSUNDAN türetilmiş
//  (VAD ağacı ofsetlerine hiç güvenmeden):
//
//    present PTE'ler        -> COMMIT bölgeleri (gerçek yerleşik bellek)
//    transition PTE'ler     -> STANDBY (sayfalanmaya hazır, içerik RAM'de)
//    2M/1G büyük sayfalar   -> LARGE
//    ikisi arasında kalan    -> FREE (hiç PTE yok — tahsis edilebilir boşluk)
//
//  "metin2client.exe gibi oyunda free bellek çok var" sorusunun yanıtı:
//  süreç adres uzayının ne kadarının gerçekten eşlenmiş olduğunu ve dev
//  boşluklarını (64K+) listeler.
// ============================================================================
#include "vg_internal.hpp"
#include <string.h>

#define PTE_PRESENT    0x1ull
#define PTE_PSLARGE    0x80ull
#define PTE_TRANSITION 0x800ull
#define PTE_PROTOTYPE  0x400ull
#define PHYS_MASK_4K   0x000FFFFFFFFFF000ull
#define PHYS_MASK_2MB  0x000FFFFFFFE00000ull
#define PHYS_MASK_1GB  0x000FFFFFC0000000ull

namespace {

struct RegionBuilder {
    VgRegionInfo* out;
    uint32_t max, count;
    // geçici "şu anki koşu" durumu
    uint64_t runStart;
    uint64_t runEnd;
    uint32_t runKind;      // 1=commit 2=standby 3=large
    uint32_t runPages;

    void flush() {
        if (!runKind) return;
        if (count < max) {
            out[count].vaStart  = runStart;
            out[count].vaEnd    = runEnd;
            out[count].kind     = runKind;
            out[count].pageCount = runPages;
            count++;
        }
        runKind = 0;
    }
    void push(uint64_t va, uint32_t kind) {
        if (runKind == kind && runEnd == va) {
            runEnd = va + 0x1000;
            runPages++;
            return;
        }
        flush();
        runStart = va; runEnd = va + 0x1000;
        runKind = kind; runPages = 1;
    }
    // iki eşlenmiş koşu arasına FREE bölge ekle
    void gap(uint64_t from, uint64_t to) {
        if (from >= to || count >= max) return;
        out[count].vaStart = from;
        out[count].vaEnd = to;
        out[count].kind = VG_REGION_FREE;
        out[count].pageCount = (uint32_t)((to - from) >> 12);
        count++;
    }
};

} // namespace

int VgEnumRegions(uint64_t dtb, VgRegionInfo* out, uint32_t max, uint32_t* actual)
{
    *actual = 0;
    if (!g_vg.initialized) return g_vg.lastError = VG_ERR_NOT_INIT;
    if (!out || !max) return g_vg.lastError = VG_ERR_INVALID_PARAM;

    uint64_t pml4 = dtb & PHYS_MASK_4K;
    RegionBuilder rb;
    rb.out = out; rb.max = max; rb.count = 0;
    rb.runKind = 0; rb.runStart = rb.runEnd = 0; rb.runPages = 0;

    uint8_t tbl[0x1000];
    uint64_t lastMappedEnd = 0;
    uint64_t pagesCommit = 0, pagesStandby = 0, pagesLarge = 0;

    for (uint32_t i = 0; i < 256; i++) {                 // kullanıcı yarısı
        if (VgReadPhys(pml4 + 8ull * i, tbl, 8) != VG_OK) break;
        uint64_t pml4e;
        memcpy(&pml4e, tbl, 8);
        if (!(pml4e & PTE_PRESENT)) continue;
        uint64_t pdpt = pml4e & PHYS_MASK_4K;

        for (uint32_t j = 0; j < 512; j++) {
            if (VgReadPhys(pdpt + 8ull * j, tbl, 8) != VG_OK) break;
            uint64_t pdpte;
            memcpy(&pdpte, tbl, 8);
            if (!(pdpte & PTE_PRESENT)) continue;
            uint64_t vaBase = (((uint64_t)i << 39) | ((uint64_t)j << 30))
                              & 0x0000FFFFFFFFFFFFull;

            if (pdpte & PTE_PSLARGE) {                    // 1 GB
                if (rb.runKind) rb.gap(rb.runEnd, vaBase), rb.runKind = 0;
                else if (lastMappedEnd && vaBase > lastMappedEnd) rb.gap(lastMappedEnd, vaBase);
                if (rb.count < rb.max) {
                    out[rb.count].vaStart = vaBase;
                    out[rb.count].vaEnd = vaBase + (1ull << 30);
                    out[rb.count].kind = VG_REGION_LARGE;
                    out[rb.count].pageCount = 1 << 18;
                    rb.count++;
                }
                lastMappedEnd = vaBase + (1ull << 30);
                pagesLarge += 1;
                continue;
            }
            uint64_t pd = pdpte & PHYS_MASK_4K;

            for (uint32_t k = 0; k < 512; k++) {
                if (VgReadPhys(pd + 8ull * k, tbl, 8) != VG_OK) break;
                uint64_t pde;
                memcpy(&pde, tbl, 8);
                if (!(pde & PTE_PRESENT)) continue;
                uint64_t va2 = vaBase | ((uint64_t)k << 21);

                if (pde & PTE_PSLARGE) {                  // 2 MB
                    if (rb.runKind) rb.gap(rb.runEnd, va2), rb.runKind = 0;
                    else if (lastMappedEnd && va2 > lastMappedEnd) rb.gap(lastMappedEnd, va2);
                    if (rb.count < rb.max) {
                        out[rb.count].vaStart = va2;
                        out[rb.count].vaEnd = va2 + (1ull << 21);
                        out[rb.count].kind = VG_REGION_LARGE;
                        out[rb.count].pageCount = 1 << 9;
                        rb.count++;
                    }
                    lastMappedEnd = va2 + (1ull << 21);
                    pagesLarge += 1;
                    continue;
                }
                uint64_t pt = pde & PHYS_MASK_4K;

                // PT sayfasını TEK okumada al
                if (VgReadPhys(pt, tbl, 0x1000) != VG_OK) continue;
                for (uint32_t t = 0; t < 512; t++) {
                    uint64_t pte;
                    memcpy(&pte, tbl + 8ull * t, 8);
                    uint64_t va3 = va2 | ((uint64_t)t << 12);

                    if (pte & PTE_PRESENT) {
                        // önceki koşu bitti ve boşluk varsa FREE ekle
                        if (!rb.runKind && lastMappedEnd && va3 > lastMappedEnd)
                            rb.gap(lastMappedEnd, va3);
                        rb.push(va3, VG_REGION_COMMIT);
                        pagesCommit++;
                    } else if ((pte & PTE_TRANSITION) && !(pte & PTE_PROTOTYPE)
                               && (pte & PHYS_MASK_4K)) {
                        if (!rb.runKind && lastMappedEnd && va3 > lastMappedEnd)
                            rb.gap(lastMappedEnd, va3);
                        rb.push(va3, VG_REGION_STANDBY);
                        pagesStandby++;
                    }
                    // non-present: koşuyu kes — FREE'ler gap() ile dolar
                }
            }
        }
    }
    rb.flush();

    VGINF("REG", "present=%llu sayfa (%llu MB), standby=%llu, buyuk-sayfa blogu=%llu,"
          " bolge=%u (max %u)",
          (unsigned long long)pagesCommit, (unsigned long long)(pagesCommit >> 8),
          (unsigned long long)pagesStandby, (unsigned long long)pagesLarge,
          rb.count, max);

    *actual = rb.count;
    return VG_OK;
}
