// ============================================================================
//  vmxgate — core/vg_pagewalk.cpp
//  Adım 7a: x64 4-düzey sayfa tablosu yürüyüşü (PML4 -> PDPT -> PD -> PT).
//  KASLR'a rağmen konuk sanal adreslerini konuk fizikseline çevirir.
//  1 GB ve 2 MB büyük sayfalar (PS biti) desteklenir.
// ============================================================================
#include "vg_internal.hpp"

#define PTE_PRESENT    0x1ull
#define PTE_PSLARGE    0x80ull
#define PTE_TRANSITION 0x800ull    // v1.5: standby (sayfalanmaya hazır) sayfa
#define PTE_PROTOTYPE  0x400ull    // prototype PTE (VAD bağlantılı — bizde geçersiz)
#define PHYS_MASK_4K   0x000FFFFFFFFFF000ull
#define PHYS_MASK_2MB  0x000FFFFFFFE00000ull
#define PHYS_MASK_1GB  0x000FFFFFC0000000ull

// v1.5 DÜZELTME (x1 kök- neden analizi): askıya alınan bir VM'de hedef
// sürecin KULLANICI SAYFALARI (yığın, ntdll stub sayfası...) "transition"
// (standby) durumuna düşebilir: PTE.present=0 ama bit11=1 ve PFN geçerli —
// içerik RAM'DEDİR ve okunabilir/yazılabilir. Eski kod present=1 arıyordu;
// bu yüzden trap-frame taraması "RSP/RIP çevrilemedi" diyerek ÇERÇEVEYİ
// kaçırıyordu ("hedefe ait trap frame bulunamadi" hatası). Artık
// transition sayfalar çeviriye kabul ediliyor.
static inline bool pteReadable(uint64_t pte)
{
    if (pte & PTE_PRESENT) return true;
    if ((pte & PTE_TRANSITION) && !(pte & PTE_PROTOTYPE) && (pte & PHYS_MASK_4K))
        return true;                              // standby: veri RAM'de
    return false;
}

static inline bool canonicalVa(uint64_t va)
{
    // 48-bit canonical: bit47 işaret biti, üst 16 bit onun kopyası olmalı
    uint64_t upper = va >> 47;
    return upper == 0 || upper == 0x1FFFF;
}

static inline uint64_t idx(uint64_t va, int shift)
{
    return (va >> shift) & 0x1FF;
}

// ---------------------------------------------------------------------------
// VA -> GPA (tek sayfa). pageSizeOut: 4K/2M/1G (NULL olabilir)
// ---------------------------------------------------------------------------
bool VgVirtToPhys(uint64_t dtb, uint64_t va, uint64_t* gpaOut, uint64_t* pageSizeOut)
{
    if (!canonicalVa(va)) {
        VGTRC("PAGE", "VA 0x%llX canonical degil", va);
        return false;
    }
    uint64_t pml4 = dtb & PHYS_MASK_4K;      // PCID bitlerini at

    uint64_t pml4e = 0, pdpte = 0, pde = 0, pte = 0;

    if (!VgReadPhys64(pml4 + 8 * idx(va, 39), &pml4e)) return false;
    VGTRC("PAGE", "[%llu:%03llx] PML4E @GPA 0x%llX = 0x%016llX", dtb & 0xFFF, idx(va, 39),
          pml4 + 8 * idx(va, 39), pml4e);
    if (!(pml4e & PTE_PRESENT)) return false;

    if (!VgReadPhys64((pml4e & PHYS_MASK_4K) + 8 * idx(va, 30), &pdpte)) return false;
    VGTRC("PAGE", "        PDPTE = 0x%016llX", pdpte);
    if (!(pdpte & PTE_PRESENT)) return false;

    if (pdpte & PTE_PSLARGE) {   // 1 GB sayfa
        *gpaOut = (pdpte & PHYS_MASK_1GB) + (va & 0x3FFFFFFF);
        if (pageSizeOut) *pageSizeOut = 1ull << 30;
        return true;
    }

    if (!VgReadPhys64((pdpte & PHYS_MASK_4K) + 8 * idx(va, 21), &pde)) return false;
    VGTRC("PAGE", "        PDE   = 0x%016llX", pde);
    if (!(pde & PTE_PRESENT)) return false;

    if (pde & PTE_PSLARGE) {     // 2 MB sayfa
        *gpaOut = (pde & PHYS_MASK_2MB) + (va & 0x1FFFFF);
        if (pageSizeOut) *pageSizeOut = 1ull << 21;
        return true;
    }

    if (!VgReadPhys64((pde & PHYS_MASK_4K) + 8 * idx(va, 12), &pte)) return false;
    VGTRC("PAGE", "        PTE   = 0x%016llX", pte);
    if (!pteReadable(pte)) return false;
    // transition sayfasıysa PS biti anlamsızdır — yalnız 4K yaprak
    if (!(pte & PTE_PRESENT)) {
        *gpaOut = (pte & PHYS_MASK_4K) + (va & 0xFFF);
        if (pageSizeOut) *pageSizeOut = 1ull << 12;
        return true;
    }

    *gpaOut = (pte & PHYS_MASK_4K) + (va & 0xFFF);
    if (pageSizeOut) *pageSizeOut = 1ull << 12;
    return true;
}

// ---------------------------------------------------------------------------
// Sanal okuma/yazma — sayfa sınırlarında bölerek
// ---------------------------------------------------------------------------
int VgReadVirt(uint64_t dtb, uint64_t va, void* buffer, uint32_t length)
{
    uint8_t* dst = (uint8_t*)buffer;
    uint32_t done = 0;
    while (done < length) {
        uint64_t gpa = 0;
        if (!VgVirtToPhys(dtb, va + done, &gpa, NULL)) {
            VGDBG("PAGE", "VA 0x%llX cevrilemedi (sayfa ekli degil?) — okuma kesildi", va + done);
            return g_vg.lastError = VG_ERR_TRANSLATION;
        }
        uint32_t chunk = 0x1000 - (uint32_t)((va + done) & 0xFFF);
        if (chunk > length - done) chunk = length - done;
        int rc = VgReadPhys(gpa, dst + done, chunk);
        if (rc != VG_OK) return rc;
        done += chunk;
    }
    return VG_OK;
}

int VgWriteVirt(uint64_t dtb, uint64_t va, const void* buffer, uint32_t length)
{
    if (g_vg.readOnly) {
        VGERR("PAGE", "Salt-okunur mod — yazma reddedildi");
        return g_vg.lastError = VG_ERR_WRITE_FAILED;
    }
    const uint8_t* src = (const uint8_t*)buffer;
    uint32_t done = 0;
    while (done < length) {
        uint64_t gpa = 0;
        if (!VgVirtToPhys(dtb, va + done, &gpa, NULL)) {
            VGDBG("PAGE", "VA 0x%llX cevrilemedi — yazma kesildi", va + done);
            return g_vg.lastError = VG_ERR_TRANSLATION;
        }
        uint32_t chunk = 0x1000 - (uint32_t)((va + done) & 0xFFF);
        if (chunk > length - done) chunk = length - done;
        int rc = VgWritePhys(gpa, src + done, chunk);
        if (rc != VG_OK) return rc;
        done += chunk;
    }
    return VG_OK;
}

// ---------------------------------------------------------------------------
// Kullanıcı yarısı sayfa tablolarını gezen tam yürüyüş (tarama için).
// Klasik süreçlerde PML4'in alt yarısı doludur; boş girişler anında atlanır.
// ---------------------------------------------------------------------------
bool VgWalkUserPages(uint64_t dtb, bool (*cb)(uint64_t, uint64_t, uint64_t, uint64_t, void*), void* user)
{
    uint64_t pml4 = dtb & PHYS_MASK_4K;
    VGDBG("PAGE", "Kullanici VA yarisi taraniyor: DTB=0x%llX (PML4 @GPA 0x%llX)", dtb, pml4);

    for (uint32_t i = 0; i < 256; i++) {           // 0..0x7FFF_FFFFFFFF
        uint64_t pml4e = 0;
        if (!VgReadPhys64(pml4 + 8 * i, &pml4e)) continue;
        if (!(pml4e & PTE_PRESENT)) continue;
        uint64_t pdpt = pml4e & PHYS_MASK_4K;

        for (uint32_t j = 0; j < 512; j++) {
            uint64_t pdpte = 0;
            if (!VgReadPhys64(pdpt + 8 * j, &pdpte)) continue;
            if (!(pdpte & PTE_PRESENT)) continue;
            uint64_t vaBase = ((uint64_t)i << 39) | ((uint64_t)j << 30);
            vaBase &= 0x0000FFFFFFFFFFFF;          // işaret uzantısını temizle

            if (pdpte & PTE_PSLARGE) {             // 1 GB
                if (!cb(dtb, vaBase, pdpte & PHYS_MASK_1GB, 1ull << 30, user)) return true;
                continue;
            }
            uint64_t pd = pdpte & PHYS_MASK_4K;

            for (uint32_t k = 0; k < 512; k++) {
                uint64_t pde = 0;
                if (!VgReadPhys64(pd + 8 * k, &pde)) continue;
                if (!(pde & PTE_PRESENT)) continue;
                uint64_t va2 = vaBase | ((uint64_t)k << 21);

                if (pde & PTE_PSLARGE) {           // 2 MB
                    if (!cb(dtb, va2, pde & PHYS_MASK_2MB, 1ull << 21, user)) return true;
                    continue;
                }
                uint64_t pt = pde & PHYS_MASK_4K;

                for (uint32_t t = 0; t < 512; t++) {
                    uint64_t pte = 0;
                    if (!VgReadPhys64(pt + 8 * t, &pte)) continue;
                    // v1.5: present VEYA transition (standby) sayfalar taranır
                    if (!pteReadable(pte)) continue;
                    uint64_t va3 = va2 | ((uint64_t)t << 12);
                    if (!cb(dtb, va3, pte & PHYS_MASK_4K, 1ull << 12, user)) return true;
                }
            }
        }
    }
    return true;
}
