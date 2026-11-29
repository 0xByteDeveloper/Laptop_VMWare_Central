// ============================================================================
//  vmxgate — core/vg_vmem.cpp
//  Erişim zincirinin 4-5. adımları (LeechCore device_vmware.c'den birebir):
//    4) VirtualQueryEx yürüyüşü + GetMappedFileNameW -> ".vmem" bölgesi
//    5) GPA -> host VA doğrusal eşleme (3-4 GB PCI deliği atlanır)
// ============================================================================
#include "vg_internal.hpp"

// LeechCore koşulları:
//   RegionSize  16 MB (0x01000000) .. 1 TB (0x10000000000)
//   State == MEM_COMMIT, Protect == PAGE_READWRITE
//   AllocationProtect == PAGE_READWRITE, BaseAddress == AllocationBase
//   GetMappedFileNameW -> dosya adı ".vmem" ile bitiyor
#define VMC_MIN_REGION   0x01000000ull
#define VMC_MAX_REGION   0x10000000000ull
#define VMC_HOLE_START   0xC0000000ull     // 3 GB — klasik PCI deliği başı
#define VMC_HOLE_END     0x100000000ull    // 4 GB — deliğin sonu

static bool endsWithVmem(const wchar_t* name, DWORD cch)
{
    if (!name || cch < 5) return false;
    return _wcsicmp(name + cch - 5, L".vmem") == 0;
}

// ---------------------------------------------------------------------------
// .vmem destekli konuk RAM bölgesini bul ve GPA eşlemesini kur
// ---------------------------------------------------------------------------
int VgLocateGuestRam(bool relaxed)
{
    VGINF("VMEM", "vmware-vmx adres alani VirtualQueryEx ile geziliyor");
    VGINF("VMEM", "(filtreler: MEM_COMMIT + PAGE_READWRITE + boyut >= 16MB + '.vmem' destegi)%s",
          relaxed ? "  [GEVSEK MOD]" : "");

    uint64_t bestBase = 0, bestSize = 0;
    wchar_t  bestName[VG_PATH_LEN];

    uint64_t va = 0;
    MEMORY_BASIC_INFORMATION mbi;
    uint64_t scanned = 0, regions = 0, nearMiss = 0;
    int zeroPageSkipped = 0;

    while (va < 0x0000800000000000ull) {
        SIZE_T r = VirtualQueryEx(g_vg.hVmx, (LPCVOID)va, &mbi, sizeof(mbi));
        if (r == 0) {
            // adres 0 bazı uygulamalarda NULL sayfası için hata verir; 64K atla
            if (va == 0) { va = 0x10000; zeroPageSkipped = 1; continue; }
            break;                       // adres alanı bitti
        }
        regions++;

        uint64_t base = (uint64_t)mbi.BaseAddress;
        uint64_t size = (uint64_t)mbi.RegionSize;

        // LeechCore ön filtreleri
        bool sizeOk    = (size >= VMC_MIN_REGION && size <= VMC_MAX_REGION) || relaxed;
        bool stateOk   = (mbi.State == MEM_COMMIT);
        bool protOk    = relaxed ? true : (mbi.Protect == PAGE_READWRITE);
        bool allocOk   = relaxed ? true : (mbi.AllocationProtect == PAGE_READWRITE &&
                                           (uint64_t)mbi.AllocationBase == base);

        if (sizeOk && stateOk && protOk && allocOk) {
            wchar_t name[VG_PATH_LEN]; name[0] = 0;
            DWORD cch = 0;
            // Dosya destekli mi? Adı ".vmem" ile bitiyor mu?
            cch = GetMappedFileNameW(g_vg.hVmx, (LPVOID)base, name, VG_PATH_LEN);
            if (cch > 0 && endsWithVmem(name, cch)) {
                VGDBG("VMEM", "BOLGE: VA=0x%llX  boyut=0x%llX (%.1f GB)  dosya=%ls",
                      base, size, size / 1073741824.0, name);
                if (size > bestSize) {
                    bestBase = base; bestSize = size;
                    wcscpy_s(bestName, VG_PATH_LEN, name);
                }
            } else if (cch > 0) {
                if (nearMiss < 12 && vgLogGetLevel() >= VG_LOG_DEBUG)
                    VGDBG("VMEM", "(eslesen ama .vmem olmayan buyuk esleme: VA=0x%llX boyut=0x%llX dosya=%ls)",
                          base, size, name);
                nearMiss++;
            }
            scanned++;
        }

        va = base + size;
        if (size == 0) break;
    }

    VGINF("VMEM", "Toplam %llu region gezildi, %llu'su filtrelerden gecti.%s",
          regions, scanned, zeroPageSkipped ? " (NULL sayfasi atladi)" : "");

    if (bestSize == 0) {
        VGERR("VMEM", ".vmem destekli konuk RAM bolgesi BULUNAMADI!");
        VGERR("VMEM", "Olasin sebepler ve cozumler:");
        VGERR("VMEM", "  1) VM calismiyor / askiya alinmis olabilir (vmware-vmx canli olmali)");
        VGERR("VMEM", "  2) VM ayarlarinda 'mainMem.useNamedFile = FALSE' olabilir ->");
        VGERR("VMEM", "     .vmem adilandirilmis esleme yerine isimsiz kalir; .vmx'ten kaldirin");
        VGERR("VMEM", "  3) Farkli VMware surumu davranisi -> '--relaxed' ile tekrar deneyin");
        VGERR("VMEM", "  4) VM'nin bellek ayari cok dusuk olabilir (>=16MB esleme beklenir)");
        return g_vg.lastError = VG_ERR_NO_VMEM;
    }

    VGINF("VMEM", "KONUK RAM'I BULUNDU:");
    VGINF("VMEM", "  host VA  : 0x%llX (vmware-vmx icinde)", bestBase);
    VGINF("VMEM", "  boyut    : 0x%llX (%.2f GB)", bestSize, bestSize / 1073741824.0);
    VGINF("VMEM", "  dosya    : %ls", bestName);
    wcscpy_s(g_vg.vmemFilePath, VG_PATH_LEN, bestName);

    // ------------------------------------------------------------------
    // GPA -> host VA eslemesi (LeechCore LcMemMap_AddRange mantigi):
    //   [0                , min(0xC0000000, cb))       -> vaRegion + GPA
    //   [0x100000000      , 0x100000000 + cb - 3GB)    -> vaRegion + 3GB + (GPA-4GB)
    //   3-4 GB arasi = PCI deligi: RAM yok, atlanir.
    // ------------------------------------------------------------------
    g_vg.rangeCount = 0;
    uint64_t lowLen = bestSize < VMC_HOLE_START ? bestSize : VMC_HOLE_START;

    g_vg.ranges[g_vg.rangeCount].gpaStart   = 0;
    g_vg.ranges[g_vg.rangeCount].gpaEnd     = lowLen;
    g_vg.ranges[g_vg.rangeCount].hostVa     = bestBase;
    g_vg.ranges[g_vg.rangeCount].regionSize = bestSize;
    g_vg.rangeCount++;

    uint64_t guestRam = lowLen;

    if (bestSize > VMC_HOLE_START) {
        uint64_t highLen = bestSize - VMC_HOLE_START;
        g_vg.ranges[g_vg.rangeCount].gpaStart   = VMC_HOLE_END;
        g_vg.ranges[g_vg.rangeCount].gpaEnd     = VMC_HOLE_END + highLen;
        g_vg.ranges[g_vg.rangeCount].hostVa     = bestBase + VMC_HOLE_START;
        g_vg.ranges[g_vg.rangeCount].regionSize = bestSize;
        g_vg.rangeCount++;
        guestRam += highLen;

        VGINF("VMEM", "PCI deligi islendigi: GPA [0x%llX .. 0x%llX) RAM icermez (atlandi)",
              (unsigned long long)VMC_HOLE_START, (unsigned long long)VMC_HOLE_END);
        VGINF("VMEM", "4GB ustu RAM: GPA 0x100000000+ -> hostVA 0x%llX+", bestBase + VMC_HOLE_START);
    } else {
        VGDBG("VMEM", "Bolge 3GB'in altinda; PCI deligi bu eslemede yok.");
    }

    g_vg.guestRamSize = guestRam;
    VGINF("VMEM", "Erisilebilir konuk RAM'i: %llu MB (%.2f GB)",
          guestRam >> 20, guestRam / 1073741824.0);

    return VG_OK;
}

// ---------------------------------------------------------------------------
// GPA -> host VA çevirisi
// ---------------------------------------------------------------------------
bool VgGpaToHostVa(uint64_t gpa, uint64_t* vaOut)
{
    for (uint32_t i = 0; i < g_vg.rangeCount; i++) {
        const VgGpaRange& r = g_vg.ranges[i];
        if (gpa >= r.gpaStart && gpa < r.gpaEnd) {
            *vaOut = r.hostVa + (gpa - r.gpaStart);
            return true;
        }
    }
    if (gpa >= VMC_HOLE_START && gpa < VMC_HOLE_END)
        VGTRC("PHYS", "GPA 0x%llX PCI deliginde (RAM degil) — erisilemez", gpa);
    return false;
}
