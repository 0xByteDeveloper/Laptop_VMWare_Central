// ============================================================================
//  vmxgate — core/vg_core.cpp
//  Genel durum + vgInit / vgShutdown orkestrasyonu.
//  Erişim zinciri sırası birebir LeechCore device_vmware.c gibidir.
// ============================================================================
#include "vg_internal.hpp"

VgState g_vg = {};

// ---------------------------------------------------------------------------
// vgInit — tam bağlanma zinciri (vg_dll.cpp'teki export bunu sarar)
// ---------------------------------------------------------------------------
int VgInitialize(const VGConfig* cfg)
{
    if (!cfg || cfg->structSize != sizeof(VGConfig))
        return g_vg.lastError = VG_ERR_INVALID_PARAM;

    ZeroMemory(&g_vg, sizeof(g_vg));
    g_vg.lastError = VG_OK;
    vgLogSetLevel((int)cfg->logLevel);

    VGINF("INIT", "===============================================");
    VGINF("INIT", " vmxgate — VMware konuk erisim zinciri basliyor");
    VGINF("INIT", " (LeechCore device_vmware.c mimarisi, host usermode)");
    VGINF("INIT", "===============================================");

    // ---- 1) SeDebugPrivilege ------------------------------------------------
    if (!VgEnableDebugPrivilege()) {
        //vmware-vmx aynı kullanıcıda yükseltilmemiş olabilir: devamı dene
        VGWRN("INIT", "SeDebugPrivilege alinamadi — yine de denemeye devam ediliyor");
    }

    // ---- 1.5) .vmem DOSYA MODU (askıdaki VM) --------------------------------
    // Askıya alınmış VM'de vmx süreci çıkmış olabilir; .vmem dosyası tam ve
    // donmuş RAM görüntüsüdür. Dosya = GPA'ya doğrusal (2 GB konukta delik yok).
    // Yazılan değerler resume'da VMware tarafından konuğa geri yüklenir.
    if (cfg->vmemMode) {
        if (!cfg->vmemPath || !cfg->vmemPath[0])
            return g_vg.lastError = VG_ERR_INVALID_PARAM;
        g_vg.hVmem = CreateFileW(cfg->vmemPath, GENERIC_READ | GENERIC_WRITE,
                                 FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        if (g_vg.hVmem == INVALID_HANDLE_VALUE) {
            g_vg.hVmem = NULL;
            VGERR("INIT", ".vmem dosyasi acilamadi (gle=%lu) — VM gercekten askida mi?", GetLastError());
            return g_vg.lastError = VG_ERR_NO_VMEM;
        }
        LARGE_INTEGER sz; sz.QuadPart = 0;
        GetFileSizeEx(g_vg.hVmem, &sz);
        if (sz.QuadPart < 0x100000) {
            CloseHandle(g_vg.hVmem); g_vg.hVmem = NULL;
            VGERR("INIT", ".vmem dosyasi cok kucuk (%lld bayt)", (long long)sz.QuadPart);
            return g_vg.lastError = VG_ERR_NO_VMEM;
        }
        g_vg.ranges[0].gpaStart  = 0;
        g_vg.ranges[0].gpaEnd    = (uint64_t)sz.QuadPart;
        g_vg.ranges[0].hostVa    = 0;
        g_vg.ranges[0].regionSize= (uint64_t)sz.QuadPart;
        g_vg.rangeCount  = 1;
        g_vg.guestRamSize= (uint64_t)sz.QuadPart;
        g_vg.readOnly    = false;
        wcscpy_s(g_vg.vmemFilePath, VG_PATH_LEN, cfg->vmemPath);
        VGINF("INIT", ".vmem DOSYA MODU: %ls", cfg->vmemPath);
        VGINF("INIT", "  RAM boyutu: %.2f GB — GPA = dosya ofseti (donmus, tam goruntu)",
              sz.QuadPart / 1073741824.0);
        g_vg.initialized = true;
    } else {
    // ---- 2) vmware-vmx keşfi -----------------------------------------------
    DWORD pids[16];
    wchar_t (*paths)[VG_PATH_LEN] = (wchar_t(*)[VG_PATH_LEN])
        HeapAlloc(GetProcessHeap(), 0, 16 * VG_PATH_LEN * sizeof(wchar_t));
    uint32_t found = 0;
    int rc = VgFindVmxProcesses(pids, paths, 16, &found);
    if (rc != VG_OK) { HeapFree(GetProcessHeap(), 0, paths); return rc; }

    DWORD chosen = cfg->vmxPid ? cfg->vmxPid : pids[0];
    if (cfg->vmxPid) {
        bool ok = false;
        for (uint32_t i = 0; i < found; i++) if (pids[i] == cfg->vmxPid) { ok = true; break; }
        if (!ok) {
            VGERR("INIT", "--vmid %u gecerli bir vmware-vmx PID'i degil", cfg->vmxPid);
            HeapFree(GetProcessHeap(), 0, paths);
            return g_vg.lastError = VG_ERR_VMX_NOT_FOUND;
        }
        VGINF("INIT", "Kullanici secimi: vmware-vmx PID %u", chosen);
    } else if (found > 1) {
        VGWRN("INIT", "%u VM acik; ilki (PID %u) secildi — baska isterseniz --vmid verin", found, chosen);
    }

    for (uint32_t i = 0; i < found; i++)
        if (pids[i] == chosen && paths)
            wcscpy_s(g_vg.vmxImagePath, VG_PATH_LEN, paths[i]);
    HeapFree(GetProcessHeap(), 0, paths);

    // ---- 3) OpenProcess -----------------------------------------------------
    rc = VgOpenVmx(chosen, cfg->readOnly != 0);
    if (rc != VG_OK) return rc;

    // ---- 4-5) .vmem bölgesi + GPA eşlemesi ---------------------------------
    rc = VgLocateGuestRam(cfg->relaxedScan != 0);
    if (rc != VG_OK) { CloseHandle(g_vg.hVmx); g_vg.hVmx = NULL; return rc; }
    } // (!vmemMode) — dosya modunda yukarıda initialized yapıldı

    // ---- 5.5) elle zorlanan ofsetler varsa uygula ---------------------------
    if (cfg->offsLinks) VgForceOffsets(cfg->offsLinks, cfg->offsName, cfg->offsPpid);

    if (!g_vg.initialized) g_vg.initialized = true;   // öz-denetim ve sonraki API çağrıları için

    // ---- 6) hızlı öz-denetim: GPA 0'dan bir sayfa oku ----------------------
    uint8_t probe[16] = {0};
    if (VgReadPhys(0, probe, sizeof(probe)) == VG_OK) {
        VGINF("INIT", "Oz-denetim: GPA 0x00000000 okundu (ilk 16 bayt):");
        VGINF("INIT", "  %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X %02X",
              probe[0],probe[1],probe[2],probe[3],probe[4],probe[5],probe[6],probe[7],
              probe[8],probe[9],probe[10],probe[11],probe[12],probe[13],probe[14],probe[15]);
    } else {
        VGWRN("INIT", "Oz-denetim: GPA 0 okunamadi — esleme bozuk olabilir");
    }

    VGINF("INIT", "BAGLANTI HAZIR — konuk fiziksel bellegi okunabilir%s.",
          g_vg.readOnly ? " (salt-okunur)" : "/yazilabilir");
    VGINF("INIT", "NOT: konukta henuz HICBIR iz birakilmadi (agentless).");
    return VG_OK;
}

void VgShutdown(void)
{
    if (!g_vg.initialized && !g_vg.hVmx && !g_vg.hVmem) return;
    if (g_vg.hVmem) {
        VGINF("INIT", ".vmem dosya handle kapatiliyor (askidaki VM degismedi bile)");
        CloseHandle(g_vg.hVmem);
    }
    if (g_vg.hVmx) {
        VGINF("INIT", "vmware-vmx handle kapatiliyor (konuk etkilenmez)");
        CloseHandle(g_vg.hVmx);
    }
    ZeroMemory(&g_vg, sizeof(g_vg));
    VGINF("INIT", "vmxgate kapatildi.");
}
