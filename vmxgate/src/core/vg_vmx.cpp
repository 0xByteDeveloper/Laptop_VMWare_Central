// ============================================================================
//  vmxgate — core/vg_vmx.cpp
//  Erişim zincirinin 1-3. adımları (LeechCore device_vmware.c'den):
//    1) SeDebugPrivilege
//    2) vmware-vmx.exe keşfi  (EnumProcesses/Toolhelp32)
//    3) OpenProcess(VM_READ|VM_WRITE|VM_OPERATION)
// ============================================================================
#include "vg_internal.hpp"
#include <tlhelp32.h>

// ---------------------------------------------------------------------------
// SeDebugPrivilege — vmware-vmx'e attach olabilmek için (LeechCore yorumu:
// "The debug privilege is required to attach to vmware process.")
// ---------------------------------------------------------------------------
bool VgEnableDebugPrivilege(void)
{
    VGINF("PRIV", "SeDebugPrivilege isteniyor (yönetici/yükseltilmiş olmali)...");

    HANDLE hToken = NULL;
    if (!OpenProcessToken(GetCurrentProcess(),
                          TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hToken)) {
        VGERR("PRIV", "OpenProcessToken basarisiz: %lu", GetLastError());
        g_vg.lastError = VG_ERR_NO_DEBUG_PRIV;
        return false;
    }
    VGDBG("PRIV", "Kendi process token'i acildi (h=%p)", (void*)hToken);

    LUID luid;
    if (!LookupPrivilegeValueW(NULL, SE_DEBUG_NAME, &luid)) {
        VGERR("PRIV", "LookupPrivilegeValue(SeDebugPrivilege) basarisiz: %lu", GetLastError());
        CloseHandle(hToken);
        g_vg.lastError = VG_ERR_NO_DEBUG_PRIV;
        return false;
    }
    VGDBG("PRIV", "SeDebugPrivilege LUID = 0x%08x:%08x", luid.HighPart, luid.LowPart);

    TOKEN_PRIVILEGES tp;
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Luid = luid;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

    if (!AdjustTokenPrivileges(hToken, FALSE, &tp, sizeof(tp), NULL, NULL)) {
        VGERR("PRIV", "AdjustTokenPrivileges basarisiz: %lu", GetLastError());
        CloseHandle(hToken);
        g_vg.lastError = VG_ERR_NO_DEBUG_PRIV;
        return false;
    }

    DWORD err = GetLastError(); // ERROR_NOT_ALL_ASSIGNED -> admin degil
    CloseHandle(hToken);

    if (err == ERROR_NOT_ALL_ASSIGNED) {
        VGERR("PRIV", "SeDebugPrivilege ATANAMADI (ERROR_NOT_ALL_ASSIGNED).");
        VGERR("PRIV", "Araci 'Yonetici olarak calistir' ile acin. Not: vmware-vmx ayni");
        VGERR("PRIV", "kullanicida yukseltilmemis calisiyorsa yine de acilabilir; ama");
        VGERR("PRIV", "paylasilan VM servisi/farkli hesap durumunda SeDebugPrivilege sart.");
        g_vg.lastError = VG_ERR_NO_DEBUG_PRIV;
        return false;
    }

    VGINF("PRIV", "SeDebugPrivilege etkinlestirildi (ring-3/yetki seviyesi OK)");
    return true;
}

// ---------------------------------------------------------------------------
// vmware-vmx.exe keşfi — host'taki tum surecler taranir
// ---------------------------------------------------------------------------
int VgFindVmxProcesses(DWORD* pids, wchar_t (*paths)[VG_PATH_LEN],
                       uint32_t max, uint32_t* found)
{
    *found = 0;

    VGINF("VMX", "Host surec listesi taraniyor (Toolhelp32, vmware-vmx.exe araniyor)...");

    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnap == INVALID_HANDLE_VALUE) {
        VGERR("VMX", "CreateToolhelp32Snapshot basarisiz: %lu", GetLastError());
        return g_vg.lastError = VG_ERR_VMX_NOT_FOUND;
    }

    PROCESSENTRY32W pe;
    ZeroMemory(&pe, sizeof(pe));
    pe.dwSize = sizeof(pe);

    uint32_t candidates = 0;
    if (Process32FirstW(hSnap, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, L"vmware-vmx.exe") == 0) {
                if (candidates < max) {
                    pids[candidates] = pe.th32ProcessID;
                    paths[candidates][0] = 0;

                    // tam yolu al (LeechCore: GetModuleFileNameEx)
                    HANDLE hP = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe.th32ProcessID);
                    if (hP) {
                        DWORD sz = VG_PATH_LEN;
                        if (!QueryFullProcessImageNameW(hP, 0, paths[candidates], &sz)) {
                            // yedek: yalnızca ad
                            wcscpy_s(paths[candidates], VG_PATH_LEN, pe.szExeFile);
                        }
                        CloseHandle(hP);
                    }
                    VGINF("VMX", "  aday #%u: PID %lu  (%ls)",
                          candidates + 1, pe.th32ProcessID, paths[candidates]);
                }
                candidates++;
            }
        } while (Process32NextW(hSnap, &pe));
    }
    CloseHandle(hSnap);

    if (candidates == 0) {
        VGERR("VMX", "vmware-vmx.exe bulunamadi!");
        VGERR("VMX", "Once VMware Workstation'da bir sanal makineyi CALISTIRIN.");
        VGERR("VMX", "vmware-vmx.exe yalnizca VM acikken yasar (her VM = 1 surec).");
        return g_vg.lastError = VG_ERR_VMX_NOT_FOUND;
    }

    *found = candidates;
    VGINF("VMX", "Toplam %u vmware-vmx sureci bulundu%s", candidates,
          candidates > 1 ? " (birden fazla VM acik, --vmid ile secebilirsiniz)" : "");
    return VG_OK;
}

// ---------------------------------------------------------------------------
// OpenProcess — konuk RAM'ini tasiyan sureci ac
//   Not: burada henuz .vmem bulunmadi; sadece surece baglaniyoruz.
// ---------------------------------------------------------------------------
int VgOpenVmx(DWORD pid, bool readOnly)
{
    // Not: VirtualQueryEx icin PROCESS_QUERY_INFORMATION da sart (LeechCore ayni sekilde).
    DWORD desired = (readOnly
        ? PROCESS_VM_READ
        : (PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION))
        | PROCESS_QUERY_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION;

    VGINF("VMX", "vmware-vmx (PID %lu) aciliyor: OpenProcess(0x%08X) [%ls]...",
          pid, desired, readOnly ? L"salt-okunur" : L"okuma+YAZMA");

    HANDLE h = OpenProcess(desired, FALSE, pid);
    if (!h) {
        DWORD e = GetLastError();
        VGERR("VMX", "OpenProcess basarisiz: %lu", e);
        if (e == ERROR_ACCESS_DENIED)
            VGERR("VMX", "Erisim reddedildi: yonetici olarak + SeDebugPrivilege gerekli.");
        return g_vg.lastError = VG_ERR_OPEN_PROCESS;
    }

    g_vg.hVmx = h;
    g_vg.vmxPid = pid;
    g_vg.readOnly = readOnly;
    VGINF("VMX", "vmware-vmx acildi (handle=%p) — konuk RAM'i artik bu surecin", (void*)h);
    VGINF("VMX", "adres alaninda .vmem destekli bir esleme olarak yatiyor.");
    return VG_OK;
}
