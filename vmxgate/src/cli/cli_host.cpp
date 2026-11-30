// ============================================================================
//  vmxgate — cli/cli_host.cpp   (v1.5)
//  HOST tarafı komutları (x2.1):
//    ver    — VMware sürümü (vmware-vmx.exe dosya sürümü) + host bilgi
//    vms    — VM envanteri: kayıtlı VM'ler, hangisi çalışıyor, guestOS
//    vmstart/vmstop — vmrun ile VM başlat/durdur
//  Tümü HOST'ta çalışır (konuğa dokunmaz).
// ============================================================================
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include "cli_api.hpp"
#include <shlobj.h>

// ---------------------------------------------------------------------------
// VMware sürümü
// ---------------------------------------------------------------------------
int cmdHostVer(void)
{
    VGInfo info;
    wchar_t vmxPath[VG_PATH_LEN] = L"";

    // 1) çalışan vmware-vmx'in yolu
    if (A.getInfo(&info) == VG_OK && info.vmxImagePath[0])
        wcscpy_s(vmxPath, VG_PATH_LEN, info.vmxImagePath);

    // 2) çalışmıyorsa klasik kurulum dizininden dene
    if (!vmxPath[0]) {
        static const wchar_t* guesses[] = {
            L"C:\\Program Files (x86)\\VMware\\VMware Workstation\\vmware-vmx.exe",
            L"C:\\Program Files\\VMware\\VMware Workstation\\vmware-vmx.exe",
            L"C:\\Program Files (x86)\\VMware\\VMware VIX\\vmware-vmx.exe",
        };
        for (int i = 0; i < 3 && !vmxPath[0]; i++)
            if (GetFileAttributesW(guesses[i]) != INVALID_FILE_ATTRIBUTES)
                wcscpy_s(vmxPath, VG_PATH_LEN, guesses[i]);
    }

    printf("\n=================== HOST / VMWARE BILGISI ===================\n");
    if (vmxPath[0]) {
        printf(" vmware-vmx yolu : %ls\n", vmxPath);
        DWORD h = 0, sz = GetFileVersionInfoSizeW(vmxPath, &h);
        if (sz) {
            void* buf = HeapAlloc(GetProcessHeap(), 0, sz);
            if (buf && GetFileVersionInfoW(vmxPath, 0, sz, buf)) {
                struct { WORD lang, code; } *tb = NULL; UINT n = 0;
                if (VerQueryValueW(buf, L"\\VarFileInfo\\Translation", (void**)&tb, &n) && n) {
                    wchar_t key[128];
                    _snwprintf(key, 128, L"\\StringFileInfo\\%04x%04x\\ProductVersion",
                               tb[0].lang, tb[0].code);
                    wchar_t* pv = NULL; UINT pl = 0;
                    if (VerQueryValueW(buf, key, (void**)&pv, &pl) && pv)
                        printf(" VMware surumu   : %ls\n", pv);
                    _snwprintf(key, 128, L"\\StringFileInfo\\%04x%04x\\FileVersion",
                               tb[0].lang, tb[0].code);
                    if (VerQueryValueW(buf, key, (void**)&pv, &pl) && pv)
                        printf(" Dosya surumu    : %ls\n", pv);
                    _snwprintf(key, 128, L"\\StringFileInfo\\%04x%04x\\CompanyName",
                               tb[0].lang, tb[0].code);
                    if (VerQueryValueW(buf, key, (void**)&pv, &pl) && pv)
                        printf(" Sirket          : %ls\n", pv);
                }
            }
            if (buf) HeapFree(GetProcessHeap(), 0, buf);
        } else {
            printf(" (surum bilgisi okunamadi: %lu)\n", GetLastError());
        }
    } else {
        printf(" vmware-vmx.exe bulunamadi (VM calismiyor olabilir)\n");
    }

    // vmrun yolu
    wchar_t vmrun[VG_PATH_LEN] = L"";
    if (vmxPath[0]) {
        wchar_t dir[VG_PATH_LEN];
        wcscpy_s(dir, VG_PATH_LEN, vmxPath);
        wchar_t* slash = wcsrchr(dir, L'\\');
        if (slash) { *slash = 0; _snwprintf(vmrun, VG_PATH_LEN, L"%s\\vmrun.exe", dir); }
        if (vmrun[0] && GetFileAttributesW(vmrun) != INVALID_FILE_ATTRIBUTES)
            printf(" vmrun           : %ls\n", vmrun);
        else vmrun[0] = 0;
    }

    // host OS
    OSVERSIONINFOW ov; ZeroMemory(&ov, sizeof(ov)); ov.dwOSVersionInfoSize = sizeof(ov);
    typedef NTSTATUS (WINAPI *RtlGetVersionPtr)(PRTL_OSVERSIONINFOW);
    RtlGetVersionPtr rgv = (RtlGetVersionPtr)GetProcAddress(
        GetModuleHandleW(L"ntdll.dll"), "RtlGetVersion");
    if (rgv && rgv(&ov) == 0)
        printf(" Host OS         : Windows %lu.%lu (build %lu)\n",
               ov.dwMajorVersion, ov.dwMinorVersion, ov.dwBuildNumber);
    SYSTEM_INFO si; GetSystemInfo(&si);
    printf(" Host CPU        : %s, %u cekirdek\n",
           si.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_AMD64 ? "x64" : "?",
           si.dwNumberOfProcessors);
    MEMORYSTATUSEX ms; ms.dwLength = sizeof(ms);
    if (GlobalMemoryStatusEx(&ms))
        printf(" Host RAM        : %.1f GB (%.0f%% kullanmda)\n",
               ms.ullTotalPhys / 1073741824.0, ms.dwMemoryLoad * 1.0);
    printf("=============================================================\n");
    return 0;
}

// ---------------------------------------------------------------------------
// host süreç listesi + komut satırı (vmware-vmx -> .vmx eşlemesi)
// ---------------------------------------------------------------------------
struct HostProc { DWORD pid; wchar_t name[64]; wchar_t cmd[1024]; };

static bool hostReadCmdline(DWORD pid, wchar_t* out, size_t cap)
{
    out[0] = 0;
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!h) return false;
    typedef LONG (WINAPI *NtQIPPtr)(HANDLE, int, PVOID, ULONG, PULONG);
    static NtQIPPtr ntQIP = (NtQIPPtr)GetProcAddress(GetModuleHandleW(L"ntdll.dll"),
                                                     "NtQueryInformationProcess");
    bool ok = false;
    if (ntQIP) {
        struct { void* Reserved1; void* PebBaseAddress; void* Reserved2[2];
                 ULONG_PTR UniqueProcessId; void* Reserved3; } pbi;
        ULONG rl = 0;
        if (ntQIP(h, 0 /*ProcessBasicInformation*/, &pbi, sizeof(pbi), &rl) == 0 && rl) {
            // PEB -> ProcessParameters (+0x20) -> CommandLine (+0x70, UNICODE_STRING)
            uint64_t pp = 0;
            if (ReadProcessMemory(h, (char*)pbi.PebBaseAddress + 0x20, &pp, 8, NULL) && pp) {
                uint16_t len = 0; uint64_t buf = 0;
                if (ReadProcessMemory(h, (char*)(uintptr_t)pp + 0x70, &len, 2, NULL) &&
                    ReadProcessMemory(h, (char*)(uintptr_t)pp + 0x78, &buf, 8, NULL) &&
                    len && len < 2046 && buf) {
                    SIZE_T rd = 0;
                    if (ReadProcessMemory(h, (void*)(uintptr_t)buf, out, len, &rd) && rd) {
                        out[rd / 2] = 0;
                        ok = true;
                    }
                }
            }
        }
    }
    CloseHandle(h);
    return ok;
}

static int hostListVmx(HostProc* out, int max)
{
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32W pe; ZeroMemory(&pe, sizeof(pe)); pe.dwSize = sizeof(pe);
    int n = 0;
    if (Process32FirstW(snap, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, L"vmware-vmx.exe") == 0 && n < max) {
                out[n].pid = pe.th32ProcessID;
                wcscpy_s(out[n].name, 64, pe.szExeFile);
                hostReadCmdline(pe.th32ProcessID, out[n].cmd, 1024);
                n++;
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return n;
}

// komut satırından .vmx yolunu ayıkla (tırnak içindeki son .vmx argümanı)
static bool extractVmxPath(const wchar_t* cmd, wchar_t* out, size_t cap)
{
    const wchar_t* p = cmd;
    while ((p = wcsstr(p, L".vmx")) != NULL) {
        // geriye doğru ÖNCE tırnak ara (boşluklu yollar için şart),
        // tırnak yoksa boşluğa kadar git
        const wchar_t* q = p;
        while (q > cmd && *q != L'"') q--;
        const wchar_t* s;
        if (*q == L'"') s = q + 1;
        else {
            s = p;
            while (s > cmd && *s != L' ') s--;
            if (*s == L' ') s++;
        }
        size_t len = (size_t)(p - s) + 4;
        if (len > 4 && len < cap) {
            // sürücü harfi doğrulaması (X:\ biçimi)
            if (len > 3 && s[1] == L':' && s[2] == L'\\') {
                wcsncpy_s(out, cap, s, len);
                out[len] = 0;
                return true;
            }
        }
        p += 4;
    }
    return false;
}

// guestOS eşleme (vmx'teki kod -> okunur ad)
static const wchar_t* guestOsName(const wchar_t* code)
{
    struct { const wchar_t* k; const wchar_t* v; } map[] = {
        { L"windows9-64", L"Windows 10 x64" }, { L"windows9", L"Windows 10 x86" },
        { L"windows8-64", L"Windows 8.x x64" }, { L"windows8", L"Windows 8.x x86" },
        { L"windows7-64", L"Windows 7 x64" }, { L"windows7", L"Windows 7 x86" },
        { L"winvista-64", L"Windows Vista x64" }, { L"winxppro", L"Windows XP Pro" },
        { L"ubuntu-64", L"Ubuntu x64" }, { L"centos-64", L"CentOS x64" },
        { L"other-linux", L"Linux (diger)" }, { L"other-64", L"Diger x64" },
    };
    for (int i = 0; i < 12; i++)
        if (_wcsicmp(code, map[i].k) == 0) return map[i].v;
    return NULL;
}

// .vmx dosyasından anahtar oku (guestOS, memsize, displayName)
static bool vmxReadKey(const wchar_t* vmxPath, const wchar_t* key,
                       wchar_t* out, size_t cap)
{
    FILE* f = _wfopen(vmxPath, L"rb");
    if (!f) return false;
    char line[1024];
    wchar_t wline[1024];
    wchar_t wkey[64];
    size_t kl = 0;
    for (const wchar_t* q = key; *q && kl < 63; q++) wkey[kl++] = *q;
    wkey[kl] = 0;
    bool found = false;
    while (fgets(line, sizeof(line), f)) {
        // UTF-8 olabilir: geniş karaktere çevir (ASCII kısmı yeter)
        int i = 0;
        for (; line[i] && i < 1023; i++) {
            unsigned char c = (unsigned char)line[i];
            wline[i] = (c < 0x80) ? (wchar_t)c : L'?';
        }
        wline[i] = 0;
        wchar_t* eq = wcschr(wline, L'=');
        if (!eq) continue;
        *eq = 0;
        // sol tarafı trim
        wchar_t* s = wline;
        while (*s == L' ' || *s == L'\t') s++;
        wchar_t* e = eq - 1;
        while (e > s && (*e == L' ' || *e == L'\t' || *e == L'\r' || *e == L'\n')) *e-- = 0;
        if (_wcsicmp(s, wkey) != 0) continue;
        wchar_t* v = eq + 1;
        while (*v == L' ') v++;
        wchar_t* ve = v + wcslen(v);
        while (ve > v && (*(ve-1) == L'"' || *(ve-1) == L'\r' || *(ve-1) == L'\n' ||
               *(ve-1) == L' ')) *--ve = 0;
        if (*v == L'"') v++;
        wcsncpy_s(out, cap, v, _TRUNCATE);
        found = true;
        break;
    }
    fclose(f);
    return found;
}

// ---------------------------------------------------------------------------
// vms — envanter
// ---------------------------------------------------------------------------
int cmdVms(void)
{
    printf("\n==================== VM ENVANTERI ====================\n");

    // 1) ÇALIŞAN VM'ler (vmware-vmx süreçleri + komut satırları)
    static HostProc hp[16];
    int nRunning = hostListVmx(hp, 16);
    printf(" CALISAN VM'ler (%d):\n", nRunning);
    for (int i = 0; i < nRunning; i++) {
        wchar_t vmx[VG_PATH_LEN] = L"?";
        extractVmxPath(hp[i].cmd, vmx, VG_PATH_LEN);
        wchar_t gos[128] = L"-", mem[32] = L"-";
        if (vmxReadKey(vmx, L"guestOS", gos, 128)) {
            const wchar_t* nice = guestOsName(gos);
            if (nice) wcscpy_s(gos, 128, nice);
        }
        vmxReadKey(vmx, L"memsize", mem, 32);
        printf("  [%d] PID %-6lu %ls\n", i, hp[i].pid, vmx);
        printf("       guestOS=%ls  RAM=%ls MB\n", gos, mem);
    }
    if (!nRunning) printf("  (yok — vmware-vmx calisan surec yok)\n");

    // 2) KAYITLI VM'ler (envanter dosyası)
    wchar_t invPath[VG_PATH_LEN];
    wchar_t appdata[VG_PATH_LEN] = L"";
    if (SHGetFolderPathW(NULL, CSIDL_APPDATA, NULL, 0, appdata) == S_OK) {
        _snwprintf(invPath, VG_PATH_LEN, L"%s\\VMware\\inventory.vmls", appdata);
        FILE* f = _wfopen(invPath, L"rb");
        if (!f) {
            _snwprintf(invPath, VG_PATH_LEN, L"%s\\VMware\\preferences.ini", appdata);
            f = _wfopen(invPath, L"rb");
        }
        printf("\n KAYITLI VM'ler (%ls):\n", f ? L"envanter" : L"envanter yok");
        if (f) {
            char line[2048];
            while (fgets(line, sizeof(line), f)) {
                // "N.config = "..."", "N.DisplayName = "..."" satırlarını eşleştir
                if (!strstr(line, ".config") && !strstr(line, "DisplayName") &&
                    !strstr(line, ".vmx")) continue;
                // UTF-8 -> wchar (pratik ASCII yolu)
                wchar_t w[1024]; int i = 0;
                for (; line[i] && i < 1023; i++) {
                    unsigned char c = (unsigned char)line[i];
                    w[i] = (c < 0x80) ? (wchar_t)c : L'?';
                }
                w[i] = 0;
                wchar_t* eq = wcschr(w, L'=');
                if (!eq) continue;
                *eq = 0;
                wchar_t* v = eq + 1;
                while (*v == L' ') v++;
                wchar_t* ve = v + wcslen(v);
                while (ve > v && (*(ve-1) == L'"' || *(ve-1) == L'\r' || *(ve-1) == L'\n')) *--ve = 0;
                if (*v == L'"') v++;
                if ((wcsstr(w, L".config") || wcsstr(w, L".vmx")) && *v) {
                    // çalışıyor mu? (çalışan vmx komut satırı bu yolu içeriyor mu)
                    bool run = false;
                    for (int r = 0; r < nRunning; r++)
                        if (hp[r].cmd[0] && wcsstr(hp[r].cmd, v)) { run = true; break; }
                    wchar_t gos[128] = L"-", memsz[32] = L"-";
                    if (vmxReadKey(v, L"guestOS", gos, 128)) {
                        const wchar_t* nice = guestOsName(gos);
                        if (nice) wcscpy_s(gos, 128, nice);
                    }
                    vmxReadKey(v, L"memsize", memsz, 32);
                    printf("  %ls  [%s]  guestOS=%ls RAM=%ls MB\n",
                           v, run ? "CALISIYOR" : "kapali", gos, memsz);
                }
            }
            fclose(f);
        } else {
            printf("  (inventory.vmls bulunamadi)\n");
        }
    }
    printf("======================================================\n");
    return 0;
}

// ---------------------------------------------------------------------------
// vmstart / vmstop — vmrun sarmalayıcı
// ---------------------------------------------------------------------------
static int runVmrun(const wchar_t* args)
{
    // vmrun yolunu bul: klasik kurulum + PATH
    wchar_t vmrun[VG_PATH_LEN] = L"";
    static const wchar_t* guesses[] = {
        L"C:\\Program Files (x86)\\VMware\\VMware Workstation\\vmrun.exe",
        L"C:\\Program Files\\VMware\\VMware Workstation\\vmrun.exe",
    };
    for (int i = 0; i < 2; i++)
        if (GetFileAttributesW(guesses[i]) != INVALID_FILE_ATTRIBUTES) {
            wcscpy_s(vmrun, VG_PATH_LEN, guesses[i]);
            break;
        }
    if (!vmrun[0]) { printf("[VM] vmrun.exe bulunamadi\n"); return 1; }

    wchar_t cmd[2048];
    _snwprintf(cmd, 2048, L"\"%s\" %ls", vmrun, args);

    STARTUPINFOW si; ZeroMemory(&si, sizeof(si)); si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    PROCESS_INFORMATION pi; ZeroMemory(&pi, sizeof(pi));
    // çıktıyı yakalamak için pipe
    HANDLE rPipe = NULL, wPipe = NULL;
    SECURITY_ATTRIBUTES sa; sa.nLength = sizeof(sa); sa.bInheritHandle = TRUE; sa.lpSecurityDescriptor = NULL;
    CreatePipe(&rPipe, &wPipe, &sa, 0);
    SetHandleInformation(rPipe, HANDLE_FLAG_INHERIT, 0);
    si.hStdOutput = wPipe; si.hStdError = wPipe; si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);

    if (!CreateProcessW(NULL, cmd, NULL, NULL, TRUE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
        printf("[VM] vmrun baslatilamadi (%lu)\n", GetLastError());
        CloseHandle(rPipe); CloseHandle(wPipe);
        return 1;
    }
    CloseHandle(wPipe);
    CloseHandle(pi.hThread);

    char buf[4096]; DWORD rd = 0;
    while (ReadFile(rPipe, buf, sizeof(buf) - 1, &rd, NULL) && rd) {
        buf[rd] = 0;
        printf("%s", buf);
    }
    CloseHandle(rPipe);
    WaitForSingleObject(pi.hProcess, 30000);
    DWORD code = 0;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess);
    return (int)code;
}

int cmdVmStart(const wchar_t* vmxPath, int gui)
{
    wchar_t args[1400];
    _snwprintf(args, 1400, L"-T ws start \"%s\" %ls", vmxPath, gui ? L"" : L"nogui");
    printf("[VM] baslatiliyor: %ls\n", vmxPath);
    return runVmrun(args);
}

int cmdVmStop(const wchar_t* vmxPath, int hard)
{
    wchar_t args[1400];
    _snwprintf(args, 1400, L"-T ws stop \"%s\" %ls", vmxPath, hard ? L"hard" : L"soft");
    printf("[VM] durduruluyor: %ls (%s)\n", vmxPath, hard ? "hard" : "soft");
    return runVmrun(args);
}

int cmdVmSuspend(const wchar_t* vmxPath)
{
    wchar_t args[1400];
    _snwprintf(args, 1400, L"-T ws suspend \"%s\"", vmxPath);
    printf("[VM] askiya aliniyor: %ls\n", vmxPath);
    return runVmrun(args);
}
