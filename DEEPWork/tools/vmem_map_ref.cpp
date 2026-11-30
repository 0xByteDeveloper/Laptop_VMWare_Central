// ============================================================================
//  vmem_map_ref.cpp — vmware-vmx sürecindeki .vmem bölgesini KESİN yöntemle
//  bulan referans araç (LeechCore device_vmware.c tekniğinin, depomuzun
//  okuma/yazma alışkanlıklarıyla birleşmiş hali).
//
//  Neden bu var? (DEEPWork 02 §1, 04 §1)
//    Depodaki vg_vmem bölgeyi "büyük PAGE_READWRITE bölgesi tara" heuristiği
//    ile buluyor. LeechCore'un resmi yöntemi KESİNDİR: bölgenin arkasındaki
//    DOSYA ADI '.vmem' ile biter (GetMappedFileNameW) → yanlış bölge imkânsız.
//    Ayrıca 3–4 GB konuk bellek deliği (MMIO) haritaya açıkça işlenir:
//       GPA [0, 0xC0000000)          -> bölge + GPA
//       GPA [0x100000000, üst)        -> bölge + 0xC0000000 + (GPA-0x100000000)
//
//  Kullanım (host, ADMIN):
//    vmem_map_ref.exe                    -> vmx listesi + bölge bilgisi
//    vmem_map_ref.exe <pid> hexdump <gpa> <uzunluk>
//    vmem_map_ref.exe <pid> write  <gpa> <hexbaytlar>
//    vmem_map_ref.exe <pid> write32 <gpa> <değer>
//
//  Derleme (mingw, statik):
//    x86_64-w64-mingw32-g++-posix -std=c++17 -O2 -o vmem_map_ref.exe \
//        vmem_map_ref.cpp -static -lpsapi
//
//  NOT: Eğitim/araştırma amaçlı referans koddur; depodaki vmxgate'ın
//  yerine geçmez — onun DTB sayfa gezintisi/EPROCESS kalibrasyonu yoktur.
// ============================================================================
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <psapi.h>
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "psapi.lib")   // (mingw'de -lpsapi yeterli)

// ----------------------------------------------------------- ayrıcalık ---
static bool EnableSeDebugPrivilege()
{
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(),
                          TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok))
        return false;
    LUID luid;
    if (!LookupPrivilegeValueW(nullptr, SE_DEBUG_NAME, &luid)) {
        CloseHandle(tok); return false;
    }
    TOKEN_PRIVILEGES tp{};
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Luid = luid;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    BOOL ok = AdjustTokenPrivileges(tok, FALSE, &tp, sizeof tp, nullptr, nullptr)
              && GetLastError() != ERROR_NOT_ALL_ASSIGNED;
    CloseHandle(tok);
    return !!ok;
}

// --------------------------------------------------- vmx süreçlerini bul ---
struct VmxEntry { DWORD pid; std::wstring exe; };

static void ListVmxProcesses(std::vector<VmxEntry>& out)
{
    DWORD pids[1024], needed = 0;
    if (!EnumProcesses(pids, sizeof pids, &needed)) return;
    for (DWORD i = 0; i < needed / sizeof DWORD; i++) {
        HANDLE h = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ,
                                FALSE, pids[i]);
        if (!h) continue;
        WCHAR path[MAX_PATH]{};
        if (GetModuleFileNameExW(h, nullptr, path, MAX_PATH) &&
            wcsstr(path, L"vmware-vmx.exe")) {
            out.push_back({pids[i], path});
        }
        CloseHandle(h);
    }
}

// ---------------------------------------------------- .vmem bölgesi bul ---
// LeechCore DeviceVMWare_Open_GetRange birebir mantığı:
//   - MEM_COMMIT, PAGE_READWRITE (State & Protect & AllocationProtect)
//   - boyut [0x1000000, 0x10000000000]
//   - GetMappedFileNameW -> ada '.vmem' ile bitiyor
// Bölge VA'sı doğrudan konuk GPA 0'ın karşılığıdır.
struct VmemRegion { uint64_t va; uint64_t size; std::wstring file; };

static bool FindVmemRegion(HANDLE hProcess, VmemRegion& out)
{
    MEMORY_BASIC_INFORMATION bi{};
    for (uint64_t va = 0;
         VirtualQueryEx(hProcess, (LPCVOID)va, &bi, sizeof bi);
         va = (uint64_t)bi.BaseAddress + bi.RegionSize) {
        if ((uint64_t)bi.BaseAddress > 0x00006fffffffffffULL) break;
        if ((uintptr_t)bi.BaseAddress != (uintptr_t)bi.AllocationBase) continue;
        if (bi.RegionSize < 0x01000000 || bi.RegionSize > 0x10000000000ULL) continue;
        if (bi.State != MEM_COMMIT || bi.Protect != PAGE_READWRITE ||
            bi.AllocationProtect != PAGE_READWRITE) continue;
        WCHAR name[MAX_PATH + 1]{};
        DWORD n = GetMappedFileNameW(hProcess, bi.BaseAddress, name, MAX_PATH);
        if (!n || n < 42 || _wcsicmp(L".vmem", name + n - 5) != 0) continue;
        out.va   = (uint64_t)bi.BaseAddress;
        out.size = bi.RegionSize;
        out.file = name;
        return true;
    }
    return false;
}

// --------------------------------------------------------- GPA çevirisi ---
// 3–4 GB deliği: konuk GPA 0xC0000000..0x100000000 host'ta EŞLENMEMİŞTİR.
struct GpaMap {
    uint64_t va0;      // GPA 0'ın host VA'sı
    uint64_t sizeLo;   // [0, sizeLo)            -> va0 + gpa        (sizeLo<=0xC0000000)
    uint64_t sizeHi;   // [0x100000000, +sizeHi) -> va0 + sizeLo + (gpa-0x100000000)
    bool     ok;
    uint64_t toHostVa(uint64_t gpa, uint64_t len) const {
        if (gpa < sizeLo) {
            if (gpa + len > sizeLo) return 0;               // deliğe taşma
            return va0 + gpa;
        }
        if (gpa >= 0x100000000ULL && gpa - 0x100000000ULL + len <= sizeHi)
            return va0 + sizeLo + (gpa - 0x100000000ULL);
        return 0;
    }
};

static GpaMap BuildMap(const VmemRegion& r)
{
    GpaMap m{ r.va, r.size, 0, false };
    if (r.size <= 0xC0000000ULL) {           // küçük VM: delik yok
        m.sizeLo = r.size; m.sizeHi = 0; m.ok = r.size > 0;
        return m;
    }
    m.sizeLo = 0xC0000000ULL;
    m.sizeHi = r.size - 0xC0000000ULL;
    m.ok = true;
    return m;
}

// ------------------------------------------------------------- r/w sarıcı ---
static bool Rd(HANDLE h, uint64_t gpa, void* buf, uint32_t len, const GpaMap& m)
{
    uint64_t va = m.toHostVa(gpa, len);
    return va && ReadProcessMemory(h, (LPCVOID)va, buf, len, nullptr);
}
static bool Wr(HANDLE h, uint64_t gpa, const void* buf, uint32_t len, const GpaMap& m)
{
    uint64_t va = m.toHostVa(gpa, len);
    return va && WriteProcessMemory(h, (LPVOID)va, buf, len, nullptr);
}

static void Hexdump(uint64_t base, const uint8_t* p, uint32_t n)
{
    for (uint32_t i = 0; i < n; i += 16) {
        printf("  %012llX  ", (unsigned long long)(base + i));
        for (uint32_t j = 0; j < 16; j++) {
            if (i + j < n) printf("%02X ", p[i + j]);
            else printf("   ");
            if (j == 7) putchar(' ');
        }
        printf(" |");
        for (uint32_t j = 0; j < 16 && i + j < n; j++)
            putchar(p[i + j] >= 0x20 && p[i + j] < 0x7F ? p[i + j] : '.');
        printf("|\n");
    }
}

// ------------------------------------------------------------------- main ---
int wmain(int argc, wchar_t** argv)
{
    if (!EnableSeDebugPrivilege())
        printf("[!] SeDebugPrivilege alinamadi (admin?) — devam deneniyor\n");

    std::vector<VmxEntry> vmxs;
    ListVmxProcesses(vmxs);
    if (vmxs.empty()) { printf("[-] calisan vmware-vmx.exe yok\n"); return 1; }

    printf("[i] vmware-vmx surecleri:\n");
    for (auto& v : vmxs) printf("    PID %lu  %ls\n", v.pid, v.exe.c_str());

    DWORD pid = (argc >= 2) ? (DWORD)wcstoul(argv[1], nullptr, 10) : vmxs[0].pid;

    HANDLE h = OpenProcess(PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION |
                           PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!h) { printf("[-] OpenProcess(%lu) hatasi %lu\n", pid, GetLastError()); return 1; }

    VmemRegion r{};
    if (!FindVmemRegion(h, r)) {
        printf("[-] PID %lu icinde .vmem bolgesi bulunamadi "
               "(VM kapali / TPM'li / yetki yok)\n", pid);
        CloseHandle(h); return 1;
    }
    GpaMap m = BuildMap(r);
    printf("[+] PID %lu: .vmem bolgesi VA=0x%llX boyut=%llu MB dosya=%ls\n",
           pid, (unsigned long long)r.va, r.size >> 20, r.file.c_str());
    printf("    GPA haritasi: lo=%llX hi=%llu (3-4GB delik islenmis)\n",
           (unsigned long long)m.sizeLo, (unsigned long long)m.sizeHi);

    if (argc >= 4 && !wcscmp(argv[2], L"hexdump")) {
        uint64_t gpa = wcstoull(argv[3], nullptr, 16);
        uint32_t len = (argc >= 5) ? (uint32_t)wcstoul(argv[4], nullptr, 10) : 64;
        std::vector<uint8_t> buf(len);
        if (Rd(h, gpa, buf.data(), len, m)) Hexdump(gpa, buf.data(), len);
        else printf("[-] okunamadi (GPA delikte mi?)\n");
    } else if (argc >= 5 && !wcscmp(argv[2], L"write")) {
        uint64_t gpa = wcstoull(argv[3], nullptr, 16);
        std::vector<uint8_t> bytes;
        for (wchar_t* p = argv[4]; *p && p[1]; p += 2) {
            wchar_t hex[3] = {p[0], p[1], 0};
            bytes.push_back((uint8_t)wcstoul(hex, nullptr, 16));
        }
        if (Wr(h, gpa, bytes.data(), (uint32_t)bytes.size(), m)) {
            printf("[+] %zu bayt yazildi GPA=%llX\n", bytes.size(),
                   (unsigned long long)gpa);
            std::vector<uint8_t> back(bytes.size());
            Rd(h, gpa, back.data(), (uint32_t)bytes.size(), m);
            Hexdump(gpa, back.data(), (uint32_t)bytes.size());
        } else printf("[-] yazilamadi\n");
    } else {
        printf("[i] ornek: %ls %lu hexdump 1000 40   (GPA 0x1000'den 64 bayt)\n"
               "         %ls %lu write 1000 4D5A9000\n", argv[0], pid, argv[0], pid);
    }
    CloseHandle(h);
    return 0;
}
