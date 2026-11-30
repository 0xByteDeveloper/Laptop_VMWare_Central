// ============================================================================
//  zguest_ps.cpp — ZaiBridge VMware Konuk Surec Tarayici (guest process list)
//
//  Amac: VMware Workstation'da calisan sanal makinenin (guest) surec listesini
//  ve PID listesini cekmek. Iki yol:
//
//   1) .vmem EPROCESS taramasi (varsayilan, PAROLA GEREKMEZ):
//      VMware, konuk fiziksel RAM'ini VM klasorundeki <ad>-<hash>.vmem
//      dosyasinda tutar. Windows kernel'de her EPROCESS nesnesi "Proc"
//      havuz etiketiyle (pool tag) ayrilir. Fiziksel bellekte "Proc"
//      etiketleri taranir; her aday blok icin UniqueProcessId ve
//      ImageFileName ofsetleri AMPRIK olarak (oylama + dogrulama ile)
//      kesfedilir — sabit ofset varsayimi yok, farkli Win10 surumlerinde
//      de calisir. Dogrulama: PID kucuk tamsayi + ActiveProcessLinks
//      cifti cekirdek isaretcisi + PID=4 olan blokta isim "System".
//
//   2) vmrun listProcessesInGuest (--vmrun KULLANICI SIFRE):
//      VMware Tools calisiyorsa konuk kimlik bilgisiyle tam liste
//      (pid, owner, cmd, start).
//
//  Ayrica host tarafinda vmware-vmx.exe PID + process handle degeri ve
//  VMware arayuz penceresinin HWND bilgisi basilir.
//
//  Derleme (MinGW-w64):
//    x86_64-w64-mingw32-g++-posix -std=c++17 -O2 -o zguest_ps.exe \
//        zguest_ps.cpp -static
//
//  Kullanim:
//    zguest_ps.exe                     → varsayilan .vmem otomatik bul + tara
//    zguest_ps.exe --vmem <dosya>      → belirli .vmem dosyasini tara
//    zguest_ps.exe --vmx <dosya>       → vmx'in klasorundeki en guncel .vmem
//    zguest_ps.exe --vmrun U S         → vmrun ile tam liste (Tools + kimlik)
//    zguest_ps.exe --json              → JSON cikti
//    zguest_ps.exe --csv <dosya>       → CSV yaz
//    zguest_ps.exe --filter svchost    → isim filtresi
// ============================================================================

#include <windows.h>
#include <tlhelp32.h>
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <cstdlib>
#include <string>
#include <vector>
#include <map>
#include <set>
#include <algorithm>

// ---------------------------------------------------------------- yardimci -
static std::string wideToUtf8(const std::wstring& w) {
    if (w.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(),
                                nullptr, 0, nullptr, nullptr);
    std::string s((size_t)n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(),
                        &s[0], n, nullptr, nullptr);
    return s;
}
static std::wstring utf8ToWide(const std::string& s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(),
                                nullptr, 0);
    std::wstring w((size_t)n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(),
                        &w[0], n);
    return w;
}
static double nowSec() {
    LARGE_INTEGER f, c; QueryPerformanceFrequency(&f); QueryPerformanceCounter(&c);
    return (double)c.QuadPart / (double)f.QuadPart;
}

// ------------------------------------------------------- host VMware bilgisi
struct HostInfo {
    DWORD vmxPid = 0;      HANDLE vmxHandle = nullptr;
    std::vector<DWORD> vmxPids;    // tum vmware-vmx.exe surecleri
    DWORD uiPid = 0;       HWND  uiHwnd = nullptr;
    char uiClass[64] = ""; char uiTitle[128] = "";
    std::string wsDir;     // Workstation kurulum klasoru
};
static HostInfo gatherHostInfo() {
    HostInfo h;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32W pe; pe.dwSize = sizeof pe;
        if (Process32FirstW(snap, &pe)) {
            do {
                if (!_wcsicmp(pe.szExeFile, L"vmware-vmx.exe")) {
                    h.vmxPids.push_back(pe.th32ProcessID);
                    if (!h.vmxPid) h.vmxPid = pe.th32ProcessID;
                }
                if (!_wcsicmp(pe.szExeFile, L"vmware.exe") && !h.uiPid)
                    h.uiPid = pe.th32ProcessID;
            } while (Process32NextW(snap, &pe));
        }
        CloseHandle(snap);
    }
    if (h.vmxPid) {
        h.vmxHandle = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION,
                                  FALSE, h.vmxPid);
        if (!h.vmxHandle)
            h.vmxHandle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,
                                      FALSE, h.vmxPid);
    }
    if (h.vmxPid) {
        // vmx yolu -> Workstation klasoru (...\x64\vmware-vmx.exe -> ust klasor)
        HANDLE p = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, h.vmxPid);
        if (p) {
            wchar_t buf[MAX_PATH] = L"";
            DWORD n = MAX_PATH;
            if (QueryFullProcessImageNameW(p, 0, buf, &n)) {
                std::wstring path(buf, n);
                size_t p1 = path.find_last_of(L"\\/");
                if (p1 != std::wstring::npos) {          // x64\ klasorunu atla
                    std::wstring dir = path.substr(0, p1);
                    size_t p2 = dir.find_last_of(L"\\/");
                    if (p2 != std::wstring::npos)
                        h.wsDir = wideToUtf8(dir.substr(0, p2));
                }
            }
            CloseHandle(p);
        }
    }
    // VMware arayuz penceresi (UI pid'ine ait gorunur ust seviye pencere)
    struct Ctx { HostInfo* h; HWND best; } ctx { &h, nullptr };
    EnumWindows([](HWND hwnd, LPARAM lp) -> BOOL {
        Ctx* c = (Ctx*)lp;
        DWORD pid = 0; GetWindowThreadProcessId(hwnd, &pid);
        if (pid != c->h->uiPid || !IsWindowVisible(hwnd)) return TRUE;
        wchar_t cls[64] = L"", ttl[128] = L"";
        GetClassNameW(hwnd, cls, 64); GetWindowTextW(hwnd, ttl, 128);
        // VMUIFrame asil cerceve; yoksa ilk gorunur pencere
        if (!c->best || wcscmp(cls, L"VMUIFrame") == 0) {
            c->best = hwnd;
            WideCharToMultiByte(CP_UTF8, 0, cls, -1, c->h->uiClass, 64, 0, 0);
            WideCharToMultiByte(CP_UTF8, 0, ttl, -1, c->h->uiTitle, 128, 0, 0);
        }
        return TRUE;
    }, (LPARAM)&ctx);
    h.uiHwnd = ctx.best;
    return h;
}

// ------------------------------------------------------------- .vmem bulma -
static bool newestVmemInDirReal(const std::wstring& dir, std::wstring& out) {
    WIN32_FIND_DATAW fd; std::wstring pat = dir + L"\\*.vmem";
    HANDLE f = FindFirstFileW(pat.c_str(), &fd);
    if (f == INVALID_HANDLE_VALUE) return false;
    ULONGLONG best = 0; bool ok = false;
    do {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        ULONGLONG t = ((ULONGLONG)fd.ftLastWriteTime.dwHighDateTime << 32)
                    | fd.ftLastWriteTime.dwLowDateTime;
        if (!ok || t > best) { best = t; out = dir + L"\\" + fd.cFileName; ok = true; }
    } while (FindNextFileW(f, &fd));
    FindClose(f);
    return ok;
}

static bool findDefaultVmem(std::wstring& out) {
    wchar_t prof[MAX_PATH] = L"";
    if (!GetEnvironmentVariableW(L"USERPROFILE", prof, MAX_PATH)) return false;
    const wchar_t* roots[] = { L"\\Documents\\Virtual Machines",
                               L"\\Documents\\VirtualMachines" };
    for (auto r : roots) {
        std::wstring base = std::wstring(prof) + r;
        WIN32_FIND_DATAW fd;
        std::wstring pat = base + L"\\*";
        HANDLE f = FindFirstFileW(pat.c_str(), &fd);
        if (f == INVALID_HANDLE_VALUE) continue;
        do {
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L".."))
                    continue;
                if (newestVmemInDirReal(base + L"\\" + fd.cFileName, out))
                    { FindClose(f); return true; }
            }
        } while (FindNextFileW(f, &fd));
        FindClose(f);
    }
    return false;
}

// ============================================================================
//  BOLUM 1 — .vmem EPROCESS tarayici (ampirik ofset kesfi)
// ============================================================================

struct Block {                 // "Proc" etiketinden itibaren 0x800 baytlik pencere
    uint64_t fileOff;          // etiketin dosya icindeki mutlak ofseti
    std::vector<uint8_t> data; // [etiket, etiket+0x800)
};

static bool isKernelPtr(uint64_t v) {           // Win10 x64 cekirdek isaretcisi
    return (v >> 48) == 0xFFFF && (v & 0xFFFF) != 0;
}
static bool isPlausiblePid(uint64_t v) {
    return v <= 0x40000;                        // PID'ler kucuk; 0 = Idle
}
static size_t nameLenAt(const uint8_t* p) {     // gecerli ImageFileName ise uzunluk
    size_t n = 0;
    while (n < 15) {
        uint8_t c = p[n];
        if (c == 0) break;
        if (c < 0x20 || c > 0x7E) return 0;     // yazdirilabilir degil
        n++;
    }
    if (n == 0) return 0;
    if (n == 15) return 15;                     // tam dolu olabilir
    return n;                                   // n<15 ve p[n]==0
}

// .vmem dosyasini parca parca oku, "Proc" etiketli bloklari topla
static bool collectBlocks(const std::wstring& vmem, std::vector<Block>& blocks,
                          uint64_t& fileSize, std::string& err) {
    HANDLE f = CreateFileW(vmem.c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) {
        err = "vmem acilamadi (err=" + std::to_string(GetLastError()) + ") — VM kilitli olabilir";
        return false;
    }
    LARGE_INTEGER sz{};
    GetFileSizeEx(f, &sz); fileSize = (uint64_t)sz.QuadPart;
    const uint64_t CH = 8ull * 1024 * 1024;     // 8 MiB parca
    const uint64_t WINDOW = 0x800;              // blok penceresi
    const uint64_t STEP  = CH;                  // pencerelerin tam kapsanmasi icin
    std::vector<uint8_t> buf((size_t)(CH + WINDOW));
    uint64_t base = 0;
    while (base < fileSize) {
        uint64_t want = std::min(CH + WINDOW, fileSize - base);
        DWORD got = 0;
        OVERLAPPED ov{}; ov.Offset = (DWORD)(base & 0xFFFFFFFF);
        ov.OffsetHigh = (DWORD)(base >> 32);
        if (!ReadFile(f, buf.data(), (DWORD)want, &got, &ov) || got == 0) break;
        // "Proc" etiketi taramasi (8 hizali havuz basliglari)
        for (DWORD i = 0; i + 12 <= got; i++) {
            if (buf[i] == 'P' && buf[i+1] == 'r' && buf[i+2] == 'o' && buf[i+3] == 'c') {
                uint64_t abs = base + i;
                if (((abs - 0x0C) & 7) != 0) continue;      // havuz basligi 8 hizali
                if (i + WINDOW > got) continue;              // pencere tam degil
                Block b; b.fileOff = abs;
                b.data.assign(buf.begin() + i, buf.begin() + i + (size_t)WINDOW);
                blocks.push_back(std::move(b));
            }
        }
        if (base + STEP >= fileSize) break;
        base += STEP;
    }
    CloseHandle(f);
    return true;
}

// vmware-vmx.exe icindeki buyuk bellek bolgelerini (canli konuk RAM'i)
// ReadProcessMemory ile tarar — snapshot dosyasi bayat olabilir, bu kaynak
// her zaman GUNCELDIR.
static void scanVmxRegion(HANDLE hProc, uint64_t base, uint64_t size,
                          std::vector<Block>& blocks, uint64_t& scanned) {
    const uint64_t CH = 8ull << 20, WINDOW = 0x800;
    std::vector<uint8_t> buf;
    uint64_t off = 0;
    while (off < size) {
        uint64_t want = std::min(CH + WINDOW, size - off);
        buf.resize((size_t)want);
        SIZE_T got = 0;
        if (!ReadProcessMemory(hProc, (LPCVOID)(base + off), buf.data(),
                               (SIZE_T)want, &got) || got < 0x1000) {
            // bolge ici kismi okuma hatalari: 1MB dilimlerle atla
            got = 0;
            for (uint64_t s = 0; s < want; ) {
                uint64_t piece = std::min<uint64_t>(1ull << 20, want - s);
                SIZE_T pg = 0;
                if (ReadProcessMemory(hProc, (LPCVOID)(base + off + s),
                                      buf.data() + s, (SIZE_T)piece, &pg) && pg)
                    got += pg;
                else
                    memset(buf.data() + s, 0, (size_t)piece);
                s += piece;
            }
            if (got < 0x1000) { off += CH; continue; }
        }
        scanned += got;
        for (uint64_t i = 0; i + 12 <= got; i++) {
            if (buf[i]=='P' && buf[i+1]=='r' && buf[i+2]=='o' && buf[i+3]=='c') {
                uint64_t abs = base + off + i;
                if (((abs - 0x0C) & 7) != 0) continue;
                if (i + WINDOW > got) continue;
                Block b; b.fileOff = abs;
                b.data.assign(buf.begin() + i, buf.begin() + i + (size_t)WINDOW);
                blocks.push_back(std::move(b));
            }
        }
        if (off + CH >= size) break;
        off += CH;
    }
}

struct ScanResult {
    bool ok = false;
    std::string why;
    long long pidOffFromTag = -1, nameOffFromTag = -1;   // kesfedilen ofsetler
    std::vector<std::pair<uint32_t, std::string>> procs; // (pid, isim)
    size_t tagHits = 0, blocksUsed = 0;
};

// Oylama: D = etikete gore UniqueProcessId ofseti
// Kosul: u64@D makul PID && u64@D+8 && u64@D+16 cekirdek isaretcisi
static ScanResult analyze(std::vector<Block>& blocks) {
    ScanResult R; R.tagHits = blocks.size();
    if (blocks.size() < 16) { R.why = "yetersiz 'Proc' etiketi (" +
                             std::to_string(blocks.size()) + ") — vmem konuk RAM'i mi?";
                             return R; }
    const uint64_t DMAX = 0x600, FMIN = 0x100, FMAX = 0x780;

    // --- 1. asama: PID ofseti (D) adaylari + uyumlu blok listeleri ---
    // NOT: adaylarin buyuk cogunlugu metin gurultusudur ("Process" vb.); bu
    // yuzden esikler TOPLAM blok sayisina gore degil mutlak oya ve capraz
    // dogrulamalara gore kurulur.
    std::vector<std::pair<int, uint64_t>> byVotes;     // (oy, D)
    std::vector<std::vector<size_t>> byVotesIdx;       // uyumlu blok indeksleri
    // NOT2: D taramasi 4 bayt adimli — gercek dizilimde PID etikete gore
    // 4 (mod 8) ofsetinde duser (havuz basligi 16 hizali, govde +0x34, PID
    // govde+0x2E0). Adim 8 olsa bu sinifi tamamen kacirirdik.
    for (uint64_t d = 0x7C; d + 24 <= DMAX; d += 4) {
        std::vector<size_t> idx;
        for (size_t bi = 0; bi < blocks.size(); bi++) {
            uint64_t pid, l1, l2;
            memcpy(&pid, blocks[bi].data.data() + d, 8);
            memcpy(&l1,  blocks[bi].data.data() + d + 8, 8);
            memcpy(&l2,  blocks[bi].data.data() + d + 16, 8);
            if (isPlausiblePid(pid) && isKernelPtr(l1) && isKernelPtr(l2)) idx.push_back(bi);
        }
        if (idx.size() >= 10) { byVotes.push_back({ (int)idx.size(), d });
                                byVotesIdx.push_back(std::move(idx)); }
    }
    std::vector<size_t> order(byVotes.size());
    for (size_t i = 0; i < order.size(); i++) order[i] = i;
    std::sort(order.begin(), order.end(), [&](size_t a, size_t b){
        return byVotes[a].first > byVotes[b].first; });

    long long bestD = -1, bestF = -1;

    // --- 0. asama (ANA YOL): System cangasi — (D,F) ciftini dogrudan bul ---
    // Gercek System EPROCESS: isim "System" ve oncesinde ~0x168 bayt once
    // PID=4 + cift cekirdek isaretcisi (ActiveProcessLinks). Bu komsuluk
    // metin gurultusunda olusmaz; (D,F) ciftini tartismasiz verir.
    {
        std::map<std::pair<uint64_t,uint64_t>, int> pairs;
        for (auto& b : blocks) {
            for (uint64_t f = 0x100; f + 16 < 0x760; f++) {
                if (nameLenAt(b.data.data() + f) != 6
                    || memcmp(b.data.data() + f, "System", 6) != 0) continue;
                uint64_t q0 = f >= 0x250 ? f - 0x250 : 0;
                for (uint64_t q = q0; q + 24 <= f - 0x60; q += 4) {
                    uint64_t v, l1, l2;
                    memcpy(&v,  b.data.data() + q, 8);
                    memcpy(&l1, b.data.data() + q + 8, 8);
                    memcpy(&l2, b.data.data() + q + 16, 8);
                    if (v == 4 && isKernelPtr(l1) && isKernelPtr(l2)) {
                        pairs[{ q, f }]++;
                        break;   // blok basina ilk gecerli q yeter
                    }
                }
            }
        }
        // Havuz hizalama siniflari (8/16 bayt) tum govdeyi +/-8 kaydirir.
        // Her blok uc kaydirma ile denenir, ilk tutan kabul edilir — boylece
        // iki hizalama sinifindan gelen EPROCESS'ler tek listede birlesir.
        auto extract = [&](const Block& b, uint64_t d, uint64_t f,
                           uint32_t& pid, std::string& nm) -> bool {
            const int SH[3] = { 0, -8, 8 };               // once ayni hizalama
            for (int si = 0; si < 3; si++) {
                int sh = SH[si];
                if (sh < 0 && (d < 8 || f < 8)) continue;
                uint64_t dd = (uint64_t)((int64_t)d + sh);
                uint64_t ff = (uint64_t)((int64_t)f + sh);
                if (dd < 0x40 || ff + 16 > 0x7F0) continue;
                uint64_t p, l1, l2;
                memcpy(&p,  b.data.data() + dd, 8);
                memcpy(&l1, b.data.data() + dd + 8, 8);
                memcpy(&l2, b.data.data() + dd + 16, 8);
                if (!isPlausiblePid(p) || !isKernelPtr(l1) || !isKernelPtr(l2)) continue;
                size_t L = nameLenAt(b.data.data() + ff);
                if (L == 0) continue;
                pid = (uint32_t)p;
                nm.assign((char*)b.data.data() + ff, L);
                return true;
            }
            return false;
        };
        for (auto& kv : pairs) {
            if (kv.second < 1) continue;
            uint64_t d = kv.first.first, f = kv.first.second;
            std::map<uint32_t, std::string> uni;
            for (auto& b : blocks) {
                uint32_t p; std::string nm;
                if (!extract(b, d, f, p, nm)) continue;
                auto it = uni.find(p);
                if (it == uni.end()) uni[p] = nm;
                else if (it->second.empty()) it->second = nm;
            }
            bool hasSys = false;
            for (auto& kv2 : uni)
                if (kv2.first == 4 && _stricmp(kv2.second.c_str(), "System") == 0)
                    { hasSys = true; break; }
            if (hasSys && uni.size() >= 8) {
                for (auto& kv2 : uni) R.procs.push_back({ kv2.first, kv2.second });
                std::sort(R.procs.begin(), R.procs.end());
                R.pidOffFromTag = (long long)d; R.nameOffFromTag = (long long)f;
                R.blocksUsed = uni.size(); R.ok = true;
                return R;      // System-cantalı kesin sonuc
            }
        }
    }

    // --- 1. asama (YEDEK): klasik D-oylamasi ---
    for (size_t k = 0; k < order.size() && k < 40 && bestD < 0; k++) {
        uint64_t d = byVotes[order[k]].second;
        auto& dIdx = byVotesIdx[order[k]];
        // --- 2. asama: isim ofseti (F) — SADECE D kosulunu gecen bloklarda ---
        std::vector<std::pair<int, uint64_t>> fVotes;
        for (uint64_t f = FMIN; f + 16 <= FMAX; f++) {
            int nv = 0;
            for (size_t bi : dIdx)
                if (nameLenAt(blocks[bi].data.data() + f) >= 4) nv++;
            if (nv >= 10) fVotes.push_back({ nv, f });
        }
        std::sort(fVotes.begin(), fVotes.end(),
                  [](auto& a, auto& b){ return a.first > b.first; });
        for (size_t fc = 0; fc < fVotes.size() && fc < 12 && bestD < 0; fc++) {
            uint64_t f = fVotes[fc].second;
            // (a) System dogrulamasi: PID=4 blokta isim "System" olmali
            bool sysOk = false;
            for (size_t bi : dIdx) {
                uint64_t pid; memcpy(&pid, blocks[bi].data.data() + d, 8);
                size_t L = nameLenAt(blocks[bi].data.data() + f);
                if (pid == 4 && L > 0) {
                    std::string nm((char*)blocks[bi].data.data() + f, L);
                    if (_stricmp(nm.c_str(), "System") == 0) { sysOk = true; break; }
                }
            }
            if (!sysOk) continue;
            // (b) liste tutarliligi: D+F ile dogrulanan blok sayisi ve .exe orani
            int valid = 0, exeCnt = 0;
            std::map<uint32_t, std::string> uni;
            for (size_t bi : dIdx) {
                size_t L = nameLenAt(blocks[bi].data.data() + f);
                if (L == 0) continue;
                uint64_t pid; memcpy(&pid, blocks[bi].data.data() + d, 8);
                std::string nm((char*)blocks[bi].data.data() + f, L);
                valid++;
                if (nm.size() >= 4 && nm.find(".exe") != std::string::npos) exeCnt++;
                uint32_t p = (uint32_t)pid;
                auto it = uni.find(p);
                if (it == uni.end()) uni[p] = nm;
                else if (it->second.empty()) it->second = nm;
            }
            bool listOk = valid >= 20 && valid * 2 >= (int)dIdx.size()
                       && (exeCnt * 2 >= valid || valid >= 100);
            if (!listOk) continue;
            bestD = (long long)d; bestF = (long long)f;
            for (auto& kv : uni) R.procs.push_back({ kv.first, kv.second });
        }
    }
    if (bestD < 0) {
        char db[512]; int off = snprintf(db, sizeof db,
            "EPROCESS ofsetleri dogrulanamadi (adaylar: ");
        for (size_t k = 0; k < order.size() && k < 5 && off < 400; k++)
            off += snprintf(db + off, sizeof db - off, "D+0x%llX:%d ",
                (unsigned long long)byVotes[order[k]].second,
                byVotes[order[k]].first);
        snprintf(db + off, sizeof db - off, ")");
        R.why = db;
        return R;
    }
    std::sort(R.procs.begin(), R.procs.end());
    R.pidOffFromTag = bestD; R.nameOffFromTag = bestF;
    R.blocksUsed = R.procs.size();
    R.ok = true;
    return R;
}

// Bolge-basi analiz: her bolgeyi ayri tarar, ayri analiz eder; en cok surec
// cikaran bolge kazanisir. (Tek buyuk bolge bayat dosya eslemesi olabilir;
// canli konuk RAM'i kucuk bolgelerde de yayabilir.)
struct VmxScanOut {
    bool ok = false;
    ScanResult best;
    uint64_t bestBase = 0, bestSize = 0, scanned = 0;
    int regions = 0;
    DWORD vmxPidUsed = 0;
};
static VmxScanOut scanVmxProcess(DWORD pid, std::string& err) {
    VmxScanOut out;
    HANDLE hProc = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION,
                               FALSE, pid);
    if (!hProc) {
        hProc = OpenProcess(PROCESS_VM_READ, FALSE, pid);
        if (!hProc) { err = "vmx surec acilamadi (err="
                      + std::to_string(GetLastError()) + ") — yonetici mi?";
                      return out; }
    }
    SYSTEM_INFO si; GetSystemInfo(&si);
    MEMORY_BASIC_INFORMATION mbi;
    const uint64_t MINREG = 1ull * 1024 * 1024;       // 1 MB+ bolgeler
    uint8_t* p = (uint8_t*)si.lpMinimumApplicationAddress;
    while (p < si.lpMaximumApplicationAddress) {
        if (VirtualQueryEx(hProc, p, &mbi, sizeof mbi) == 0) break;
        if (mbi.State == MEM_COMMIT
            && (mbi.Protect & (PAGE_READWRITE | PAGE_EXECUTE_READWRITE
                             | PAGE_WRITECOPY | PAGE_EXECUTE_WRITECOPY))
            && !(mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS))
            && mbi.RegionSize >= MINREG) {
            std::vector<Block> rblocks;
            scanVmxRegion(hProc, (uint64_t)mbi.BaseAddress, mbi.RegionSize,
                          rblocks, out.scanned);
            if (rblocks.size() >= 16) {
                out.regions++;
                ScanResult rr = analyze(rblocks);
                if (rr.ok && rr.procs.size() > out.best.procs.size()) {
                    out.best = rr;
                    out.bestBase = (uint64_t)mbi.BaseAddress;
                    out.bestSize = mbi.RegionSize;
                    out.ok = true;
                }
            }
        }
        uint8_t* next = (uint8_t*)mbi.BaseAddress + mbi.RegionSize;
        if (next <= p) break;
        p = next;
    }
    CloseHandle(hProc);
    if (!out.regions) err = "taranabilir bolge yok (VM calisiyor mu?)";
    return out;
}

// ============================================================================
//  BOLUM 2 — vmrun listProcessesInGuest koprusu
// ============================================================================
struct VmrunRow { uint32_t pid; std::string owner, cmd; long long start; };
static bool runVmrunList(const std::string& wsDir, const std::string& vmx,
                         const std::string& user, const std::string& pass,
                         std::vector<VmrunRow>& rows, std::string& raw,
                         std::string& err) {
    std::wstring cmd = L"\"" + utf8ToWide(wsDir) + L"\\vmrun.exe\" -T ws -gu \""
                     + utf8ToWide(user) + L"\" -gp \"" + utf8ToWide(pass)
                     + L"\" listProcessesInGuest \"" + utf8ToWide(vmx) + L"\"";
    SECURITY_ATTRIBUTES sa { sizeof sa, nullptr, TRUE };
    HANDLE oR = nullptr, oW = nullptr;
    if (!CreatePipe(&oR, &oW, &sa, 0)) { err = "pipe hatasi"; return false; }
    SetHandleInformation(oR, HANDLE_FLAG_INHERIT, 0);
    STARTUPINFOW si{}; si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.hStdOutput = oW; si.hStdError = oW; si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi{};
    std::vector<wchar_t> buf(cmd.begin(), cmd.end()); buf.push_back(0);
    BOOL ok = CreateProcessW(nullptr, buf.data(), nullptr, nullptr, TRUE,
                             CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    CloseHandle(oW);
    if (!ok) { CloseHandle(oR); err = "vmrun baslatilamadi (err="
               + std::to_string(GetLastError()) + ")"; return false; }
    char rb[8192]; DWORD n = 0;
    DWORD t0 = GetTickCount();
    while (GetTickCount() - t0 < 180000) {          // 3 dk ust sinir
        DWORD avail = 0;
        if (!PeekNamedPipe(oR, nullptr, 0, nullptr, &avail, nullptr)) break;
        if (avail > 0) {
            if (!ReadFile(oR, rb, std::min<DWORD>(avail, sizeof rb), &n, nullptr)) break;
            raw.append(rb, n);
        } else {
            if (WaitForSingleObject(pi.hProcess, 200) == WAIT_OBJECT_0) {
                while (PeekNamedPipe(oR, nullptr, 0, nullptr, &avail, nullptr)
                       && avail > 0) {
                    if (!ReadFile(oR, rb, sizeof rb, &n, nullptr)) break;
                    raw.append(rb, n);
                }
                break;
            }
        }
    }
    DWORD code = 0; GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread); CloseHandle(oR);
    if (code != 0) {
        err = "vmrun cikis=" + std::to_string(code) + " — cikti: " + raw.substr(0, 400);
        return false;
    }
    // satirlar: pid=123, owner=X, cmd="...", start=1690000000
    size_t pos = 0;
    while (pos < raw.size()) {
        size_t e = raw.find('\n', pos);
        std::string line = raw.substr(pos, (e == std::string::npos
                                          ? raw.size() : e) - pos);
        pos = (e == std::string::npos) ? raw.size() : e + 1;
        VmrunRow r{}; r.start = 0; r.pid = 0;
        auto grab = [&](const char* key) -> std::string {
            std::string k = key;
            size_t p = line.find(k);
            if (p == std::string::npos) return "";
            p += k.size();
            if (k == "cmd=") {                    // tirnakli deger
                if (line[p] == '"') {
                    size_t q = line.find('"', p + 1);
                    if (q == std::string::npos) q = line.size();
                    return line.substr(p + 1, q - p - 1);
                }
            }
            size_t c = line.find(',', p);
            return line.substr(p, (c == std::string::npos ? line.size() : c) - p);
        };
        std::string ps = grab("pid=");
        if (ps.empty()) continue;
        r.pid = (uint32_t)strtoul(ps.c_str(), nullptr, 10);
        r.owner = grab("owner=");
        r.cmd = grab("cmd=");
        std::string st = grab("start=");
        if (!st.empty()) r.start = _atoi64(st.c_str());
        if (r.pid || !r.owner.empty()) rows.push_back(r);
    }
    return true;
}

// ============================================================================
//  main
// ============================================================================
struct Opts {
    std::string vmem, vmx, vmrunUser, vmrunPass, csv, filter;
    bool json = false, probe = false, probe2 = false, probe3 = false, vmxproc = false;
};
static void usage() {
    fprintf(stderr,
        "zguest_ps — ZaiBridge VMware konuk surec tarayici\n"
        "  zguest_ps.exe [--vmem <dosya> | --vmx <dosya>] [--filter <ad>]\n"
        "                [--vmrun <kullanici> <sifre>] [--json] [--csv <dosya>]\n"
        "  (argumansiz: belgelerdeki Virtual Machines altinda en guncel .vmem)\n");
}
int wmain(int argc, wchar_t** argv) {
    SetConsoleOutputCP(CP_UTF8);
    Opts o;
    for (int i = 1; i < argc; i++) {
        std::string a = wideToUtf8(argv[i]);
        auto next = [&]() -> std::string {
            return (i + 1 < argc) ? wideToUtf8(argv[++i]) : ""; };
        if      (a == "--vmem")  o.vmem = next();
        else if (a == "--vmx")   o.vmx = next();
        else if (a == "--json")  o.json = true;
        else if (a == "--probe") o.probe = true;
        else if (a == "--probe2") o.probe2 = true;
        else if (a == "--probe3") o.probe3 = true;
        else if (a == "--vmxproc") o.vmxproc = true;
        else if (a == "--csv")   o.csv = next();
        else if (a == "--filter") o.filter = next();
        else if (a == "--vmrun") { o.vmrunUser = next(); o.vmrunPass = next(); }
        else if (a == "--help" || a == "-h") { usage(); return 0; }
        else { fprintf(stderr, "bilinmeyen arguman: %s\n", a.c_str()); usage(); return 2; }
    }

    HostInfo h = gatherHostInfo();
    double t0 = nowSec();

    // ---------- host bilgisi ----------
    if (!o.json) {
        printf("=== HOST (PC) — VMware durum ===\n");
        printf("vmware-vmx.exe  PID %lu  handle %p%s\n",
               (unsigned long)h.vmxPid, h.vmxHandle,
               h.vmxHandle ? " (VM_READ|QUERY)" : " (handle acilamadi)");
        printf("vmware.exe      PID %lu\n", (unsigned long)h.uiPid);
        printf("UI penceresi    hwnd 0x%llX  sinif %s  baslik \"%s\"\n",
               (unsigned long long)(size_t)h.uiHwnd,
               h.uiClass[0] ? h.uiClass : "-", h.uiTitle[0] ? h.uiTitle : "-");
        if (!h.wsDir.empty()) printf("Workstation klasoru: %s\n", h.wsDir.c_str());
        printf("\n");
    }

    // ---------- .vmem yolu cozumle ----------
    std::wstring vmemW;
    if (!o.vmem.empty()) vmemW = utf8ToWide(o.vmem);
    else if (!o.vmx.empty()) {
        std::wstring dir = utf8ToWide(o.vmx);
        size_t p = dir.find_last_of(L"\\/");
        if (p != std::wstring::npos) dir = dir.substr(0, p);
        if (!newestVmemInDirReal(dir, vmemW)) {
            fprintf(stderr, "HATA: vmx klasorunde .vmem yok\n"); return 1; }
    } else if (o.vmrunUser.empty()) {
        if (!findDefaultVmem(vmemW)) {
            fprintf(stderr, "HATA: otomatik .vmem bulunamadi -- --vmem veya --vmx verin\n");
            usage(); return 1;
        }
    }

    // ---------- MOD 1: vmrun (kimlik bilgili, kesin liste) ----------
    if (!o.vmrunUser.empty()) {
        if (o.vmx.empty() || h.wsDir.empty()) {
            fprintf(stderr, "HATA: --vmrun icin --vmx ve calisan VMware gerekir\n"); return 1;
        }
        std::vector<VmrunRow> rows; std::string raw, err;
        if (!runVmrunList(h.wsDir, o.vmx, o.vmrunUser, o.vmrunPass, rows, raw, err)) {
            fprintf(stderr, "HATA: %s\n", err.c_str()); return 1;
        }
        if (!o.filter.empty()) {
            std::vector<VmrunRow> f;
            for (auto& r : rows)
                if (r.cmd.find(o.filter) != std::string::npos
                    || r.owner.find(o.filter) != std::string::npos)
                    f.push_back(r);
            rows = f;
        }
        if (o.json) {
            printf("{\"kaynak\":\"vmrun\",\"adet\":%zu,\"surecler\":[", rows.size());
            for (size_t i = 0; i < rows.size(); i++) {
                std::string c = rows[i].cmd;
                for (auto& ch : c) if (ch == '"' || ch == '\\') ch = ' ';
                printf("%s{\"pid\":%lu,\"sahip\":\"%s\",\"baslangic\":%lld,\"komut\":\"%s\"}",
                       i ? "," : "", (unsigned long)rows[i].pid,
                       rows[i].owner.c_str(), rows[i].start, c.c_str());
            }
            printf("]}\n");
        } else {
            printf("=== KONUK SURECLERI (kaynak: vmrun/Tools — kesin liste) ===\n");
            printf("%-8s %-22s %-12s %s\n", "PID", "SAHIP", "BASLANGIC", "KOMUT");
            for (auto& r : rows)
                printf("%-8lu %-22.22s %-12lld %.90s\n",
                       (unsigned long)r.pid, r.owner.c_str(), r.start, r.cmd.c_str());
            printf("\nTOPLAM: %zu surec\n", rows.size());
        }
        if (!o.csv.empty()) {
            FILE* f = _wfopen(utf8ToWide(o.csv).c_str(), L"wb");
            if (f) {
                fprintf(f, "pid,owner,start,cmd\n");
                for (auto& r : rows) {
                    std::string c = r.cmd;
                    for (auto& ch : c) if (ch == ',' || ch == '"') ch = ' ';
                    fprintf(f, "%lu,%s,%lld,%s\n", (unsigned long)r.pid,
                            r.owner.c_str(), r.start, c.c_str());
                }
                fclose(f);
                if (!o.json) printf("CSV yazildi: %s\n", o.csv.c_str());
            }
        }
        return 0;
    }

    // ---------- MOD 2: .vmem EPROCESS taramasi (parolasiz) ----------
    std::string vmemU8 = wideToUtf8(vmemW);
    if (!o.json) printf("=== KONUK RAM ANALIZI (kaynak: vmem EPROCESS taramasi — parolasiz) ===\n"
                        "dosya: %s\n", vmemU8.c_str());
    std::vector<Block> blocks; uint64_t fsz = 0; std::string err;
    if (!collectBlocks(vmemW, blocks, fsz, err)) {
        fprintf(stderr, "HATA: %s\n", err.c_str()); return 1;
    }
    if (!o.json) printf("boyut: %.1f GB | 'Proc' etiketi: %zu adet\n",
                        (double)fsz / 1073741824.0, blocks.size());

    // ---------- PROBE modu: 'System' adli bloklardan gercek dizilimi ogren ----------
    if (o.probe) {
        int shown = 0;
        for (auto& b : blocks) {
            for (uint64_t f = 0x80; f + 16 < 0x780; f++) {
                if (nameLenAt(b.data.data() + f) == 6
                    && memcmp(b.data.data() + f, "System", 6) == 0) {
                    printf("[PROBE] fileOff=0x%llX  isim@+0x%llX\n",
                           (unsigned long long)b.fileOff, (unsigned long long)f);
                    // isimden onceki 0x1C0 baytlik alani hex dök (PID burada)
                    uint64_t s = f >= 0x1C0 ? f - 0x1C0 : 0;
                    for (uint64_t r = s; r < f + 0x10; r += 16) {
                        printf("  +0x%04llX ", (unsigned long long)r);
                        for (int k = 0; k < 16; k++)
                            printf("%02X ", b.data[(size_t)(r + k)]);
                        printf(" |");
                        for (int k = 0; k < 16; k++) {
                            uint8_t c = b.data[(size_t)(r + k)];
                            putchar(c >= 0x20 && c < 0x7F ? c : '.');
                        }
                        printf("|\n");
                    }
                    printf("\n");
                    if (++shown >= 3) { printf("[PROBE] 3 ornek yeterli\n"); return 0; }
                    break;
                }
            }
        }
        printf("[PROBE] 'System' iceren aday blok bulunamadi\n");
        return 0;
    }

    // ---------- PROBE2: varsayimsiz kaba kuvvet EPROCESS arayisi ----------
    if (o.probe2) {
        int shown = 0;
        for (auto& b : blocks) {
            for (uint64_t q = 0x40; q + 24 < 0x780; q += 4) {
                uint64_t v, l1, l2;
                memcpy(&v,  b.data.data() + q, 8);
                memcpy(&l1, b.data.data() + q + 8, 8);
                memcpy(&l2, b.data.data() + q + 16, 8);
                if (v != 4 || !isKernelPtr(l1) || !isKernelPtr(l2)) continue;
                // PID=4 adayi: namesinde "System" var mi?
                for (uint64_t f = q + 0x40; f + 16 < 0x7F0; f++) {
                    if (nameLenAt(b.data.data() + f) == 6
                        && memcmp(b.data.data() + f, "System", 6) == 0) {
                        printf("[P2-ISLEM] fileOff=0x%llX pid@+0x%llX isim@+0x%llX\n",
                               (unsigned long long)b.fileOff,
                               (unsigned long long)q, (unsigned long long)f);
                        for (uint64_t r = (q >= 0x10 ? q - 0x10 : 0); r < q + 0x30; r += 16) {
                            printf("  +0x%04llX ", (unsigned long long)r);
                            for (int k = 0; k < 16; k++)
                                printf("%02X ", b.data[(size_t)(r + k)]);
                            printf(" |");
                            for (int k = 0; k < 16; k++) {
                                uint8_t c = b.data[(size_t)(r + k)];
                                putchar(c >= 0x20 && c < 0x7F ? c : '.');
                            }
                            printf("|\n");
                        }
                        printf("  (isim cevresi)\n");
                        for (uint64_t r = f - 0x20; r < f + 0x20; r += 16) {
                            printf("  +0x%04llX ", (unsigned long long)r);
                            for (int k = 0; k < 16; k++)
                                printf("%02X ", b.data[(size_t)(r + k)]);
                            printf(" |");
                            for (int k = 0; k < 16; k++) {
                                uint8_t c = b.data[(size_t)(r + k)];
                                putchar(c >= 0x20 && c < 0x7F ? c : '.');
                            }
                            printf("|\n");
                        }
                        printf("\n");
                        if (++shown >= 3) { printf("[P2] 3 ornek yeterli\n"); return 0; }
                        break;
                    }
                }
            }
        }
        // B kism: 45-oy yapilarinin ne olduguna bak (D=0x484 cevresi)
        printf("[P2-B] D=+0x484 kosulunu gecen ilk 2 blok:\n");
        int bshown = 0;
        for (auto& b : blocks) {
            uint64_t v, l1, l2;
            memcpy(&v,  b.data.data() + 0x484, 8);
            memcpy(&l1, b.data.data() + 0x48C, 8);
            memcpy(&l2, b.data.data() + 0x494, 8);
            if (!isPlausiblePid(v) || !isKernelPtr(l1) || !isKernelPtr(l2)) continue;
            printf("  fileOff=0x%llX (u64@0x484=%llu)\n",
                   (unsigned long long)b.fileOff, (unsigned long long)v);
            for (uint64_t r = 0x440; r < 0x4C0; r += 16) {
                printf("  +0x%04llX ", (unsigned long long)r);
                for (int k = 0; k < 16; k++)
                    printf("%02X ", b.data[(size_t)(r + k)]);
                printf(" |");
                for (int k = 0; k < 16; k++) {
                    uint8_t c = b.data[(size_t)(r + k)];
                    putchar(c >= 0x20 && c < 0x7F ? c : '.');
                }
                printf("|\n");
            }
            if (++bshown >= 2) break;
        }
        if (!shown) printf("[P2] PID=4 + 'System' desenli HICBLOK yok — "
                           "cekirdek havuz verisi .vmem icinde gorunmuyor\n");
        return 0;
    }

    // ---------- PROBE3: anchor ic bulgularini esik olmadan yazdir ----------
    if (o.probe3) {
        std::map<std::pair<uint64_t,uint64_t>, int> pairs;
        for (auto& b : blocks) {
            for (uint64_t f = 0x100; f + 16 < 0x760; f++) {
                if (nameLenAt(b.data.data() + f) != 6
                    || memcmp(b.data.data() + f, "System", 6) != 0) continue;
                uint64_t q0 = f >= 0x250 ? f - 0x250 : 0;
                for (uint64_t q = q0; q + 24 <= f - 0x60; q += 4) {
                    uint64_t v, l1, l2;
                    memcpy(&v,  b.data.data() + q, 8);
                    memcpy(&l1, b.data.data() + q + 8, 8);
                    memcpy(&l2, b.data.data() + q + 16, 8);
                    if (v == 4 && isKernelPtr(l1) && isKernelPtr(l2)) {
                        pairs[{ q, f }]++;
                        break;
                    }
                }
            }
        }
        printf("[P3] anchor cift sayisi: %zu\n", pairs.size());
        for (auto& kv : pairs)
            printf("  cift (D=+0x%llX, F=+0x%llX) x%d\n",
                   (unsigned long long)kv.first.first,
                   (unsigned long long)kv.first.second, kv.second);
        for (auto& kv : pairs) {
            uint64_t d = kv.first.first, f = kv.first.second;
            printf("[P3] cift (0x%llX,0x%llX) cikarimi:\n",
                   (unsigned long long)d, (unsigned long long)f);
            std::map<uint32_t, std::string> uni;
            for (auto& b : blocks) {
                const int SH[3] = { 0, -8, 8 };
                for (int si = 0; si < 3; si++) {
                    int sh = SH[si];
                    if (sh < 0 && (d < 8 || f < 8)) continue;
                    uint64_t dd = (uint64_t)((int64_t)d + sh);
                    uint64_t ff = (uint64_t)((int64_t)f + sh);
                    if (dd < 0x40 || ff + 16 > 0x7F0) continue;
                    uint64_t p, l1, l2;
                    memcpy(&p,  b.data.data() + dd, 8);
                    memcpy(&l1, b.data.data() + dd + 8, 8);
                    memcpy(&l2, b.data.data() + dd + 16, 8);
                    if (!isPlausiblePid(p) || !isKernelPtr(l1) || !isKernelPtr(l2)) continue;
                    size_t L = nameLenAt(b.data.data() + ff);
                    if (L == 0) continue;
                    uint32_t pp = (uint32_t)p;
                    std::string nm((char*)b.data.data() + ff, L);
                    auto it = uni.find(pp);
                    if (it == uni.end()) uni[pp] = nm;
                    else if (it->second.empty()) it->second = nm;
                    break;
                }
            }
            printf("  cikarilan surec: %zu\n", uni.size());
            for (auto& kv2 : uni)
                printf("    %6lu  %s\n", (unsigned long)kv2.first, kv2.second.c_str());
        }
        return 0;
    }

    ScanResult R = analyze(blocks);
    bool fromProc = false;
    // Dosya (snapshot) taramasi zayifsa VEYA --vmxproc verildiyse: canli RAM
    bool weak = !R.ok || R.procs.size() < 8;
    if (o.vmxproc || weak) {
        if (!o.json) printf("\n--- dosya taramasi %s: canli RAM kaynagina geciliyor "
                            "(vmware-vmx.exe PID %lu) ---\n",
                            R.ok ? "eksik kaldi" : "basarisiz", (unsigned long)h.vmxPid);
        std::string perr;
        VmxScanOut vs;
        for (DWORD pid : h.vmxPids) {           // tum vmx surecleri (cok VM)
            std::string e2;
            VmxScanOut v2 = scanVmxProcess(pid, e2);
            if (v2.ok && v2.best.procs.size() > vs.best.procs.size()) {
                vs = v2; vs.vmxPidUsed = pid;
            }
        }
        if (!vs.ok) perr = "hicbir vmx bolgesi dogrulanamadi";
        if (!vs.ok && !perr.empty()) {
            fprintf(stderr, "UYARI: canli RAM okunamiyor: %s\n", perr.c_str());
        } else if (vs.ok) {
            if (!o.json) printf("canli RAM: %.2f GB tarandi | kazanan: vmx PID %lu, bolge "
                                "0x%llX (%.0f MB) -> %zu surec\n",
                                (double)vs.scanned / 1073741824.0,
                                (unsigned long)vs.vmxPidUsed,
                                (unsigned long long)vs.bestBase,
                                (double)vs.bestSize / 1048576.0,
                                vs.best.procs.size());
            if (!R.ok || vs.best.procs.size() > R.procs.size()) {
                R = vs.best; fromProc = true;
            }
        }
    }
    if (!R.ok) { fprintf(stderr, "HATA: %s\n", R.why.c_str()); return 1; }
    if (!o.filter.empty()) {
        std::vector<std::pair<uint32_t, std::string>> f;
        for (auto& p : R.procs)
            if (p.second.find(o.filter) != std::string::npos) f.push_back(p);
        R.procs = f;
    }
    double dt = nowSec() - t0;
    if (o.json) {
        printf("{\"kaynak\":\"%s\",\"vmem\":\"%s\",\"boyut\":%llu,"
               "\"pid_ofset\":\"+0x%llX\",\"isim_ofset\":\"+0x%llX\","
               "\"etiket\":%zu,\"surec\":%zu,\"sure_sn\":%.1f,\"surecler\":[",
               fromProc ? "vmx-canli-RAM" : "vmem-eprocess",
               vmemU8.c_str(), (unsigned long long)fsz,
               (unsigned long long)R.pidOffFromTag,
               (unsigned long long)R.nameOffFromTag,
               R.tagHits, R.procs.size(), dt);
        for (size_t i = 0; i < R.procs.size(); i++)
            printf("%s{\"pid\":%lu,\"isim\":\"%s\"}", i ? "," : "",
                   (unsigned long)R.procs[i].first, R.procs[i].second.c_str());
        printf("]}\n");
    } else {
        printf("kesfedilen ofsetler: UniqueProcessId=+0x%llX  ImageFileName=+0x%llX "
               "(ampirik, System/PID=4 ile dogrulandi)\n\n",
               (unsigned long long)R.pidOffFromTag,
               (unsigned long long)R.nameOffFromTag);
        printf("%-8s %s\n", "PID", "SUREC ADI");
        printf("--------------------------------\n");
        for (auto& p : R.procs)
            printf("%-8lu %s\n", (unsigned long)p.first, p.second.c_str());
        printf("\nTOPLAM: %zu surec | tarama %.1f sn | etiket %zu -> dogrulanan %zu\n",
               R.procs.size(), dt, R.tagHits, R.blocksUsed);
        printf("KAYNAK: %s\n", fromProc
               ? "vmware-vmx.exe canli RAM bolgesi (ReadProcessMemory)"
               : ".vmem dosyasi (snapshot)");
    }
    if (!o.csv.empty()) {
        FILE* f = _wfopen(utf8ToWide(o.csv).c_str(), L"wb");
        if (f) {
            fprintf(f, "pid,name\n");
            for (auto& p : R.procs)
                fprintf(f, "%lu,%s\n", (unsigned long)p.first, p.second.c_str());
            fclose(f);
            if (!o.json) printf("CSV yazildi: %s\n", o.csv.c_str());
        }
    }
    return 0;
}
