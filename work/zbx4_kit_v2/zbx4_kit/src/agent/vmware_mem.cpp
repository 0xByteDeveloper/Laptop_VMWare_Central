// ============================================================================
// vmware_mem.cpp — Bellek okuma/yazma/tarama + mini-debugger
// Blok başlıkları Türkçe, satır içi yorumlar İngilizce.
//
// Hedefler: vmware.exe (UI süreci) ve vmware-vmx.exe (VM'in kendisi —
// konuk RAM'i bu sürecin adres alanındadır!).
// vm.mem.scan ile vmware-vmx.exe içinde konuk dizeleri aranabilir.
//
// Debugger: DebugActiveProcess + WaitForDebugEvent döngüsü, INT3 breakpoint
// (tek atış), olay günlüğü (modül yükleme, thread, istisnalar).
// ============================================================================
#include "vmware.h"

#ifdef _WIN32

#include <tlhelp32.h>
#include <mutex>
#include <deque>

namespace zb {

// --------------------------------------------------------------- helpers ---
static DWORD pidFromArgs(const Json& a, std::string& err, const char* fallbackExe) {
    if (a.at("pid").type == Json::NUM) return (DWORD)a.at("pid").asInt(0);
    // süreç adına göre (varsayılan: fallbackExe)
    std::string want = to_lower(a.at("name").asStr(fallbackExe ? fallbackExe : ""));
    if (want.empty()) { err = "pid veya name gerekli"; return 0; }
    std::string e2;
    for (auto& p : snapshotProcs(e2)) {
        std::string n = to_lower(wide_to_utf8(p.name));
        if (n == want || n == want + ".exe") return p.pid;
    }
    err = "surec bulunamadi: " + want;
    return 0;
}

static uint64_t addrFromStr(const std::string& s) {
    if (starts_with(s, "0x") || starts_with(s, "0X")) return strtoull(s.c_str() + 2, nullptr, 16);
    return strtoull(s.c_str(), nullptr, 0);
}

static HANDLE openProcFor(DWORD pid, DWORD rights, std::string& err) {
    HANDLE h = OpenProcess(rights, FALSE, pid);
    if (!h) {
        DWORD e = GetLastError();
        if (e == 5) err = "erisim reddedildi (yonetici olarak mi calisiyor? SeDebugPrivilege?)";
        else err = "OpenProcess hatasi " + std::to_string(e);
    }
    return h;
}

static bool readableProt(DWORD p) {
    return p == PAGE_READONLY || p == PAGE_READWRITE || p == PAGE_WRITECOPY ||
           p == PAGE_EXECUTE_READ || p == PAGE_EXECUTE_READWRITE || p == PAGE_EXECUTE_WRITECOPY;
}
static const char* protStr(DWORD p) {
    switch (p) {
        case PAGE_NOACCESS:          return "--";
        case PAGE_READONLY:          return "R-";
        case PAGE_READWRITE:         return "RW";
        case PAGE_WRITECOPY:         return "WC";
        case PAGE_EXECUTE:           return "X-";
        case PAGE_EXECUTE_READ:      return "RX";
        case PAGE_EXECUTE_READWRITE: return "RWX";
        case PAGE_EXECUTE_WRITECOPY: return "RWXC";
        default:                     return "??";
    }
}

// ASCII önizleme (yazdırılabilirler nokta)
static std::string asciiPreview(const uint8_t* d, size_t n) {
    std::string s;
    for (size_t i = 0; i < n; i++) s += (d[i] >= 0x20 && d[i] < 0x7F) ? (char)d[i] : '.';
    return s;
}

// ================================================================ handlers ==
void registerVmMemHandlers(Agent& ag) {

    // -------------------------------------------------------- vm.mem.modules
    ag.reg("vm.mem.modules", [](const Json& a, std::string& err) -> Json {
        DWORD pid = pidFromArgs(a, err, "vmware.exe");
        if (!pid) return Json::obj_();
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
        if (snap == INVALID_HANDLE_VALUE) { err = "snapshot hatasi (surec 32/64 bit uyumu?)"; return Json::obj_(); }
        MODULEENTRY32W me; memset(&me, 0, sizeof me); me.dwSize = sizeof me;
        Json arr = Json::arr_();
        size_t limit = (size_t)a.at("limit").asInt(600);
        if (Module32FirstW(snap, &me)) do {
            Json j = Json::obj_();
            char b[32];
            snprintf(b, sizeof b, "0x%llX", (unsigned long long)(uintptr_t)me.modBaseAddr);
            j.set("base",   Json::str_(b));
            j.set("size",   Json::num_((double)me.modBaseSize));
            j.set("name",   Json::str_(wide_to_utf8(me.szModule)));
            j.set("path",   Json::str_(wide_to_utf8(me.szExePath)));
            arr.push(j);
        } while (Module32NextW(snap, &me) && arr.arr.size() < limit);
        CloseHandle(snap);
        Json r = Json::obj_();
        r.set("pid", Json::num_((double)pid));
        r.set("count", Json::num_((double)arr.arr.size()));
        r.set("modules", arr);
        return r;
    });

    // ---------------------------------------------------------- vm.mem.read
    ag.reg("vm.mem.read", [](const Json& a, std::string& err) -> Json {
        DWORD pid = pidFromArgs(a, err, nullptr);
        if (!pid) return Json::obj_();
        uint64_t addr = addrFromStr(a.at("addr").asStr());
        size_t len = (size_t)a.at("len").asInt(256);
        if (!addr) { err = "addr gerekli (0x... veya ondalik)"; return Json::obj_(); }
        if (len > 65536) len = 65536;

        HANDLE h = openProcFor(pid, PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, err);
        if (!h) return Json::obj_();
        std::string buf(len, '\0');
        SIZE_T got = 0;
        BOOL ok = ReadProcessMemory(h, (LPCVOID)addr, &buf[0], len, &got);
        DWORD gle = ok ? 0 : GetLastError();
        CloseHandle(h);
        if (!ok && got == 0) {
            err = gle == 299
                ? "ReadProcessMemory: kismi okuma basarisiz — adres gecersiz olabilir"
                : "ReadProcessMemory hatasi " + std::to_string(gle);
            return Json::obj_();
        }
        buf.resize(got);
        Json r = Json::obj_();
        r.set("pid",  Json::num_((double)pid));
        r.set("addr", Json::str_("0x" + hex_encode((uint8_t*)&addr, 8)));
        r.set("len",  Json::num_((double)got));
        r.set("hex",  Json::str_(hex_encode(buf)));
        r.set("ascii", Json::str_(asciiPreview((const uint8_t*)buf.data(), buf.size())));
        return r;
    });

    // --------------------------------------------------------- vm.mem.write
    ag.reg("vm.mem.write", [](const Json& a, std::string& err) -> Json {
        DWORD pid = pidFromArgs(a, err, nullptr);
        if (!pid) return Json::obj_();
        uint64_t addr = addrFromStr(a.at("addr").asStr());
        std::string hex = a.at("hex").asStr();
        std::string data;
        if (!addr || hex.empty() || !hex_decode(hex, data)) { err = "addr + hex gerekli"; return Json::obj_(); }
        if (data.size() > 65536) { err = "max 64KB"; return Json::obj_(); }

        HANDLE h = openProcFor(pid, PROCESS_VM_WRITE | PROCESS_VM_OPERATION, err);
        if (!h) return Json::obj_();
        // sayfa korumasını geçici olarak değiştir (RWX değilse)
        MEMORY_BASIC_INFORMATION mbi;
        bool protChanged = false, protRestore = false, okAll = true;
        if (VirtualQueryEx(h, (LPCVOID)addr, &mbi, sizeof mbi) &&
            (mbi.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_READONLY | PAGE_NOACCESS))) {
            DWORD old = 0;
            protChanged = VirtualProtectEx(h, (LPVOID)addr, data.size(), PAGE_EXECUTE_READWRITE, &old) != FALSE;
        }
        SIZE_T wrote = 0;
        BOOL ok = WriteProcessMemory(h, (LPVOID)addr, data.data(), data.size(), &wrote);
        if (!ok) okAll = false;
        if (protChanged) {
            DWORD old2 = 0;
            VirtualProtectEx(h, (LPVOID)addr, data.size(), mbi.Protect, &old2);
            protRestore = true;
        }
        CloseHandle(h);
        if (!okAll) { err = "WriteProcessMemory hatasi " + std::to_string(GetLastError()); return Json::obj_(); }
        return Json::obj_().set("written", Json::num_((double)wrote))
                           .set("prot_changed", Json::bool_(protChanged && protRestore));
    });

    // ------------------------------------------------------- vm.mem.regions
    ag.reg("vm.mem.regions", [](const Json& a, std::string& err) -> Json {
        DWORD pid = pidFromArgs(a, err, "vmware-vmx.exe");
        if (!pid) return Json::obj_();
        HANDLE h = openProcFor(pid, PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, err);
        if (!h) return Json::obj_();
        size_t limit = (size_t)a.at("limit").asInt(3000);
        bool onlyReadable = a.at("readable_only").asBool(true);

        Json arr = Json::arr_();
        SYSTEM_INFO si; GetSystemInfo(&si);
        uint64_t addr = (uint64_t)si.lpMinimumApplicationAddress;
        uint64_t maxA = (uint64_t)si.lpMaximumApplicationAddress;
        size_t totalReadable = 0;
        while (addr < maxA && arr.arr.size() < limit) {
            MEMORY_BASIC_INFORMATION mbi;
            if (!VirtualQueryEx(h, (LPCVOID)addr, &mbi, sizeof mbi)) break;
            if (mbi.State == MEM_COMMIT && (!onlyReadable || readableProt(mbi.Protect))) {
                Json j = Json::obj_();
                char b[32];
                snprintf(b, sizeof b, "0x%llX", (unsigned long long)(uintptr_t)mbi.BaseAddress);
                j.set("base", Json::str_(b));
                j.set("size", Json::num_((double)mbi.RegionSize));
                j.set("prot", Json::str_(protStr(mbi.Protect)));
                arr.push(j);
                totalReadable += mbi.RegionSize;
            }
            addr = (uint64_t)mbi.BaseAddress + mbi.RegionSize;
        }
        CloseHandle(h);
        Json r = Json::obj_();
        r.set("pid", Json::num_((double)pid));
        r.set("count", Json::num_((double)arr.arr.size()));
        r.set("total_mb", Json::num_(totalReadable / (1024.0 * 1024.0)));
        r.set("regions", arr);
        return r;
    });

    // --------------------------------------------------------- vm.mem.scan
    // kind: "ascii" | "utf16" | "hex"  (pattern'a göre bellek taraması)
    ag.reg("vm.mem.scan", [](const Json& a, std::string& err) -> Json {
        DWORD pid = pidFromArgs(a, err, nullptr);
        if (!pid) return Json::obj_();
        std::string kind = a.at("kind").asStr("ascii");
        std::string pat  = a.at("pattern").asStr();
        size_t maxHits = (size_t)a.at("max").asInt(50);
        size_t ctxLen  = (size_t)a.at("ctx").asInt(32);
        if (pat.empty()) { err = "pattern gerekli"; return Json::obj_(); }

        std::string needle;
        if (kind == "ascii") needle = pat;
        else if (kind == "utf16") {
            std::wstring w = utf8_to_wide(pat);
            needle.assign((const char*)w.data(), w.size() * 2);
        } else if (kind == "hex") {
            if (!hex_decode(pat, needle)) { err = "hex gecersiz"; return Json::obj_(); }
        } else { err = "kind: ascii|utf16|hex"; return Json::obj_(); }

        HANDLE h = openProcFor(pid, PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, err);
        if (!h) return Json::obj_();

        SYSTEM_INFO si; GetSystemInfo(&si);
        uint64_t addr = (uint64_t)si.lpMinimumApplicationAddress;
        uint64_t maxA = (uint64_t)si.lpMaximumApplicationAddress;
        Json hits = Json::arr_();
        size_t scannedMB = 0;
        std::string chunk;

        while (addr < maxA && hits.arr.size() < maxHits) {
            MEMORY_BASIC_INFORMATION mbi;
            if (!VirtualQueryEx(h, (LPCVOID)addr, &mbi, sizeof mbi)) break;
            if (mbi.State == MEM_COMMIT && readableProt(mbi.Protect) && mbi.RegionSize < (256u << 20)) {
                // bölgeyi 1MB'lık parçalarla oku
                uint64_t base = (uint64_t)(uintptr_t)mbi.BaseAddress;
                uint64_t end  = base + mbi.RegionSize;
                for (uint64_t cur = base; cur < end && hits.arr.size() < maxHits; cur += (1u << 20)) {
                    uint64_t span = std::min<uint64_t>(end - cur, 1u << 20);
                    // needle bölge sınırında bölünebilir → küçük örtüşme
                    size_t rd = (size_t)span + (needle.size() > 1 ? needle.size() - 1 : 0);
                    chunk.resize(rd);
                    SIZE_T got = 0;
                    if (!ReadProcessMemory(h, (LPCVOID)cur, &chunk[0], rd, &got) || got == 0) break;
                    chunk.resize(got);
                    scannedMB += got >> 20;
                    // tüm eşleşmeler
                    size_t pos = 0;
                    while (hits.arr.size() < maxHits) {
                        size_t f = chunk.find(needle, pos);
                        if (f == std::string::npos) break;
                        uint64_t hitAddr = cur + f;
                        // bağlam: önce/sonra
                        size_t c0 = f > ctxLen ? f - ctxLen : 0;
                        size_t c1 = std::min(chunk.size(), f + needle.size() + ctxLen);
                        std::string ctxData = chunk.substr(c0, c1 - c0);
                        Json j = Json::obj_();
                        char b[32];
                        snprintf(b, sizeof b, "0x%llX", (unsigned long long)hitAddr);
                        j.set("addr", Json::str_(b));
                        j.set("hex",   Json::str_(hex_encode(ctxData)));
                        j.set("ascii",Json::str_(asciiPreview((const uint8_t*)ctxData.data(), ctxData.size())));
                        hits.push(j);
                        pos = f + 1;
                    }
                }
            }
            addr = (uint64_t)(uintptr_t)mbi.BaseAddress + mbi.RegionSize;
        }
        CloseHandle(h);

        Json r = Json::obj_();
        r.set("pid", Json::num_((double)pid));
        r.set("pattern", Json::str_(pat));
        r.set("kind", Json::str_(kind));
        r.set("scanned_mb", Json::num_((double)scannedMB));
        r.set("hits", Json::num_((double)hits.arr.size()));
        r.set("matches", hits);
        return r;
    });
}

// ============================================================ MINI DEBUGGER
// Global debugger durumu (tek hedef):
struct DbgState {
    std::mutex mtx;
    bool active = false;
    DWORD pid = 0;
    std::deque<Json> events;
    // INT3 breakpointleri: addr -> orijinal bayt
    std::map<uint64_t, uint8_t> breakpoints;
};
static DbgState g_dbg;

static void dbgPush(const Json& ev) {
    std::lock_guard<std::mutex> lk(g_dbg.mtx);
    g_dbg.events.push_back(ev);
    if (g_dbg.events.size() > 2000) g_dbg.events.pop_front();
}

// debugger döngüsü (agent komut thread'inde çalışır)
static Json dbgRun(DWORD pid, int durationMs, std::string& err) {
    {
        std::lock_guard<std::mutex> lk(g_dbg.mtx);
        if (g_dbg.active) { err = "zaten aktif bir debugger oturumu var"; return Json::obj_(); }
        g_dbg.active = true; g_dbg.pid = pid;
    }

    if (!DebugActiveProcess(pid)) {
        std::lock_guard<std::mutex> lk(g_dbg.mtx);
        g_dbg.active = false;
        err = "DebugActiveProcess hatasi " + std::to_string(GetLastError()) + " (ayni anda baska debugger? / yetki?)";
        return Json::obj_();
    }
    DebugSetProcessKillOnExit(FALSE);   // biz ölürsek hedef ölmesin

    Json stat = Json::obj_();
    stat.set("attached", Json::bool_(true));
    stat.set("pid", Json::num_((double)pid));
    stat.set("duration_ms", Json::num_((double)durationMs));

    uint64_t t0 = now_ms();
    DEBUG_EVENT ev;
    int modLoads = 0, exceptions = 0, threads = 0;
    while (now_ms() - t0 < (uint64_t)durationMs) {
        if (!WaitForDebugEvent(&ev, 200)) continue;

        Json j = Json::obj_();
        j.set("pid", Json::num_((double)ev.dwProcessId));
        j.set("tid", Json::num_((double)ev.dwThreadId));
        DWORD cont = DBG_CONTINUE;

        switch (ev.dwDebugEventCode) {
            case EXCEPTION_DEBUG_EVENT: {
                exceptions++;
                const EXCEPTION_RECORD& xr = ev.u.Exception.ExceptionRecord;
                char b[32];
                snprintf(b, sizeof b, "0x%llX", (unsigned long long)(uintptr_t)xr.ExceptionAddress);
                j.set("ev", Json::str_("exception"));
                j.set("code", Json::str_(hex_encode((uint8_t*)&xr.ExceptionCode, 4)));
                j.set("addr", Json::str_(b));
                const char* nm = "diger";
                if (xr.ExceptionCode == EXCEPTION_BREAKPOINT) nm = "breakpoint";
                else if (xr.ExceptionCode == EXCEPTION_SINGLE_STEP) nm = "single_step";
                else if (xr.ExceptionCode == EXCEPTION_ACCESS_VIOLATION) nm = "access_violation";
                j.set("name", Json::str_(nm));
                j.set("first_chance", Json::bool_(ev.u.Exception.dwFirstChance != 0));

                bool ourBp = false;
                {
                    std::lock_guard<std::mutex> lk(g_dbg.mtx);
                    uint64_t a = (uint64_t)(uintptr_t)xr.ExceptionAddress;
                    auto it = g_dbg.breakpoints.find(a);
                    if (xr.ExceptionCode == EXCEPTION_BREAKPOINT && it != g_dbg.breakpoints.end()) {
                        ourBp = true;
                        // orijinal baytı geri yaz (tek atış)
                        HANDLE h = OpenProcess(PROCESS_VM_WRITE | PROCESS_VM_OPERATION, FALSE, pid);
                        if (h) {
                            SIZE_T w = 0;
                            WriteProcessMemory(h, (LPVOID)a, &it->second, 1, &w);
                            CloseHandle(h);
                        }
                        g_dbg.breakpoints.erase(it);
                        j.set("our_breakpoint", Json::bool_(true));
                    }
                }
                // ilk breakpoint (attach) ve bizimkiler yutulur; diğerleri hedefe
                if (!ourBp && ev.u.Exception.dwFirstChance && xr.ExceptionCode == EXCEPTION_BREAKPOINT)
                    cont = DBG_CONTINUE;               // attach ilk bp
                else if (ourBp)
                    cont = DBG_CONTINUE;               // bizim INT3
                else
                    cont = DBG_EXCEPTION_NOT_HANDLED;  // hedef kendisi ilgilensin
                break;
            }
            case CREATE_PROCESS_DEBUG_EVENT: {
                j.set("ev", Json::str_("create_process"));
                j.set("file", Json::str_(wide_to_utf8(
                    ev.u.CreateProcessInfo.lpImageName
                        ? (std::wstring((wchar_t*)ev.u.CreateProcessInfo.lpImageName)) : L"(null)")));
                char b[32];
                snprintf(b, sizeof b, "0x%llX", (unsigned long long)(uintptr_t)ev.u.CreateProcessInfo.lpBaseOfImage);
                j.set("image_base", Json::str_(b));
                if (ev.u.CreateProcessInfo.hFile) CloseHandle(ev.u.CreateProcessInfo.hFile);
                break;
            }
            case LOAD_DLL_DEBUG_EVENT: {
                modLoads++;
                j.set("ev", Json::str_("load_dll"));
                char b[32];
                snprintf(b, sizeof b, "0x%llX", (unsigned long long)(uintptr_t)ev.u.LoadDll.lpBaseOfDll);
                j.set("base", Json::str_(b));
                if (ev.u.LoadDll.hFile) CloseHandle(ev.u.LoadDll.hFile);
                break;
            }
            case UNLOAD_DLL_DEBUG_EVENT: {
                j.set("ev", Json::str_("unload_dll"));
                char b[32];
                snprintf(b, sizeof b, "0x%llX", (unsigned long long)(uintptr_t)ev.u.UnloadDll.lpBaseOfDll);
                j.set("base", Json::str_(b));
                break;
            }
            case CREATE_THREAD_DEBUG_EVENT:
                threads++;
                j.set("ev", Json::str_("create_thread"));
                break;
            case EXIT_THREAD_DEBUG_EVENT:
                j.set("ev", Json::str_("exit_thread"));
                j.set("code", Json::num_((double)ev.u.ExitThread.dwExitCode));
                break;
            case EXIT_PROCESS_DEBUG_EVENT:
                j.set("ev", Json::str_("exit_process"));
                j.set("code", Json::num_((double)ev.u.ExitProcess.dwExitCode));
                break;
            case OUTPUT_DEBUG_STRING_EVENT: {
                j.set("ev", Json::str_("debug_string"));
                // kısa string'leri oku
                OUTPUT_DEBUG_STRING_INFO& o = ev.u.DebugString;
                if (o.nDebugStringLength <= 512) {
                    HANDLE h = OpenProcess(PROCESS_VM_READ, FALSE, pid);
                    if (h) {
                        std::string buf(o.nDebugStringLength * (o.fUnicode ? 2 : 1), '\0');
                        SIZE_T got = 0;
                        if (ReadProcessMemory(h, o.lpDebugStringData, &buf[0], buf.size(), &got)) {
                            buf.resize(got);
                            j.set("text", Json::str_(o.fUnicode ? wide_to_utf8(std::wstring((wchar_t*)buf.data(), got / 2)) : trim(buf)));
                        }
                        CloseHandle(h);
                    }
                }
                break;
            }
            case RIP_EVENT:
                j.set("ev", Json::str_("rip"));
                break;
            default:
                j.set("ev", Json::str_("bilinmeyen"));
                break;
        }
        dbgPush(j);

        ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, cont);

        if (ev.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) {
            stat.set("process_exited", Json::bool_(true));
            break;
        }
    }

    DebugActiveProcessStop(pid);
    {
        std::lock_guard<std::mutex> lk(g_dbg.mtx);
        g_dbg.active = false;
        // kalan breakpointleri temizle
        g_dbg.breakpoints.clear();
    }
    stat.set("module_loads", Json::num_((double)modLoads));
    stat.set("exceptions",   Json::num_((double)exceptions));
    stat.set("new_threads",  Json::num_((double)threads));
    return stat;
}

void registerVmDbgHandlers(Agent& ag) {

    // vm.dbg.attach {pid|name, ms}
    ag.reg("vm.dbg.attach", [](const Json& a, std::string& err) -> Json {
        DWORD pid = pidFromArgs(a, err, nullptr);
        if (!pid) return Json::obj_();
        int ms = (int)a.at("ms").asInt(5000);
        if (ms < 200) ms = 200;
        if (ms > 120000) ms = 120000;
        return dbgRun(pid, ms, err);
    });

    // vm.dbg.events {clear}
    ag.reg("vm.dbg.events", [](const Json& a, std::string&) -> Json {
        std::lock_guard<std::mutex> lk(g_dbg.mtx);
        Json arr = Json::arr_();
        for (auto& e : g_dbg.events) arr.push(e);
        if (a.at("clear").asBool(true)) g_dbg.events.clear();
        Json r = Json::obj_();
        r.set("count", Json::num_((double)arr.arr.size()));
        r.set("events", arr);
        return r;
    });

    // vm.dbg.bp {pid, addr, hex} — INT3 (tek atış)
    ag.reg("vm.dbg.bp", [](const Json& a, std::string& err) -> Json {
        DWORD pid = pidFromArgs(a, err, nullptr);
        if (!pid) return Json::obj_();
        uint64_t addr = addrFromStr(a.at("addr").asStr());
        if (!addr) { err = "addr gerekli"; return Json::obj_(); }
        {
            std::lock_guard<std::mutex> lk(g_dbg.mtx);
            if (!g_dbg.active || g_dbg.pid != pid) { err = "once vm.dbg.attach yap (oturum aktifken bp kurulur)"; return Json::obj_(); }
        }
        HANDLE h = openProcFor(pid, PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION, err);
        if (!h) return Json::obj_();
        uint8_t orig = 0; SIZE_T got = 0;
        if (!ReadProcessMemory(h, (LPCVOID)addr, &orig, 1, &got)) {
            CloseHandle(h);
            err = "adres okunamadi (gecersiz?)"; return Json::obj_();
        }
        uint8_t cc = 0xCC; SIZE_T w = 0;
        if (!WriteProcessMemory(h, (LPVOID)addr, &cc, 1, &w)) {
            CloseHandle(h);
            err = "INT3 yazilamadi"; return Json::obj_();
        }
        CloseHandle(h);
        {
            std::lock_guard<std::mutex> lk(g_dbg.mtx);
            g_dbg.breakpoints[addr] = orig;
        }
        Json r = Json::obj_();
        r.set("bp", Json::str_("0x" + hex_encode((uint8_t*)&addr, 8)));
        r.set("orig_byte", Json::str_(hex_encode(&orig, 1)));
        r.set("one_shot", Json::bool_(true));
        return r;
    });

    // vm.dbg.detach {pid} — oturumu erken bitir (attach döngüsü thread'i
    // süre sonunda kendisi durur; bu komut yalnızca durumu raporlar)
    ag.reg("vm.dbg.status", [](const Json&, std::string&) -> Json {
        std::lock_guard<std::mutex> lk(g_dbg.mtx);
        Json r = Json::obj_();
        r.set("active", Json::bool_(g_dbg.active));
        r.set("pid", Json::num_((double)g_dbg.pid));
        r.set("breakpoints", Json::num_((double)g_dbg.breakpoints.size()));
        r.set("buffered_events", Json::num_((double)g_dbg.events.size()));
        return r;
    });
}

} // namespace zb
#endif
