// ============================================================================
// vmware_ctl.cpp — vmrun sarmalayıcı + VM envanteri + VMX parse/edit
// Blok başlıkları Türkçe, satır içi yorumlar İngilizce.
//
// Kaynaklar:
//   - vmrun.exe (VMware Workstation ile gelir, resmi otomasyon aracı)
//   - %APPDATA%\VMware\inventory.vmls (kayıtlı VM listesi)
//   - %APPDATA%\VMware\preferences.ini (mruVM girişleri)
//   - registry: HKLM\SOFTWARE\WOW6432Node\VMware, Inc.\VMware Workstation
// ============================================================================
#include "vmware.h"

#ifdef _WIN32

#include <tlhelp32.h>
#include <shlobj.h>      // SHGetFolderPathW (APPDATA)

namespace zb {

// diğer vm modüllerindeki kayıtlar (vmware_ui.cpp / vmware_mem.cpp)
void registerVmUiHandlers(Agent& ag);
void registerVmMemHandlers(Agent& ag);
void registerVmDbgHandlers(Agent& ag);
Json vmDetectImpl(const Json& a, std::string& err);

void registerVmCtlHandlers(Agent& ag);   // ileri bildirim (aşağıda tanım)

void registerVmHandlers(Agent& ag) {
    registerVmCtlHandlers(ag);
    registerVmUiHandlers(ag);
    registerVmMemHandlers(ag);
    registerVmDbgHandlers(ag);
}

static std::vector<std::string> splitLines(const std::string& s) {
    std::vector<std::string> v; size_t p = 0;
    while (p < s.size()) {
        size_t e = s.find('\n', p);
        if (e == std::string::npos) e = s.size();
        v.push_back(s.substr(p, e - p));
        p = e + 1;
    }
    return v;
}

// --------------------------------------------------------- VMware kurulumu --
static std::wstring g_installDir;   // örn: C:\Program Files (x86)\VMware\VMware Workstation\

#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "advapi32.lib")   // registry

static std::wstring regReadStr(HKEY root, const wchar_t* sub, const wchar_t* val) {
    HKEY k;
    if (RegOpenKeyExW(root, sub, 0, KEY_READ | KEY_WOW64_32KEY, &k) != ERROR_SUCCESS)
        return L"";
    wchar_t buf[1024] = {0}; DWORD sz = sizeof buf; DWORD type = 0;
    LSTATUS r = RegQueryValueExW(k, val, nullptr, &type, (LPBYTE)buf, &sz);
    RegCloseKey(k);
    if (r != ERROR_SUCCESS || (type != REG_SZ && type != REG_EXPAND_SZ)) return L"";
    return buf;
}

static std::wstring vmwareInstallDir() {
    if (!g_installDir.empty()) return g_installDir;
    // 15.5 Pro 32-bit UI süreci → WOW64 kayıt defteri (önce normal anahtar)
    std::wstring p = regReadStr(HKEY_LOCAL_MACHINE, L"SOFTWARE\\VMware, Inc.\\VMware Workstation", L"InstallPath");
    if (p.empty()) p = regReadStr(HKEY_LOCAL_MACHINE, L"SOFTWARE\\WOW6432Node\\VMware, Inc.\\VMware Workstation", L"InstallPath");
    if (p.empty()) {
        for (const wchar_t* c : {L"C:\\Program Files (x86)\\VMware\\VMware Workstation\\",
                                 L"C:\\Program Files\\VMware\\VMware Workstation\\"}) {
            DWORD f = GetFileAttributesW((std::wstring(c) + L"vmware.exe").c_str());
            if (f != INVALID_FILE_ATTRIBUTES) { p = c; break; }
        }
    }
    if (!p.empty() && p.back() != L'\\') p += L'\\';
    g_installDir = p;
    return p;
}

static std::wstring vmrunPath() {
    std::wstring dir = vmwareInstallDir();
    if (dir.empty()) return L"";
    std::wstring p = dir + L"vmrun.exe";
    DWORD f = GetFileAttributesW(p.c_str());
    return (f != INVALID_FILE_ATTRIBUTES) ? p : L"";
}

// ------------------------------------------------------------- capture -----
// CreateProcess + pipe çıktı yakalama (vmrun ve vmware.exe için)
struct CapOut { int exitCode; std::string out; bool timedOut; };

static CapOut runCapture(const std::wstring& cmdline, int timeoutMs, size_t maxOut = 300000) {
    CapOut co { -1, "", false };
    SECURITY_ATTRIBUTES sa { sizeof sa, nullptr, TRUE };
    HANDLE outR = nullptr, outW = nullptr;
    if (!CreatePipe(&outR, &outW, &sa, 0)) return co;
    SetHandleInformation(outR, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW si; memset(&si, 0, sizeof si); si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.hStdOutput = outW; si.hStdError = outW; si.hStdInput = nullptr;
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi; memset(&pi, 0, sizeof pi);

    std::vector<wchar_t> buf(cmdline.begin(), cmdline.end()); buf.push_back(0);
    if (!CreateProcessW(nullptr, buf.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW,
                        nullptr, nullptr, &si, &pi)) {
        CloseHandle(outR); CloseHandle(outW);
        return co;
    }
    CloseHandle(outW);

    char rb[8192]; DWORD n = 0;
    uint64_t t0 = now_ms();
    while (true) {
        DWORD avail = 0;
        if (!PeekNamedPipe(outR, nullptr, 0, nullptr, &avail, nullptr)) break;
        if (avail > 0) {
            if (!ReadFile(outR, rb, std::min<DWORD>(avail, (DWORD)sizeof rb), &n, nullptr)) break;
            if (co.out.size() < maxOut) co.out.append(rb, std::min<size_t>((size_t)n, maxOut - co.out.size()));
        } else if (WaitForSingleObject(pi.hProcess, 100) == WAIT_OBJECT_0) {
            while (PeekNamedPipe(outR, nullptr, 0, nullptr, &avail, nullptr) && avail > 0) {
                if (!ReadFile(outR, rb, sizeof rb, &n, nullptr)) break;
                if (co.out.size() < maxOut) co.out.append(rb, std::min<size_t>((size_t)n, maxOut - co.out.size()));
            }
            break;
        }
        if ((int)(now_ms() - t0) > timeoutMs) {
            co.timedOut = true;
            TerminateProcess(pi.hProcess, 1);
            break;
        }
    }
    DWORD code = 0; GetExitCodeProcess(pi.hProcess, &code);
    co.exitCode = (int)code;
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread); CloseHandle(outR);
    return co;
}

// --------------------------------------------------------------- vmrun -----
static Json vmrunExec(const std::vector<std::string>& args, int timeoutMs, std::string& err) {
    std::wstring exe = vmrunPath();
    if (exe.empty()) { err = "vmrun.exe bulunamadi (VMware kurulu mu?)"; return Json::obj_(); }
    std::wstring cmd = L"\"" + exe + L"\" -T ws";
    for (auto& a : args) cmd += L" " + utf8_to_wide(a);

    CapOut co = runCapture(cmd, timeoutMs);
    if (co.exitCode == -1 && co.out.empty() && !co.timedOut) {
        err = "vmrun calistirilamadi"; return Json::obj_();
    }
    Json r = Json::obj_();
    r.set("exit", Json::num_((double)co.exitCode));
    r.set("out",  Json::str_(co.out));
    r.set("timeout", Json::bool_(co.timedOut));
    return r;
}

// ------------------------------------------------------------ inventory ----
struct VmEntry {
    std::wstring vmx;        // config yolu
    std::wstring display;    // görünen ad (inventory'den veya dosya adından)
    bool running = false;
    std::string source = "inventory";
};

// inventory.vmls satır taraması: "config = "..."  ve "DisplayName = "..."
static std::vector<VmEntry> parseInventory() {
    std::vector<VmEntry> out;
    wchar_t apath[MAX_PATH] = {0};
    if (FAILED(SHGetFolderPathW(nullptr, CSIDL_APPDATA, nullptr, 0, apath))) return out;
    std::wstring appdata = apath;
    std::wstring inv = appdata + L"\\VMware\\inventory.vmls";

    std::string raw;
    if (!file_read(wide_to_utf8(inv), raw)) return out;

    std::wstring pendingName;
    for (auto& lnRaw : splitLines(raw)) {
        std::string t = trim(lnRaw);
        auto val = [&]() -> std::string {
            size_t q1 = t.find('"');
            if (q1 == std::string::npos) return "";
            size_t q2 = t.find('"', q1 + 1);
            if (q2 == std::string::npos) return "";
            return t.substr(q1 + 1, q2 - q1 - 1);
        };
        if (contains_i(t, "DisplayName")) {
            std::string v = val();
            if (!v.empty()) pendingName = utf8_to_wide(v);
        } else if (contains_i(t, "config") && ends_with(to_lower(val()), ".vmx")) {
            VmEntry e;
            e.vmx = utf8_to_wide(val());
            e.display = pendingName.empty()
                        ? e.vmx.substr(e.vmx.find_last_of(L"\\/") + 1)
                        : pendingName;
            if (e.display.size() > 4 && to_lower(wide_to_utf8(e.display)).rfind(".vmx") == e.display.size() - 4)
                e.display = e.display.substr(0, e.display.size() - 4);
            out.push_back(e);
            pendingName.clear();
        }
    }
    // preferences.ini mruVM girişleri (envanterde olmayan eski VM'ler için)
    std::string pref;
    if (file_read(wide_to_utf8(appdata + L"\\VMware\\preferences.ini"), pref)) {
        for (auto& ln : splitLines(pref)) {
            std::string t = trim(ln);
            if (!starts_with(t, "pref.mruVM")) continue;
            size_t q1 = t.find('"');
            if (q1 == std::string::npos) continue;
            size_t q2 = t.find('"', q1 + 1);
            if (q2 == std::string::npos) continue;
            std::string v = t.substr(q1 + 1, q2 - q1 - 1);
            if (!ends_with(to_lower(v), ".vmx")) continue;
            std::wstring wv = utf8_to_wide(v);
            bool dup = false;
            for (auto& e : out) if (_wcsicmp(e.vmx.c_str(), wv.c_str()) == 0) { dup = true; break; }
            if (!dup) {
                VmEntry e;
                e.vmx = wv;
                e.display = wv.substr(wv.find_last_of(L"\\/") + 1);
                if (e.display.size() > 4) e.display = e.display.substr(0, e.display.size() - 4);
                e.source = "mru";
                out.push_back(e);
            }
        }
    }
    return out;
}

// vmrun list: "Total running VMs: N" + vmx satırları
static std::vector<std::wstring> vmrunListRunning(std::string& err) {
    std::vector<std::wstring> out;
    Json r = vmrunExec({"list"}, 30000, err);
    if (!err.empty()) return out;
    std::string s = r.at("out").asStr();
    size_t p = 0;
    while (p < s.size()) {
        size_t e = s.find('\n', p);
        if (e == std::string::npos) e = s.size();
        std::string ln = trim(s.substr(p, e - p));
        if (ends_with(to_lower(ln), ".vmx")) out.push_back(utf8_to_wide(ln));
        p = e + 1;
    }
    return out;
}

// Tüm VM'ler (envanter + mru + çalışanlar) — tek liste
static std::vector<VmEntry> allVms(std::string& err) {
    auto vms = parseInventory();
    auto running = vmrunListRunning(err);
    for (auto& r : running) {
        bool found = false;
        for (auto& e : vms) if (_wcsicmp(e.vmx.c_str(), r.c_str()) == 0) { e.running = true; found = true; break; }
        if (!found) {
            VmEntry e;
            e.vmx = r;
            e.display = r.substr(r.find_last_of(L"\\/") + 1);
            if (e.display.size() > 4) e.display = e.display.substr(0, e.display.size() - 4);
            e.running = true;
            e.source = "running";
            vms.push_back(e);
        }
    }
    return vms;
}

// İsim veya index ile VM bul ("0", "1", ... veya isim alt kümesi)
static bool resolveVm(const Json& a, VmEntry& out, std::string& err) {
    std::string e2;
    auto vms = allVms(e2);
    if (vms.empty()) { err = "VM bulunamadi (envanter bos mu? VMware actin mi?)" + (e2.empty() ? "" : " — " + e2); return false; }

    int64_t idx = a.at("index").asInt(-1);
    std::string name = a.at("name").asStr();
    if (idx >= 0 && (size_t)idx < vms.size()) { out = vms[(size_t)idx]; return true; }
    if (!name.empty()) {
        std::string low = to_lower(name);
        for (auto& v : vms)
            if (to_lower(wide_to_utf8(v.display)) == low || to_lower(wide_to_utf8(v.vmx)) == low) { out = v; return true; }
        for (auto& v : vms)
            if (contains_i(wide_to_utf8(v.display), name)) { out = v; return true; }
        err = "boyle bir VM yok: " + name;
        return false;
    }
    err = "index veya name gerekli";
    return false;
}

// --------------------------------------------------------------- handlers ---
void registerVmCtlHandlers(Agent& ag) {

    ag.reg("vm.detect", [](const Json& a, std::string& err) -> Json {
        return vmDetectImpl(a, err);
    });

    ag.reg("vm.list", [](const Json&, std::string& err) -> Json {
        auto vms = allVms(err);
        Json arr = Json::arr_();
        for (size_t i = 0; i < vms.size(); i++) {
            Json j = Json::obj_();
            j.set("index",   Json::num_((double)i));
            j.set("name",    Json::str_(wide_to_utf8(vms[i].display)));
            j.set("vmx",     Json::str_(wide_to_utf8(vms[i].vmx)));
            j.set("running", Json::bool_(vms[i].running));
            j.set("source",  Json::str_(vms[i].source));
            arr.push(j);
        }
        Json r = Json::obj_();
        r.set("count", Json::num_((double)arr.arr.size()));
        r.set("vmrun", Json::str_(wide_to_utf8(vmrunPath())));
        r.set("install_dir", Json::str_(wide_to_utf8(vmwareInstallDir())));
        r.set("vms", arr);
        return r;
    });

    ag.reg("vm.start", [](const Json& a, std::string& err) -> Json {
        VmEntry v;
        if (!resolveVm(a, v, err)) return Json::obj_();
        std::string mode = a.at("mode").asStr("gui");       // gui | nogui
        if (mode != "nogui") mode = "gui";
        if (v.running) {
            Json r = Json::obj_();
            r.set("already_running", Json::bool_(true));
            r.set("vmx", Json::str_(wide_to_utf8(v.vmx)));
            return r;
        }
        int timeout = (int)a.at("timeout_ms").asInt(240000);
        Json r = vmrunExec({"start", "\"" + wide_to_utf8(v.vmx) + "\"", mode}, timeout, err);
        if (!err.empty()) return Json::obj_();
        r.set("started", Json::bool_(r.at("exit").asInt(0) == 0));
        r.set("vmx", Json::str_(wide_to_utf8(v.vmx)));
        r.set("name", Json::str_(wide_to_utf8(v.display)));
        return r;
    });

    auto vmPowerCmd = [](const std::string& sub, bool supportsHard) {
        return [sub, supportsHard](const Json& a, std::string& err) -> Json {
            VmEntry v;
            if (!resolveVm(a, v, err)) return Json::obj_();
            std::vector<std::string> args = {sub, "\"" + wide_to_utf8(v.vmx) + "\""};
            if (supportsHard && a.at("hard").asBool(false)) args.push_back("hard");
            int timeout = (int)a.at("timeout_ms").asInt(120000);
            Json r = vmrunExec(args, timeout, err);
            if (!err.empty()) return Json::obj_();
            r.set("vmx", Json::str_(wide_to_utf8(v.vmx)));
            r.set("name", Json::str_(wide_to_utf8(v.display)));
            return r;
        };
    };
    ag.reg("vm.stop",    vmPowerCmd("stop", true));
    ag.reg("vm.reset",   vmPowerCmd("reset", true));
    ag.reg("vm.suspend", vmPowerCmd("suspend", true));
    ag.reg("vm.pause",   vmPowerCmd("pause", false));
    ag.reg("vm.unpause", vmPowerCmd("unpause", false));

    // Genel vmrun: vm.run {"name":"0","sub":"snapshot","args":["snap1"]}
    ag.reg("vm.run", [](const Json& a, std::string& err) -> Json {
        std::string sub = a.at("sub").asStr();
        if (sub.empty()) { err = "sub gerekli (start|stop|reset|suspend|snapshot|...)"; return Json::obj_(); }
        std::vector<std::string> args = {sub};
        // VM gerektiren alt komutlar: ilk argüman olarak vmx ekle
        static const char* withVmx[] = {"start","stop","reset","suspend","pause","unpause","installTools",
                                        "snapshot","deleteSnapshot","revertToSnapshot","listSnapshots",
                                        "checkToolsState","getGuestIPAddress","readVariable","writeVariable",
                                        "copyFileFromHostToGuest","copyFileFromGuestToHost",
                                        "captureScreen","runProgramInGuest","fileExistsInGuest",
                                        "directoryExistsInGuest","createDirectoryInGuest","deleteDirectoryInGuest",
                                        "listDirectoryInGuest","renameFileInGuest","deleteFileInGuest",
                                        "killProcessInGuest","listProcessesInGuest","runScriptInGuest",
                                        "addSharedFolder","removeSharedFolder","listSharedFolders",
                                        "setSharedFolderState","enableSharedFolders","disableSharedFolders",
                                        "upgradevm"};
        bool needVmx = false;
        for (auto* w : withVmx) if (to_lower(sub) == to_lower(w)) { needVmx = true; break; }
        if (needVmx) {
            VmEntry v;
            if (!resolveVm(a, v, err)) return Json::obj_();
            args.push_back("\"" + wide_to_utf8(v.vmx) + "\"");
        }
        if (a.at("args").type == Json::ARR)
            for (auto& x : a.at("args").arr) args.push_back(x.type == Json::STR ? x.str : x.dump());
        int timeout = (int)a.at("timeout_ms").asInt(180000);
        return vmrunExec(args, timeout, err);
    });

    // VMware Workstation arayüzünü aç (boş) veya belirli VM'i sekmeye al
    ag.reg("vm.open", [](const Json& a, std::string& err) -> Json {
        std::wstring dir = vmwareInstallDir();
        if (dir.empty()) { err = "VMware kurulumu bulunamadi"; return Json::obj_(); }
        std::wstring cmd = L"\"" + dir + L"vmware.exe\"";
        if (a.at("name").type == Json::STR || a.at("index").type == Json::NUM) {
            VmEntry v;
            if (!resolveVm(a, v, err)) return Json::obj_();
            cmd += L" \"" + v.vmx + L"\"";
        }
        CapOut co = runCapture(cmd, 5000);
        Json r = Json::obj_();
        r.set("launched", Json::bool_(true));
        r.set("exit", Json::num_((double)co.exitCode));
        return r;
    });

    ag.reg("vm.exec", [](const Json& a, std::string& err) -> Json {
        std::wstring dir = vmwareInstallDir();
        if (dir.empty()) { err = "VMware kurulumu bulunamadi"; return Json::obj_(); }
        // vmware.exe -X (vmx) gibi ek argümanlar da kabul et
        std::wstring cmd = L"\"" + dir + L"vmware.exe\"";
        if (a.at("args").type == Json::STR) cmd += L" " + utf8_to_wide(a.at("args").asStr());
        CapOut co = runCapture(cmd, 5000);
        return Json::obj_().set("launched", Json::bool_(true)).set("exit", Json::num_((double)co.exitCode));
    });

    // ------------------------------------------------------------- VMX ----
    ag.reg("vm.vmx.get", [](const Json& a, std::string& err) -> Json {
        std::string path = a.at("path").asStr();
        if (path.empty()) {
            VmEntry v;
            if (!resolveVm(a, v, err)) return Json::obj_();
            path = wide_to_utf8(v.vmx);
        }
        std::string raw;
        if (!file_read(path, raw)) { err = "vmx okunamadi: " + path; return Json::obj_(); }
        Json kv = Json::obj_();
        size_t p = 0;
        while (p < raw.size()) {
            size_t e = raw.find('\n', p);
            if (e == std::string::npos) e = raw.size();
            std::string ln = trim(raw.substr(p, e - p));
            p = e + 1;
            if (ln.empty() || ln[0] == '#') continue;
            size_t eq = ln.find('=');
            if (eq == std::string::npos) continue;
            std::string k = trim(ln.substr(0, eq));
            std::string v = trim(ln.substr(eq + 1));
            if (v.size() >= 2 && v.front() == '"' && v.back() == '"') v = v.substr(1, v.size() - 2);
            kv.set(k, Json::str_(v));
        }
        Json r = Json::obj_();
        r.set("path", Json::str_(path));
        r.set("kv", kv);
        return r;
    });

    ag.reg("vm.vmx.set", [](const Json& a, std::string& err) -> Json {
        std::string path = a.at("path").asStr();
        if (path.empty()) {
            VmEntry v;
            if (!resolveVm(a, v, err)) return Json::obj_();
            path = wide_to_utf8(v.vmx);
        }
        std::string key = a.at("key").asStr(), value = a.at("value").asStr();
        if (key.empty()) { err = "key gerekli"; return Json::obj_(); }
        std::string raw;
        if (!file_read(path, raw)) { err = "vmx okunamadi: " + path; return Json::obj_(); }

        std::string line = key + " = \"" + value + "\"\n";
        std::string out;
        bool replaced = false;
        size_t p = 0;
        while (p < raw.size()) {
            size_t e = raw.find('\n', p);
            if (e == std::string::npos) e = raw.size();
            std::string ln = raw.substr(p, e - p);
            p = e + 1;
            std::string t = trim(ln);
            if (!t.empty() && t[0] != '#' && to_lower(t).rfind(to_lower(key) + " ", 0) == 0) {
                out += line; replaced = true;
            } else out += ln + "\n";
        }
        if (!replaced) out += line;
        // yedek
        file_write(path + ".zbx.bak", raw);
        if (!file_write(path, out)) { err = "vmx yazilamadi"; return Json::obj_(); }
        return Json::obj_().set("ok", Json::bool_(true)).set("replaced", Json::bool_(replaced)).set("key", Json::str_(key));
    });
}

} // namespace zb
#endif
