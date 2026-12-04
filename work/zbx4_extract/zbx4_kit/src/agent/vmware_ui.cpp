// ============================================================================
// vmware_ui.cpp — VMware UI framework TESPİTİ + pencere/menü otomasyonu
// Blok başlıkları Türkçe, satır içi yorumlar İngilizce.
//
// UniversalMVPUIAlgorithm_QT (Qt widget ağacını bellekten okuyan algoritma)
// Win32 dünyasındaki karşılığı burada: pencere ağacı (EnumWindows), menü
// ağacı (GetMenu/MSAA), komut tetikleme (WM_COMMAND), MSAA accDoAction.
//
// vm.detect çıktısı: Qt mi, MFC mi, WTL mi, custom Win32/C++ mi → kanıtlarla.
// ============================================================================
#include "vmware.h"
#include "caps_sys.h"

#ifdef _WIN32

#include <tlhelp32.h>
#include <oleacc.h>     // MSAA: IAccessible, AccessibleObjectFromWindow
#include <ole2.h>

#pragma comment(lib, "oleacc.lib")
#pragma comment(lib, "ole32.lib")

namespace zb {

// ---------------------------------------------------------- yardımcılar ----
struct WinInfo { HWND h; DWORD pid, tid; std::wstring title, cls; RECT r; bool visible; };

static BOOL CALLBACK collectWins(HWND h, LPARAM lp) {
    auto* out = (std::vector<WinInfo>*)lp;
    WinInfo w;
    w.h = h;
    w.tid = GetWindowThreadProcessId(h, &w.pid);
    int n = GetWindowTextW(h, nullptr, 0);
    if (n > 0) { std::wstring t((size_t)n + 1, 0); GetWindowTextW(h, &t[0], n + 1); t.resize(n); w.title = t; }
    wchar_t cls[256] = {0}; GetClassNameW(h, cls, 256); w.cls = cls;
    GetWindowRect(h, &w.r);
    w.visible = IsWindowVisible(h) != FALSE;
    out->push_back(std::move(w));
    return TRUE;
}

static std::vector<WinInfo> windowsOfPid(DWORD pid, bool visibleOnly) {
    std::vector<WinInfo> all, out;
    EnumWindows(collectWins, (LPARAM)&all);
    for (auto& w : all) {
        if (w.pid != pid) continue;
        if (visibleOnly && !w.visible) continue;
        out.push_back(w);
    }
    return out;
}

static std::vector<std::wstring> modulesOfPid(DWORD pid) {
    std::vector<std::wstring> out;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap == INVALID_HANDLE_VALUE) return out;
    MODULEENTRY32W me; memset(&me, 0, sizeof me); me.dwSize = sizeof me;
    if (Module32FirstW(snap, &me)) do out.push_back(me.szExePath); while (Module32NextW(snap, &me));
    CloseHandle(snap);
    return out;
}

// vmware.exe / vmware-vmx.exe süreçlerini bul
static std::vector<WinProcRow> vmwareProcs() {
    std::string e2;
    auto all = snapshotProcs(e2);
    std::vector<WinProcRow> out;
    for (auto& p : all) {
        std::string n = to_lower(wide_to_utf8(p.name));
        if (n == "vmware.exe" || n == "vmware-vmx.exe" || n == "vmrun.exe" ||
            n == "vmware-tray.exe" || n == "vmware-authd.exe")
            out.push_back(p);
    }
    return out;
}

// ------------------------------------------------------------- HMENU dump --
static Json dumpMenu(HMENU m, int depth, int maxDepth) {
    Json arr = Json::arr_();
    if (!m || depth > maxDepth) return arr;
    int n = GetMenuItemCount(m);
    for (int i = 0; i < n; i++) {
        MENUITEMINFOW mi; memset(&mi, 0, sizeof mi);
        mi.cbSize = sizeof mi;
        mi.fMask = MIIM_ID | MIIM_SUBMENU | MIIM_STATE | MIIM_STRING | MIIM_FTYPE;
        wchar_t txt[512] = {0};
        mi.dwTypeData = txt; mi.cch = 512;
        if (!GetMenuItemInfoW(m, (UINT)i, TRUE, &mi)) continue;
        Json j = Json::obj_();
        j.set("i",      Json::num_((double)i));
        j.set("text",   Json::str_(wide_to_utf8(mi.dwTypeData ? txt : L"")));
        j.set("id",     Json::num_((double)mi.wID));
        j.set("sep",    Json::bool_((mi.fType & MFT_SEPARATOR) != 0));
        j.set("enabled",Json::bool_((mi.fState & MFS_DISABLED) == 0));
        j.set("checked",Json::bool_((mi.fState & MFS_CHECKED) != 0));
        if (mi.hSubMenu) j.set("submenu", dumpMenu(mi.hSubMenu, depth + 1, maxDepth));
        arr.push(j);
    }
    return arr;
}

// ------------------------------------------------------------- MSAA dump ---
static const char* msaaRoleName(long r) {
    switch (r) {
        case 2:  return "menubar";
        case 11: return "menuitem";
        case 12: return "menupopup";
        case 43: return "pushbutton";
        case 37: return "pane";
        case 38: return "client";
        case 33: return "page";
        case 34: return "listitem";
        case 10: return "popupmenu";
        case 30: return "combobox";
        case 42: return "edit";
        case 21: return "toolbar";
        case 22: return "statusbar";
        case 25: return "outline";
        case 26: return "outlineitem";
        case 44: return "checkbutton";
        case 45: return "radiobutton";
        case 9:  return "window";
        case 0:  return "titlebar";
        case 4:  return "dialog";
        case 3:  return "scrollbar";
        case 7:  return "text";
        case 36: return "table";
        case 29: return "graphic";
        default: return "other";
    }
}

static Json accInfo(IAccessible* acc, long childId, int depth, int maxDepth, size_t& budget) {
    Json j = Json::obj_();
    if (budget-- == 0) return j;
    VARIANT vid; vid.vt = VT_I4; vid.lVal = childId;

    BSTR name = nullptr;
    if (acc->get_accName(vid, &name) == S_OK && name) { j.set("name", Json::str_(wide_to_utf8(name))); SysFreeString(name); }
    VARIANT role; VariantInit(&role);
    if (acc->get_accRole(vid, &role) == S_OK && role.vt == VT_I4) {
        j.set("role", Json::str_(msaaRoleName(role.lVal)));
        j.set("role_id", Json::num_((double)role.lVal));
    }
    VariantClear(&role);
    VARIANT st; VariantInit(&st);
    if (acc->get_accState(vid, &st) == S_OK && st.vt == VT_I4) {
        j.set("focusable", Json::bool_((st.lVal & STATE_SYSTEM_FOCUSABLE) != 0));
        j.set("focused",   Json::bool_((st.lVal & STATE_SYSTEM_FOCUSED) != 0));
        j.set("disabled",  Json::bool_((st.lVal & STATE_SYSTEM_UNAVAILABLE) != 0));
    }
    VariantClear(&st);

    if (depth < maxDepth) {
        // sadece compound çocuklar (IAccessible olanlar) ağaçta; simple children say
        long n = 0;
        if (acc->get_accChildCount(&n) == S_OK && n > 0) {
            std::vector<VARIANT> kids((size_t)n);
            for (auto& v : kids) VariantInit(&v);
            long got = 0;
            if (AccessibleChildren(acc, 0, n, kids.data(), &got) == S_OK) {
                Json arr = Json::arr_();
                for (long i = 0; i < got; i++) {
                    if (kids[(size_t)i].vt == VT_DISPATCH && kids[(size_t)i].pdispVal) {
                        IAccessible* ca = nullptr;
                        if (kids[(size_t)i].pdispVal->QueryInterface(IID_IAccessible, (void**)&ca) == S_OK && ca) {
                            arr.push(accInfo(ca, CHILDID_SELF, depth + 1, maxDepth, budget));
                            ca->Release();
                        }
                    }
                }
                if (arr.arr.size()) j.set("children", arr);
                j.set("child_count", Json::num_((double)got));
            }
            for (auto& v : kids) VariantClear(&v);
        }
    }
    return j;
}

static DWORD objidFromName(const std::string& s) {
    if (s == "client") return OBJID_CLIENT;
    if (s == "sysmenu") return OBJID_SYSMENU;
    if (s == "titlebar") return OBJID_TITLEBAR;
    if (s == "window") return OBJID_WINDOW;
    return OBJID_MENU;   // default
}

// ================================================================ vm.detect =
Json vmDetectImpl(const Json& a, std::string& err) {
    (void)a;
    Json r = Json::obj_();
    r.set("ts", Json::str_(now_iso()));

    auto procs = vmwareProcs();
    Json pj = Json::arr_();
    bool vmUiRunning = false;
    DWORD uiPid = 0;
    for (auto& p : procs) {
        Json j = Json::obj_();
        j.set("pid",  Json::num_((double)p.pid));
        j.set("name", Json::str_(wide_to_utf8(p.name)));
        j.set("path", Json::str_(wide_to_utf8(p.path)));
        if (to_lower(wide_to_utf8(p.name)) == "vmware.exe") { vmUiRunning = true; uiPid = p.pid; }
        pj.push(j);
    }
    r.set("processes", pj);

    // UI analizi (vmware.exe çalışıyorsa)
    bool qtFound = false, mfcFound = false, dotnetFound = false, cefFound = false;
    Json evidence = Json::arr_();
    if (vmUiRunning) {
        for (auto& m : modulesOfPid(uiPid)) {
            std::string n = wide_to_utf8(m);
            std::string ln = to_lower(n);
            if (!qtFound && (ln.find("qt5core") != std::string::npos || ln.find("qt6core") != std::string::npos ||
                             ln.find("qt5widgets") != std::string::npos || ln.find("qt6widgets") != std::string::npos)) {
                qtFound = true;
                evidence.push(Json::str_("modul: " + n));
            }
            if (!mfcFound && ln.find("mfc") != std::string::npos && ln.find(".dll") != std::string::npos) {
                mfcFound = true;
                evidence.push(Json::str_("modul: " + n));
            }
            if (!dotnetFound && (ln.find("clr.dll") != std::string::npos || ln.find("wpfgfx") != std::string::npos)) {
                dotnetFound = true;
                evidence.push(Json::str_("modul: " + n));
            }
            if (!cefFound && (ln.find("libcef") != std::string::npos || ln.find("chromium") != std::string::npos)) {
                cefFound = true;
                evidence.push(Json::str_("modul: " + n));
            }
        }

        auto wins = windowsOfPid(uiPid, false);
        Json wj = Json::arr_();
        HWND mainH = nullptr; size_t bestArea = 0;
        for (auto& w : wins) {
            Json j = Json::obj_();
            char hb[32]; snprintf(hb, sizeof hb, "0x%llX", (unsigned long long)(uintptr_t)w.h);
            j.set("hwnd",   Json::str_(hb));
            j.set("title",  Json::str_(wide_to_utf8(w.title)));
            j.set("class",  Json::str_(wide_to_utf8(w.cls)));
            j.set("visible",Json::bool_(w.visible));
            Json rc = Json::obj_();
            rc.set("x", Json::num_((double)w.r.left)); rc.set("y", Json::num_((double)w.r.top));
            rc.set("w", Json::num_((double)(w.r.right - w.r.left)));
            rc.set("h", Json::num_((double)(w.r.bottom - w.r.top)));
            j.set("rect", rc);
            // Qt pencere sınıf kanıtı
            std::string cls = wide_to_utf8(w.cls);
            if (cls.rfind("Qt5", 0) == 0 || cls.rfind("Qt6", 0) == 0 || cls.rfind("QWidget", 0) == 0) {
                qtFound = true;
                evidence.push(Json::str_("pencere sinifi: " + cls));
            }
            if (cls.rfind("Afx:", 0) == 0) {
                mfcFound = true;
                evidence.push(Json::str_("pencere sinifi: " + cls));
            }
            size_t area = (size_t)std::max<LONGLONG>(0, w.r.right - w.r.left) * (size_t)std::max<LONGLONG>(0, w.r.bottom - w.r.top);
            if (w.visible && area > bestArea) { bestArea = area; mainH = w.h; }
            wj.push(j);
        }
        r.set("windows", wj);

        if (mainH) {
            char hb[32]; snprintf(hb, sizeof hb, "0x%llX", (unsigned long long)(uintptr_t)mainH);
            Json ui = Json::obj_();
            ui.set("main_hwnd", Json::str_(hb));
            HMENU menu = GetMenu(mainH);
            if (menu) {
                ui.set("menu_type", Json::str_("hmenu"));
                Json tops = Json::arr_();
                int n = GetMenuItemCount(menu);
                for (int i = 0; i < n; i++) {
                    wchar_t t[256] = {0};
                    MENUITEMINFOW mi; memset(&mi, 0, sizeof mi);
                    mi.cbSize = sizeof mi; mi.fMask = MIIM_STRING; mi.dwTypeData = t; mi.cch = 256;
                    if (GetMenuItemInfoW(menu, (UINT)i, TRUE, &mi)) tops.push(Json::str_(wide_to_utf8(t)));
                }
                ui.set("menu_items", tops);
            } else {
                ui.set("menu_type", Json::str_("custom (HMENU yok — MSAA/SendInput kullan)"));
            }
            r.set("ui", ui);
        }
    }

    // --------------------------------------------------------------- sonuç --
    std::string fw, fwDetail;
    if (qtFound)          { fw = "qt";         fwDetail = "Qt (QWidget) — UniversalMVPUIAlgorithm_QT yaklasimi uygulanabilir"; }
    else if (dotnetFound) { fw = "winforms-wpf"; fwDetail = ".NET (WinForms/WPF) — UIA/MSAA otomasyonu"; }
    else if (cefFound)    { fw = "cef";        fwDetail = "Chromium Embedded — DOM otomasyonu gerekir"; }
    else if (mfcFound)    { fw = "mfc";        fwDetail = "MFC — Win32 HMENU/WM_COMMAND otomasyonu"; }
    else                  { fw = "custom-win32-cpp"; fwDetail = "Ozel C++/Win32 catisi (Qt/MFC/.NET degil) — Win32+MSAA+SendInput kontrolcusu dogru secim"; }

    Json f = Json::obj_();
    f.set("framework",   Json::str_(fw));
    f.set("detail",      Json::str_(fwDetail));
    f.set("ui_running",  Json::bool_(vmUiRunning));
    f.set("evidence",    evidence);
    f.set("controller",  Json::str_(fw == "qt" ? "UniversalMVPUIAlgorithm_QT" : "zbx win32-ctl (vm.ui.* + vm.msaa + vm.mem.*)"));
    r.set("framework", f);
    if (!vmUiRunning)
        r.set("not_running", Json::str_("vmware.exe calismiyor — vm.open ile acabilirsin"));

    return r;
}

// ============================================================== handlers ====
void registerVmUiHandlers(Agent& ag) {

    // vmware.exe ana penceresini bul (args.hwnd verilmişse onu kullan)
    auto mainVmwareHwnd = [](const Json& a) -> HWND {
        if (HWND h = hwndFromJson(a)) return h;
        for (auto& p : vmwareProcs()) {
            if (to_lower(wide_to_utf8(p.name)) != "vmware.exe") continue;
            auto wins = windowsOfPid(p.pid, true);
            size_t bestArea = 0; HWND best = nullptr;
            for (auto& w : wins) {
                size_t area = (size_t)std::max<LONGLONG>(0, w.r.right - w.r.left) * (size_t)std::max<LONGLONG>(0, w.r.bottom - w.r.top);
                if (area > bestArea) { bestArea = area; best = w.h; }
            }
            if (best) return best;
        }
        return nullptr;
    };

    // ---------------------------------------------------------- vm.ui.tree --
    ag.reg("vm.ui.tree", [mainVmwareHwnd](const Json& a, std::string& err) -> Json {
        HWND root = mainVmwareHwnd(a);
        if (!root) { err = "vmware.exe penceresi bulunamadi (calisiyor mu? vm.open dene)"; return Json::obj_(); }

        std::vector<WinInfo> all;
        EnumChildWindows(root, collectWins, (LPARAM)&all);

        Json arr = Json::arr_();
        int maxNodes = (int)a.at("max").asInt(400);
        for (auto& w : all) {
            Json j = Json::obj_();
            char hb[32]; snprintf(hb, sizeof hb, "0x%llX", (unsigned long long)(uintptr_t)w.h);
            j.set("hwnd",   Json::str_(hb));
            j.set("class",  Json::str_(wide_to_utf8(w.cls)));
            j.set("text",   Json::str_(wide_to_utf8(w.title)));
            j.set("visible",Json::bool_(w.visible));
            Json rc = Json::obj_();
            rc.set("x", Json::num_((double)w.r.left)); rc.set("y", Json::num_((double)w.r.top));
            rc.set("w", Json::num_((double)(w.r.right - w.r.left)));
            rc.set("h", Json::num_((double)(w.r.bottom - w.r.top)));
            j.set("rect", rc);
            arr.push(j);
            if ((int)arr.arr.size() >= maxNodes) break;
        }
        Json r = Json::obj_();
        char hb[32]; snprintf(hb, sizeof hb, "0x%llX", (unsigned long long)(uintptr_t)root);
        r.set("root", Json::str_(hb));
        r.set("count", Json::num_((double)arr.arr.size()));
        r.set("children", arr);
        return r;
    });

    // --------------------------------------------------------- vm.ui.menus --
    ag.reg("vm.ui.menus", [mainVmwareHwnd](const Json& a, std::string& err) -> Json {
        HWND h = mainVmwareHwnd(a);
        if (!h) { err = "vmware.exe penceresi bulunamadi"; return Json::obj_(); }
        HMENU m = GetMenu(h);
        if (!m) {
            // HMENU yok → MSAA ile menü ağacını dene
            Json r = Json::obj_();
            r.set("menu_type", Json::str_("custom"));
            r.set("hint", Json::str_("HMENU yok; vm.msaa {\"objid\":\"menu\"} ile erisilebilirlik agacina bak veya vm.ui.keys {ALT}f ile SendInput kullan"));
            return r;
        }
        int maxDepth = (int)a.at("depth").asInt(4);
        Json r = Json::obj_();
        r.set("menu_type", Json::str_("hmenu"));
        r.set("menus", dumpMenu(m, 0, maxDepth));
        return r;
    });

    // ----------------------------------------------------------- vm.ui.cmd --
    ag.reg("vm.ui.cmd", [mainVmwareHwnd](const Json& a, std::string& err) -> Json {
        HWND h = mainVmwareHwnd(a);
        if (!h) { err = "vmware.exe penceresi bulunamadi"; return Json::obj_(); }
        int64_t id = a.at("id").asInt(-1);
        if (id < 0) { err = "id gerekli (vm.ui.menus cikisindaki komut id'si)"; return Json::obj_(); }
        PostMessageW(h, WM_COMMAND, MAKEWPARAM((WORD)id, 0), 0);
        Json r = Json::obj_();
        r.set("posted", Json::bool_(true));
        r.set("cmd_id", Json::num_((double)id));
        return r;
    });

    // ------------------------------------------ vm.ui.keys / vm.ui.click ----
    // input.keys/input.click zaten hwnd hedefli çalışıyor — VMware kısayolu:
    ag.reg("vm.ui.keys",  [](const Json& a, std::string& err) -> Json {
        return inputKeysImpl(a, err);
    });
    ag.reg("vm.ui.click", [](const Json& a, std::string& err) -> Json {
        return inputClickImpl(a, err);
    });

    // ------------------------------------------------------------- vm.msaa --
    ag.reg("vm.msaa", [mainVmwareHwnd](const Json& a, std::string& err) -> Json {
        HWND h = mainVmwareHwnd(a);
        if (!h) { err = "vmware.exe penceresi bulunamadi"; return Json::obj_(); }
        DWORD objid = objidFromName(a.at("objid").asStr("menu"));
        int depth = (int)a.at("depth").asInt(2);
        size_t budget = (size_t)a.at("max").asInt(300);

        CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
        IAccessible* acc = nullptr;
        HRESULT hr = AccessibleObjectFromWindow(h, objid, IID_IAccessible, (void**)&acc);
        if (hr != S_OK || !acc) {
            err = "MSAA erisilebilirlik nesnesi alinamadi (objid: " + a.at("objid").asStr("menu") +
                  ", hr=" + std::to_string((long)hr) + ")";
            CoUninitialize();
            return Json::obj_();
        }
        size_t b = budget;
        Json tree = accInfo(acc, CHILDID_SELF, 0, depth, b);
        acc->Release();
        CoUninitialize();

        Json r = Json::obj_();
        char hb[32]; snprintf(hb, sizeof hb, "0x%llX", (unsigned long long)(uintptr_t)h);
        r.set("hwnd", Json::str_(hb));
        r.set("objid", a.at("objid"));
        r.set("tree", tree);
        return r;
    });

    // -------------------------------------------------- vm.msaa.action ------
    // path: çocuk indeksleri — örn [0,2] = menübar→File→üçüncü öğe
    ag.reg("vm.msaa.action", [mainVmwareHwnd](const Json& a, std::string& err) -> Json {
        HWND h = mainVmwareHwnd(a);
        if (!h) { err = "vmware.exe penceresi bulunamadi"; return Json::obj_(); }
        DWORD objid = objidFromName(a.at("objid").asStr("menu"));
        if (a.at("path").type != Json::ARR) { err = "path gerekli: [indeks,...]"; return Json::obj_(); }

        CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
        IAccessible* acc = nullptr;
        if (AccessibleObjectFromWindow(h, objid, IID_IAccessible, (void**)&acc) != S_OK || !acc) {
            CoUninitialize();
            err = "MSAA nesnesi alinamadi"; return Json::obj_();
        }
        // path boyunca in
        IAccessible* cur = acc; acc = nullptr; // ownership dance
        bool ok = true;
        std::string walked;
        for (auto& step : a.at("path").arr) {
            long idx = (long)step.asInt(0);
            long n = 0;
            if (cur->get_accChildCount(&n) != S_OK || n <= 0) { ok = false; break; }
            std::vector<VARIANT> kids((size_t)n);
            for (auto& v : kids) VariantInit(&v);
            long got = 0;
            HRESULT hr = AccessibleChildren(cur, 0, n, kids.data(), &got);
            IAccessible* next = nullptr;
            bool found = false;
            if (hr == S_OK) {
                for (long i = 0; i < got; i++) {
                    if (kids[(size_t)i].vt == VT_DISPATCH && kids[(size_t)i].pdispVal) {
                        if (i == idx) {
                            kids[(size_t)i].pdispVal->QueryInterface(IID_IAccessible, (void**)&next);
                            found = true; break;
                        }
                    } else if (kids[(size_t)i].vt == VT_I4 && kids[(size_t)i].lVal == idx) {
                        // simple child — cur üzerinde childId ile aksiyon
                        VARIANT vid; vid.vt = VT_I4; vid.lVal = idx;
                        BSTR nm = nullptr;
                        if (cur->get_accName(vid, &nm) == S_OK && nm) { walked += wide_to_utf8(nm) + " "; SysFreeString(nm); }
                        HRESULT da = cur->accDoDefaultAction(vid);
                        cur->Release(); cur = nullptr;
                        for (auto& v : kids) VariantClear(&v);
                        CoUninitialize();
                        Json r = Json::obj_();
                        r.set("done", Json::bool_(da == S_OK));
                        r.set("walked", Json::str_(walked));
                        if (da != S_OK) r.set("hint", Json::str_("accDoAction desteklenmedi — vm.ui.keys/SendInput kullan"));
                        return r;
                    }
                }
            }
            for (auto& v : kids) VariantClear(&v);
            if (!found || !next) { ok = false; break; }
            BSTR nm = nullptr;
            VARIANT self; self.vt = VT_I4; self.lVal = CHILDID_SELF;
            if (next->get_accName(self, &nm) == S_OK && nm) { walked += wide_to_utf8(nm) + " "; SysFreeString(nm); }
            cur->Release();
            cur = next;
        }
        if (ok && cur) {
            VARIANT self; self.vt = VT_I4; self.lVal = CHILDID_SELF;
            HRESULT da = cur->accDoDefaultAction(self);
            cur->Release();
            CoUninitialize();
            Json r = Json::obj_();
            r.set("done", Json::bool_(da == S_OK));
            r.set("walked", Json::str_(walked));
            return r;
        }
        if (cur) cur->Release();
        CoUninitialize();
        err = "path cözülemedi (indeks disi mi?)";
        return Json::obj_();
    });
}

} // namespace zb
#endif
