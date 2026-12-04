// ============================================================================
// caps_sys.cpp — Proje 1: süreç/pencere/girdi/SS/pano yetenekleri
//
// WINDOWS tarafı: Toolhelp32 (süreç), EnumWindows (pencere), SendInput
// (klavye/fare), GDI+ (PNG ekran görüntüsü), Clipboard API.
// LINUX tarafı (ZB_TEST_AGENT): /proc tabanlı test alt kümesi.
// ============================================================================
#include "caps_sys.h"

#ifdef _WIN32
// ======================================================== WINDOWS IMPL ====
#include <tlhelp32.h>
#include <psapi.h>
#include <shellapi.h>
#include <wtypes.h>     // PROPID (gdiplus başlıkları için gerek)
#include <gdiplus.h>
#include <objbase.h>

#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "psapi.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "gdiplus.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "advapi32.lib")   // GetUserNameW / yetkiler

#ifndef PW_RENDERFULLCONTENT
#define PW_RENDERFULLCONTENT 0x00000002
#endif

namespace zb {

// ----------------------------------------------------------- SeDebugPriv ----
// Bellek okuma (vmware-vmx.exe) için debug ayrıcalığı isteyeceğiz.
static void enableDebugPrivilege() {
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) return;
    LUID luid;
    if (LookupPrivilegeValueW(nullptr, L"SeDebugPrivilege", &luid)) {
        TOKEN_PRIVILEGES tp; memset(&tp, 0, sizeof tp);
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        AdjustTokenPrivileges(tok, FALSE, &tp, sizeof tp, nullptr, nullptr);
    }
    CloseHandle(tok);
}

// ---------------------------------------------------------------- sys.info --
static Json sysInfo() {
    Json j = Json::obj_();
    j.set("host", Json::str_(hostName()));

    char ver[64] = "unknown";
    RTL_OSVERSIONINFOW oi; memset(&oi, 0, sizeof oi); oi.dwOSVersionInfoSize = sizeof oi;
    // RtlGetVersion yalan söylemez (VerifyVersionInfo gibi uyumluluk maskesi yok)
    typedef LONG (WINAPI *RtlGetVersionFn)(PRTL_OSVERSIONINFOW);
    if (HMODULE ntdll = GetModuleHandleW(L"ntdll.dll")) {
        if (auto f = (RtlGetVersionFn)GetProcAddress(ntdll, "RtlGetVersion")) {
            if (f(&oi) == 0) snprintf(ver, sizeof ver, "%lu.%lu.%lu",
                                      oi.dwMajorVersion, oi.dwMinorVersion, oi.dwBuildNumber);
        }
    }
    j.set("os",     Json::str_(std::string("Windows ") + ver));
    j.set("arch",   Json::str_("x64"));
    {
        WCHAR ub[256] = {0}; DWORD un = 256;
        GetUserNameW(ub, &un);
        j.set("user", Json::str_(wide_to_utf8(ub)));
    }
    j.set("uptime", Json::num_((double)(GetTickCount64() / 1000)));
    j.set("proto",  Json::str_("zbx4-win"));
    return j;
}

// ---------------------------------------------------------------- ps.list ---
std::vector<WinProcRow> snapshotProcs(std::string& err) {
    std::vector<WinProcRow> out;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) { err = "snapshot hatasi"; return out; }
    PROCESSENTRY32W pe; memset(&pe, 0, sizeof pe); pe.dwSize = sizeof pe;
    if (Process32FirstW(snap, &pe)) {
        do {
            WinProcRow r;
            r.pid = pe.th32ProcessID; r.ppid = pe.th32ParentProcessID;
            r.name = pe.szExeFile;
            HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, r.pid);
            if (h) {
                WCHAR p[MAX_PATH]; DWORD n = MAX_PATH;
                if (QueryFullProcessImageNameW(h, 0, p, &n)) r.path = p;
                CloseHandle(h);
            }
            out.push_back(std::move(r));
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return out;
}

static Json psList(const Json& a, std::string& err) {
    std::string filter = a.at("filter").asStr("");
    size_t limit = (size_t)a.at("limit").asInt(500);
    auto rows = snapshotProcs(err);
    Json arr = Json::arr_();
    for (auto& r : rows) {
        std::string n = wide_to_utf8(r.name);
        if (!filter.empty() && !contains_i(n, filter) && !contains_i(wide_to_utf8(r.path), filter)) continue;
        Json j = Json::obj_();
        j.set("pid",    Json::num_((double)r.pid));
        j.set("ppid",   Json::num_((double)r.ppid));
        j.set("name",   Json::str_(n));
        j.set("path",   Json::str_(wide_to_utf8(r.path)));
        arr.push(j);
        if (arr.arr.size() >= limit) break;
    }
    Json ret = Json::obj_();
    ret.set("count", Json::num_((double)arr.arr.size()));
    ret.set("procs", arr);
    return ret;
}

static Json psKill(const Json& a, std::string& err) {
    // pid veya name ile öldür; kendimizi koru
    DWORD self = GetCurrentProcessId();
    auto killOne = [&](DWORD pid) -> bool {
        if (pid == self) { err = "agent kendini olduremez"; return false; }
        HANDLE h = OpenProcess(PROCESS_TERMINATE, FALSE, pid);
        if (!h) return false;
        BOOL ok = TerminateProcess(h, 1);
        CloseHandle(h);
        return ok != FALSE;
    };
    int killed = 0, failed = 0;
    if (a.at("pid").type == Json::NUM) {
        DWORD pid = (DWORD)a.at("pid").asInt();
        if (killOne(pid)) killed++; else { failed++; err = "oldurulemedi pid=" + std::to_string(pid) + " (yetki?)"; }
    } else if (a.at("name").type == Json::STR) {
        std::string name = to_lower(a.at("name").asStr());
        std::string e2;
        for (auto& r : snapshotProcs(e2)) {
            if (to_lower(wide_to_utf8(r.name)) == name) {
                if (killOne(r.pid)) killed++; else failed++;
            }
        }
        if (killed == 0 && failed == 0) err = "boyle bir surec yok: " + name;
    } else err = "pid veya name gerekli";
    return Json::obj_().set("killed", Json::num_((double)killed)).set("failed", Json::num_((double)failed));
}

static Json psStart(const Json& a, std::string& err) {
    std::wstring exe  = utf8_to_wide(a.at("exe").asStr());
    std::wstring args = utf8_to_wide(a.at("args").asStr(""));
    std::wstring cwd  = utf8_to_wide(a.at("cwd").asStr(""));

    std::wstring cmd = exe;
    if (!args.empty()) cmd += L" " + args;
    std::vector<wchar_t> buf(cmd.begin(), cmd.end()); buf.push_back(0);

    STARTUPINFOW si; memset(&si, 0, sizeof si); si.cb = sizeof si;
    si.dwFlags = STARTF_USESHOWWINDOW; si.wShowWindow = SW_SHOWNORMAL;
    PROCESS_INFORMATION pi; memset(&pi, 0, sizeof pi);
    BOOL ok = CreateProcessW(nullptr, buf.data(), nullptr, nullptr, FALSE,
                             0, nullptr, cwd.empty() ? nullptr : cwd.c_str(), &si, &pi);
    if (!ok) { err = "CreateProcess hatasi " + std::to_string(GetLastError()); return Json::obj_(); }
    CloseHandle(pi.hThread);
    DWORD pid = pi.dwProcessId;
    CloseHandle(pi.hProcess);
    return Json::obj_().set("pid", Json::num_((double)pid)).set("ok", Json::bool_(true));
}

// ---------------------------------------------------------------- win.list --
struct WinRow { HWND hwnd; DWORD pid, tid; std::wstring title, cls; RECT r; bool visible; };

static BOOL CALLBACK enumWinProc(HWND h, LPARAM lp) {
    auto* rows = (std::vector<WinRow>*)lp;
    WinRow w;
    w.hwnd = h;
    w.tid = GetWindowThreadProcessId(h, &w.pid);
    int n = GetWindowTextW(h, nullptr, 0);
    if (n > 0) { std::wstring t(n + 1, 0); GetWindowTextW(h, &t[0], n + 1); t.resize(n); w.title = t; }
    wchar_t cls[256] = {0}; GetClassNameW(h, cls, 256); w.cls = cls;
    GetWindowRect(h, &w.r);
    w.visible = IsWindowVisible(h) != FALSE;
    rows->push_back(std::move(w));
    return TRUE;
}

static Json winList(const Json& a, std::string& err) {
    std::string filter = a.at("filter").asStr("");
    bool all = a.at("all").asBool(false);
    size_t limit = (size_t)a.at("limit").asInt(400);
    std::vector<WinRow> rows;
    EnumWindows(enumWinProc, (LPARAM)&rows);
    Json arr = Json::arr_();
    HWND fg = GetForegroundWindow();
    for (auto& w : rows) {
        if (!all) {
            // default: görünür VE başlıklı pencereler
            if (!w.visible || w.title.empty()) continue;
        }
        std::string title = wide_to_utf8(w.title);
        std::string cls   = wide_to_utf8(w.cls);
        if (!filter.empty() && !contains_i(title, filter) && !contains_i(cls, filter)) continue;
        Json j = Json::obj_();
        char hb[32]; snprintf(hb, sizeof hb, "0x%llX", (unsigned long long)(uintptr_t)w.hwnd);
        j.set("hwnd",   Json::str_(hb));
        j.set("pid",    Json::num_((double)w.pid));
        j.set("tid",    Json::num_((double)w.tid));
        j.set("title",  Json::str_(title));
        j.set("class",  Json::str_(cls));
        j.set("visible",Json::bool_(w.visible));
        j.set("fg",     Json::bool_(w.hwnd == fg));
        Json r = Json::obj_();
        r.set("x", Json::num_((double)w.r.left));   r.set("y", Json::num_((double)w.r.top));
        r.set("w", Json::num_((double)(w.r.right - w.r.left)));
        r.set("h", Json::num_((double)(w.r.bottom - w.r.top)));
        j.set("rect", r);
        WINDOWPLACEMENT wp; memset(&wp, 0, sizeof wp); wp.length = sizeof wp;
        GetWindowPlacement(w.hwnd, &wp);
        j.set("min", Json::bool_(wp.showCmd == SW_SHOWMINIMIZED));
        j.set("max", Json::bool_(wp.showCmd == SW_SHOWMAXIMIZED));
        arr.push(j);
        if (arr.arr.size() >= limit) break;
    }
    Json ret = Json::obj_();
    ret.set("count", Json::num_((double)arr.arr.size()));
    ret.set("windows", arr);
    return ret;
}

static HWND parseHwnd(const Json& a) {
    if (a.at("hwnd").type == Json::STR) {
        std::string s = a.at("hwnd").asStr();
        if (starts_with(s, "0x") || starts_with(s, "0X"))
            return (HWND)(uintptr_t)strtoull(s.c_str() + 2, nullptr, 16);
        return (HWND)(uintptr_t)strtoull(s.c_str(), nullptr, 16);
    }
    if (a.at("hwnd").type == Json::NUM) return (HWND)(uintptr_t)a.at("hwnd").asInt();
    return nullptr;
}
HWND hwndFromJson(const Json& a) { return parseHwnd(a); }

// --------------------------------------------------------------- input ------
// "{CTRL}c{ENTER}" tarzı tuş dizisi — SendInput ile.
// Destek: A-Z 0-9, {CTRL} {SHIFT} {ALT} {WIN} {ENTER} {TAB} {ESC} {BACK}
//         {DEL} {HOME} {END} {PGUP} {PGDN} {LEFT} {RIGHT} {UP} {DOWN}
//         {F1}..{F12} ve + ^ % ~ hızlı modifikatör karakterleri.
struct KeyTok { WORD vk; bool down, up; };

static WORD vkFromName(const std::string& n) {
    static const std::pair<const char*, WORD> M[] = {
        {"CTRL", VK_CONTROL}, {"CONTROL", VK_CONTROL}, {"SHIFT", VK_SHIFT},
        {"ALT", VK_MENU}, {"WIN", VK_LWIN}, {"WINDOWS", VK_LWIN},
        {"ENTER", VK_RETURN}, {"RETURN", VK_RETURN}, {"TAB", VK_TAB},
        {"ESC", VK_ESCAPE}, {"ESCAPE", VK_ESCAPE}, {"BACK", VK_BACK}, {"BACKSPACE", VK_BACK},
        {"DEL", VK_DELETE}, {"DELETE", VK_DELETE}, {"INSERT", VK_INSERT},
        {"HOME", VK_HOME}, {"END", VK_END}, {"PGUP", VK_PRIOR}, {"PGDN", VK_NEXT},
        {"LEFT", VK_LEFT}, {"RIGHT", VK_RIGHT}, {"UP", VK_UP}, {"DOWN", VK_DOWN},
        {"SPACE", VK_SPACE}, {"CAPS", VK_CAPITAL}, {"NUMLOCK", VK_NUMLOCK},
        {"F1", VK_F1}, {"F2", VK_F2}, {"F3", VK_F3}, {"F4", VK_F4}, {"F5", VK_F5}, {"F6", VK_F6},
        {"F7", VK_F7}, {"F8", VK_F8}, {"F9", VK_F9}, {"F10", VK_F10}, {"F11", VK_F11}, {"F12", VK_F12},
        {"PLUS", VK_OEM_PLUS}, {"MINUS", VK_OEM_MINUS},
    };
    std::string u = to_upper(n);
    for (auto& kv : M) if (u == kv.first) return kv.second;
    if (u.size() == 1) {
        char c = u[0];
        if (c >= 'A' && c <= 'Z') return (WORD)c;
        if (c >= '0' && c <= '9') return (WORD)c;
    }
    return 0;
}

static bool parseKeys(const std::string& s, std::vector<KeyTok>& out) {
    for (size_t i = 0; i < s.size(); i++) {
        char c = s[i];
        if (c == '{') {
            size_t e = s.find('}', i);
            if (e == std::string::npos) return false;
            std::string name = s.substr(i + 1, e - i - 1);
            i = e;
            bool up = ends_with(to_upper(name), "UP");
            if (up) name = name.substr(0, name.size() - 2);
            WORD vk = vkFromName(name);
            if (!vk) return false; // unknown key name
            out.push_back({vk, !up, false});
            if (up) out.push_back({vk, false, true});
        } else if (c == '+') { out.push_back({VK_SHIFT, true, false}); }
        else if (c == '^') { out.push_back({VK_CONTROL, true, false}); }
        else if (c == '%') { out.push_back({VK_MENU, true, false}); }
        else if (c == '~') { out.push_back({VK_RETURN, true, false}); out.push_back({VK_RETURN, false, true}); }
        else {
            SHORT vk = VkKeyScanW((WCHAR)(unsigned char)c);
            if (vk == -1) continue;
            // shift state bit 8, ctrl 9, alt 10
            if (vk & 0x100) out.push_back({VK_SHIFT, true, false});
            if (vk & 0x200) out.push_back({VK_CONTROL, true, false});
            if (vk & 0x400) out.push_back({VK_MENU, true, false});
            out.push_back({(WORD)(vk & 0xFF), true, false});
            out.push_back({(WORD)(vk & 0xFF), false, true});
            if (vk & 0x400) out.push_back({VK_MENU, false, true});
            if (vk & 0x200) out.push_back({VK_CONTROL, false, true});
            if (vk & 0x100) out.push_back({VK_SHIFT, false, true});
        }
    }
    return true;
}

static void sendKeyTokens(const std::vector<KeyTok>& toks) {
    // modifikatörler basılı kalır; normal tuş down+up
    std::vector<INPUT> ins;
    for (auto& t : toks) {
        INPUT in; memset(&in, 0, sizeof in);
        in.type = INPUT_KEYBOARD;
        in.ki.wVk = t.vk;
        in.ki.dwFlags = t.up ? KEYEVENTF_KEYUP : 0;
        ins.push_back(in);
        if (ins.size() >= 256) { SendInput((UINT)ins.size(), ins.data(), sizeof(INPUT)); ins.clear(); sleep_ms(5); }
    }
    if (!ins.empty()) SendInput((UINT)ins.size(), ins.data(), sizeof(INPUT));
}

Json inputKeysImpl(const Json& a, std::string& err) {
    std::string keys = a.at("keys").asStr();
    HWND h = parseHwnd(a);
    if (h) {
        // hedef pencereyi öne getir (SendInput global'dir)
        if (IsIconic(h)) ShowWindow(h, SW_RESTORE);
        SetForegroundWindow(h);
        sleep_ms((int)a.at("focus_wait_ms").asInt(250));
    }
    std::vector<KeyTok> toks;
    if (!parseKeys(keys, toks)) { err = "taninmayan tus adi: " + keys; return Json::obj_(); }
    sendKeyTokens(toks);
    // sonda kalan modifikatörleri bırak
    std::vector<KeyTok> rel = {{VK_SHIFT,0,1},{VK_CONTROL,0,1},{VK_MENU,0,1},{VK_LWIN,0,1}};
    sendKeyTokens(rel);
    return Json::obj_().set("sent", Json::num_((double)toks.size()));
}

static Json inputType(const Json& a, std::string& err) {
    std::wstring text = utf8_to_wide(a.at("text").asStr());
    if (text.empty()) { err = "text bos"; return Json::obj_(); }
    HWND h = parseHwnd(a);
    if (h) {
        if (IsIconic(h)) ShowWindow(h, SW_RESTORE);
        SetForegroundWindow(h);
        sleep_ms((int)a.at("focus_wait_ms").asInt(250));
    }
    std::vector<INPUT> ins;
    size_t sent = 0;
    for (WCHAR c : text) {
        INPUT in; memset(&in, 0, sizeof in);
        in.type = INPUT_KEYBOARD;
        in.ki.wScan = c;
        in.ki.dwFlags = KEYEVENTF_UNICODE;
        ins.push_back(in);
        INPUT up = in; up.ki.dwFlags = KEYEVENTF_UNICODE | KEYEVENTF_KEYUP;
        ins.push_back(up);
        sent++;
        if (ins.size() >= 256) { SendInput((UINT)ins.size(), ins.data(), sizeof(INPUT)); ins.clear(); sleep_ms(5); }
    }
    if (!ins.empty()) SendInput((UINT)ins.size(), ins.data(), sizeof(INPUT));
    return Json::obj_().set("chars", Json::num_((double)sent));
}

Json inputClickImpl(const Json& a, std::string& err) {
    long x = (long)a.at("x").asInt(0), y = (long)a.at("y").asInt(0);
    bool dbl = a.at("dbl").asBool(false);
    bool right = a.at("right").asBool(false);
    // mutlak koordinat (virtual desktop değil — primary screen yeterli)
    double fx = 65536.0 * x / GetSystemMetrics(SM_CXSCREEN);
    double fy = 65536.0 * y / GetSystemMetrics(SM_CYSCREEN);
    auto mk = [&](bool down) {
        INPUT in; memset(&in, 0, sizeof in);
        in.type = INPUT_MOUSE;
        in.mi.dx = (LONG)fx; in.mi.dy = (LONG)fy;
        in.mi.dwFlags = MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE;
        if (right) in.mi.dwFlags |= down ? MOUSEEVENTF_RIGHTDOWN : MOUSEEVENTF_RIGHTUP;
        else       in.mi.dwFlags |= down ? MOUSEEVENTF_LEFTDOWN  : MOUSEEVENTF_LEFTUP;
        return in;
    };
    INPUT mv; memset(&mv, 0, sizeof mv);
    mv.type = INPUT_MOUSE; mv.mi.dx = (LONG)fx; mv.mi.dy = (LONG)fy;
    mv.mi.dwFlags = MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE;
    SendInput(1, &mv, sizeof(INPUT));
    sleep_ms(30);
    INPUT d = mk(true), u = mk(false);
    SendInput(1, &d, sizeof(INPUT)); sleep_ms(20); SendInput(1, &u, sizeof(INPUT));
    if (dbl) { sleep_ms(60); SendInput(1, &d, sizeof(INPUT)); sleep_ms(20); SendInput(1, &u, sizeof(INPUT)); }
    return Json::obj_().set("clicked", Json::bool_(true)).set("x", Json::num_((double)x)).set("y", Json::num_((double)y));
}

static Json inputMove(const Json& a, std::string&) {
    long x = (long)a.at("x").asInt(0), y = (long)a.at("y").asInt(0);
    double fx = 65536.0 * x / GetSystemMetrics(SM_CXSCREEN);
    double fy = 65536.0 * y / GetSystemMetrics(SM_CYSCREEN);
    INPUT mv; memset(&mv, 0, sizeof mv);
    mv.type = INPUT_MOUSE; mv.mi.dx = (LONG)fx; mv.mi.dy = (LONG)fy;
    mv.mi.dwFlags = MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE;
    SendInput(1, &mv, sizeof(INPUT));
    return Json::obj_().set("ok", Json::bool_(true));
}

// --------------------------------------------------------------- shot ------
// Ekran görüntüsü: GDI+ ile PNG (fallback BMP).
static int gdiplusTokenOnce = [] {
    Gdiplus::GdiplusStartupInput si;
    ULONG_PTR tok = 0;
    Gdiplus::GdiplusStartup(&tok, &si, nullptr);
    return (int)tok; // leak intentionally (process lifetime)
}();
static int getGdiToken() { return gdiplusTokenOnce; }

static int pngEncoderClsid(CLSID* out) {
    UINT n = 0, sz = 0;
    Gdiplus::GetImageEncodersSize(&n, &sz);
    if (!n) return -1;
    std::vector<BYTE> buf(sz);
    Gdiplus::GetImageEncoders(n, sz, (Gdiplus::ImageCodecInfo*)buf.data());
    auto* encs = (Gdiplus::ImageCodecInfo*)buf.data();
    for (UINT i = 0; i < n; i++)
        if (wcscmp(encs[i].MimeType, L"image/png") == 0) { *out = encs[i].Clsid; return 0; }
    return -1;
}

static bool saveBitmapPNG(HBITMAP hbm, const std::wstring& path) {
    CLSID cls;
    if (pngEncoderClsid(&cls) != 0) return false;
    Gdiplus::Bitmap bmp(hbm, nullptr);
    return bmp.Save(path.c_str(), &cls, nullptr) == Gdiplus::Ok;
}

static Json takeShot(const Json& a, std::string& err) {
    getGdiToken();
    int x, y, w, h;
    HWND hw = parseHwnd(a);
    if (hw) {
        RECT r; GetWindowRect(hw, &r);
        x = r.left; y = r.top; w = r.right - r.left; h = r.bottom - r.top;
    } else {
        x = GetSystemMetrics(SM_XVIRTUALSCREEN);
        y = GetSystemMetrics(SM_YVIRTUALSCREEN);
        w = GetSystemMetrics(SM_CXVIRTUALSCREEN);
        h = GetSystemMetrics(SM_CYVIRTUALSCREEN);
    }
    if (w <= 0 || h <= 0) { err = "gecersiz boyut"; return Json::obj_(); }

    HDC scr = GetDC(nullptr);
    HDC mem = CreateCompatibleDC(scr);
    HBITMAP bm = CreateCompatibleBitmap(scr, w, h);
    HGDIOBJ old = SelectObject(mem, bm);
    BOOL ok = FALSE;
    if (hw) {
        // PW_RENDERFULLCONTENT: DWM pencerelerinde de içerik (Win8.1+)
        ok = PrintWindow(hw, mem, PW_CLIENTONLY | PW_RENDERFULLCONTENT);
        if (!ok) ok = BitBlt(mem, 0, 0, w, h, scr, x, y, SRCCOPY | CAPTUREBLT);
    } else {
        ok = BitBlt(mem, 0, 0, w, h, scr, x, y, SRCCOPY | CAPTUREBLT);
    }
    SelectObject(mem, old);

    wchar_t tmpDir[MAX_PATH]; GetTempPathW(MAX_PATH, tmpDir);
    std::wstring tmp = std::wstring(tmpDir) + L"zbx_shot_" + utf8_to_wide(rand_hex(4)) + L".png";
    bool saved = ok && saveBitmapPNG(bm, tmp);

    std::string data;
    std::string fmt = "png";
    if (!saved) {
        // BMP fallback: dosyaya yaz, oku
        fmt = "bmp";
        std::wstring tmp2 = std::wstring(tmpDir) + L"zbx_shot.bmp";
        // BITMAPFILEHEADER + BITMAPINFO + bits
        BITMAP bmi; GetObjectW(bm, sizeof bmi, &bmi);
        size_t hdr = sizeof(BITMAPFILEHEADER) + sizeof(BITMAPINFOHEADER);
        std::string blob(hdr, '\0');
        BITMAPINFOHEADER bi; memset(&bi, 0, sizeof bi);
        bi.biSize = sizeof bi; bi.biWidth = bmi.bmWidth; bi.biHeight = bmi.bmHeight;
        bi.biPlanes = 1; bi.biBitCount = 24; bi.biCompression = BI_RGB;
        size_t rowBytes = ((24 * bmi.bmWidth + 31) / 32) * 4;
        bi.biSizeImage = (DWORD)(rowBytes * bmi.bmHeight);
        BITMAPFILEHEADER fh; memset(&fh, 0, sizeof fh);
        fh.bfType = 0x4D42; fh.bfOffBits = (DWORD)hdr; fh.bfSize = (DWORD)(hdr + bi.biSizeImage);
        memcpy(&blob[0], &fh, sizeof fh);
        memcpy(&blob[sizeof fh], &bi, sizeof bi);
        blob.resize(hdr + bi.biSizeImage);
        GetDIBits(scr, bm, 0, bmi.bmHeight, &blob[hdr], (BITMAPINFO*)&bi, DIB_RGB_COLORS);
        data = blob;
    } else {
        file_read(wide_to_utf8(tmp), data);
        DeleteFileW(tmp.c_str());
    }
    DeleteObject(bm); DeleteDC(mem); ReleaseDC(nullptr, scr);

    if (data.empty()) { err = "SS alinamadi"; return Json::obj_(); }
    // boyut sınırı (MQTT dostu): ~6MB üstünü reddet
    if (data.size() > 6 * 1024 * 1024) { err = "SS cok buyuk (" + std::to_string(data.size() / 1024) + " KB)"; return Json::obj_(); }

    Json r = Json::obj_();
    r.set("fmt", Json::str_(fmt));
    r.set("w",  Json::num_((double)w));
    r.set("h",  Json::num_((double)h));
    r.set("bytes", Json::num_((double)data.size()));
    r.set("b64", Json::str_(b64_encode(data)));
    return r;
}

// --------------------------------------------------------------- clipboard --
static Json clipGet(const Json&, std::string& err) {
    if (!OpenClipboard(nullptr)) { err = "pano acilamadi"; return Json::obj_(); }
    std::string out;
    if (HANDLE h = GetClipboardData(CF_UNICODETEXT)) {
        auto* p = (const wchar_t*)GlobalLock(h);
        if (p) { out = wide_to_utf8(p); GlobalUnlock(h); }
    }
    CloseClipboard();
    if (out.empty()) { err = "panoda metin yok"; return Json::obj_(); }
    return Json::obj_().set("text", Json::str_(out));
}
static Json clipSet(const Json& a, std::string& err) {
    std::wstring t = utf8_to_wide(a.at("text").asStr());
    if (!OpenClipboard(nullptr)) { err = "pano acilamadi"; return Json::obj_(); }
    EmptyClipboard();
    HGLOBAL g = GlobalAlloc(GMEM_MOVEABLE, (t.size() + 1) * sizeof(wchar_t));
    if (g) {
        auto* p = (wchar_t*)GlobalLock(g);
        memcpy(p, t.c_str(), (t.size() + 1) * sizeof(wchar_t));
        GlobalUnlock(g);
        SetClipboardData(CF_UNICODETEXT, g);
    }
    CloseClipboard();
    return Json::obj_().set("ok", Json::bool_(g != nullptr));
}

// --------------------------------------------------------------- register ---
void registerSysHandlers(Agent& ag) {
    enableDebugPrivilege();
    ag.reg("sys.info", [](const Json&, std::string&) { return sysInfo(); });
    ag.reg("ps.list",  psList);
    ag.reg("ps.kill",  psKill);
    ag.reg("ps.start", psStart);
    ag.reg("win.list", winList);

    ag.reg("win.focus", [](const Json& a, std::string& err) -> Json {
        HWND h = parseHwnd(a);
        if (!h || !IsWindow(h)) { err = "gecersiz hwnd"; return Json::obj_(); }
        if (IsIconic(h)) ShowWindow(h, SW_RESTORE);
        BOOL ok = SetForegroundWindow(h);
        sleep_ms(150);
        return Json::obj_().set("ok", Json::bool_(ok != FALSE));
    });
    ag.reg("win.close", [](const Json& a, std::string& err) -> Json {
        HWND h = parseHwnd(a);
        if (!h || !IsWindow(h)) { err = "gecersiz hwnd"; return Json::obj_(); }
        PostMessageW(h, WM_CLOSE, 0, 0);
        return Json::obj_().set("ok", Json::bool_(true));
    });
    ag.reg("win.min", [](const Json& a, std::string& err) -> Json {
        HWND h = parseHwnd(a);
        if (!h) { err = "gecersiz hwnd"; return Json::obj_(); }
        ShowWindow(h, SW_MINIMIZE);
        return Json::obj_().set("ok", Json::bool_(true));
    });
    ag.reg("win.max", [](const Json& a, std::string& err) -> Json {
        HWND h = parseHwnd(a);
        if (!h) { err = "gecersiz hwnd"; return Json::obj_(); }
        ShowWindow(h, SW_MAXIMIZE);
        return Json::obj_().set("ok", Json::bool_(true));
    });
    ag.reg("win.restore", [](const Json& a, std::string& err) -> Json {
        HWND h = parseHwnd(a);
        if (!h) { err = "gecersiz hwnd"; return Json::obj_(); }
        ShowWindow(h, SW_RESTORE);
        return Json::obj_().set("ok", Json::bool_(true));
    });
    ag.reg("win.move", [](const Json& a, std::string& err) -> Json {
        HWND h = parseHwnd(a);
        if (!h) { err = "gecersiz hwnd"; return Json::obj_(); }
        RECT r; GetWindowRect(h, &r);
        int x = (int)a.at("x").asInt(r.left), y = (int)a.at("y").asInt(r.top);
        int w = (int)a.at("w").asInt(r.right - r.left), hh = (int)a.at("h").asInt(r.bottom - r.top);
        SetWindowPos(h, nullptr, x, y, w, hh, SWP_NOZORDER);
        return Json::obj_().set("ok", Json::bool_(true));
    });

    ag.reg("input.keys",  inputKeysImpl);
    ag.reg("input.type",  inputType);
    ag.reg("input.click", inputClickImpl);
    ag.reg("input.move",  inputMove);
    ag.reg("shot",        takeShot);
    ag.reg("clip.get",    clipGet);
    ag.reg("clip.set",    clipSet);
}

} // namespace zb

#else
// ========================================================== LINUX TEST =====
#include <dirent.h>
#include <sys/stat.h>
#include <signal.h>
#include <unistd.h>

namespace zb {

static Json sysInfo() {
    Json j = Json::obj_();
    j.set("host", Json::str_(hostName()));
    j.set("os",   Json::str_("Linux (test agent)"));
    j.set("arch", Json::str_("x64"));
    std::string up;
    double uptime = 0;
    if (file_read("/proc/uptime", up)) uptime = atof(up.c_str());
    j.set("uptime", Json::num_(uptime));
    j.set("proto", Json::str_("zbx4-test"));
    return j;
}

static Json psList(const Json& a, std::string& err) {
    std::string filter = a.at("filter").asStr("");
    size_t limit = (size_t)a.at("limit").asInt(500);
    Json arr = Json::arr_();
    DIR* d = opendir("/proc");
    if (!d) { err = "/proc acilamadi"; return Json::obj_(); }
    struct dirent* de;
    while ((de = readdir(d))) {
        if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
        int pid = atoi(de->d_name);
        std::string comm;
        file_read("/proc/" + std::string(de->d_name) + "/comm", comm);
        comm = trim(comm);
        std::string cmdlineF;
        file_read("/proc/" + std::string(de->d_name) + "/cmdline", cmdlineF);
        std::string cmd;
        for (char c : cmdlineF) cmd += c ? c : ' ';
        cmd = trim(cmd);
        // rss
        std::string statm;
        long rssKB = 0;
        if (file_read("/proc/" + std::string(de->d_name) + "/statm", statm)) {
            unsigned long _tot, rssPages;
            if (sscanf(statm.c_str(), "%lu %lu", &_tot, &rssPages) == 2)
                rssKB = (long)(rssPages * (sysconf(_SC_PAGE_SIZE) / 1024));
        }
        if (!filter.empty() && !contains_i(comm, filter) && !contains_i(cmd, filter)) continue;
        Json j = Json::obj_();
        j.set("pid", Json::num_((double)pid));
        j.set("name", Json::str_(comm));
        j.set("path", Json::str_(cmd));
        j.set("mem_mb", Json::num_(rssKB / 1024.0));
        arr.push(j);
        if (arr.arr.size() >= limit) break;
    }
    closedir(d);
    Json ret = Json::obj_();
    ret.set("count", Json::num_((double)arr.arr.size()));
    ret.set("procs", arr);
    return ret;
}

void registerSysHandlers(Agent& ag) {
    ag.reg("sys.info", [](const Json&, std::string&) { return sysInfo(); });
    ag.reg("ps.list",  psList);
    ag.reg("ps.kill", [](const Json& a, std::string& err) -> Json {
        int pid = (int)a.at("pid").asInt(0);
        if (pid <= 1) { err = "gecersiz pid"; return Json::obj_(); }
        if (kill(pid, SIGTERM) != 0) { err = "kill hatasi"; return Json::obj_(); }
        return Json::obj_().set("ok", Json::bool_(true));
    });
    ag.reg("ps.start", [](const Json& a, std::string& err) -> Json {
        std::string cmd = a.at("exe").asStr() + " " + a.at("args").asStr("");
        int pid = fork();
        if (pid == 0) { setsid(); execl("/bin/sh", "sh", "-c", cmd.c_str(), (char*)nullptr); _exit(127); }
        if (pid < 0) { err = "fork hatasi"; return Json::obj_(); }
        return Json::obj_().set("pid", Json::num_((double)pid));
    });
    // Windows-only komutlar: net hata mesajı
    const char* winOnly[] = {"win.list","win.focus","win.close","win.min","win.max","win.restore","win.move",
                             "input.keys","input.type","input.click","input.move","shot","clip.get","clip.set"};
    for (auto* c : winOnly)
        ag.reg(c, [c](const Json&, std::string& err) -> Json {
            err = std::string("windows-only komut (test agent): ") + c;
            return Json::obj_();
        });
}

} // namespace zb
#endif
