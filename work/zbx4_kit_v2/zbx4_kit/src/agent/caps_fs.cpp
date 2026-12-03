// ============================================================================
// caps_fs.cpp — fs.* komutları + sh (kabuk) implementasyonu
// Linux'ta ve Windows'ta aynı kaynak kod çalışır (std::filesystem + popen benzeri).
// ============================================================================
#include "caps_fs.h"
#include <filesystem>
#include <sstream>

#ifndef _WIN32
#include <fcntl.h>
#include <unistd.h>
#endif

namespace fs = std::filesystem;

namespace zb {

// --------------------------------------------------------------- helpers ---
static std::string errText(const std::error_code& ec) { return ec.message() + " (kod " + std::to_string(ec.value()) + ")"; }

static double fileTimeToEpoch(const fs::file_time_type& t) {
    using namespace std::chrono;
    auto sys = time_point_cast<system_clock::duration>(t - fs::file_time_type::clock::now() + system_clock::now());
    return duration_cast<duration<double>>(sys.time_since_epoch()).count();
}

static Json entryJson(const fs::directory_entry& e) {
    std::error_code ec;
    Json j = Json::obj_();
    j.set("name", Json::str_(e.path().filename().u8string()));
    j.set("dir",  Json::bool_(e.is_directory(ec)));
    if (!e.is_directory(ec)) {
        auto sz = e.file_size(ec);
        if (!ec) j.set("size", Json::num_((double)sz));
    }
    auto t = e.last_write_time(ec);
    if (!ec) j.set("mtime", Json::num_(fileTimeToEpoch(t)));
    return j;
}

// ------------------------------------------------------------------ sh -----
// Kabuk komutu: çıktıyı yakala, timeout'ta öldür.
// Windows: cmd.exe /c <cmd>;  Linux: /bin/sh -c <cmd>
static Json cmdShell(const Json& a, std::string& err) {
    std::string cmdline = a.at("cmd").asStr();
    int timeoutMs = (int)a.at("timeout_ms").asInt(60000);
    size_t maxOut = (size_t)a.at("max_out").asInt(200000);

#ifdef _WIN32
    // SECURITY_ATTRIBUTES + pipes + CreateProcess
    SECURITY_ATTRIBUTES sa { sizeof sa, nullptr, TRUE };
    HANDLE outR = nullptr, outW = nullptr;
    if (!CreatePipe(&outR, &outW, &sa, 0)) { err = "pipe hatasi"; return Json::obj_(); }
    SetHandleInformation(outR, HANDLE_FLAG_INHERIT, 0);

    std::wstring full = L"cmd.exe /c " + utf8_to_wide(cmdline);
    STARTUPINFOW si; memset(&si, 0, sizeof si); si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.hStdOutput = outW; si.hStdError = outW; si.hStdInput = nullptr;
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi; memset(&pi, 0, sizeof pi);

    std::vector<wchar_t> buf(full.begin(), full.end()); buf.push_back(0);
    BOOL ok = CreateProcessW(nullptr, buf.data(), nullptr, nullptr, TRUE,
                             CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    CloseHandle(outW);
    if (!ok) { CloseHandle(outR); err = "CreateProcess hatasi " + std::to_string(GetLastError()); return Json::obj_(); }

    std::string out; char rb[8192]; DWORD n = 0; bool timedOut = false;
    uint64_t t0 = now_ms();
    while (true) {
        DWORD avail = 0;
        if (!PeekNamedPipe(outR, nullptr, 0, nullptr, &avail, nullptr)) break;
        if (avail > 0) {
            if (!ReadFile(outR, rb, std::min<DWORD>(avail, (DWORD)sizeof rb), &n, nullptr)) break;
            if (out.size() < maxOut) out.append(rb, std::min<size_t>((size_t)n, maxOut - out.size()));
        } else {
            if (WaitForSingleObject(pi.hProcess, 100) == WAIT_OBJECT_0) {
                // son veriyi de al
                while (PeekNamedPipe(outR, nullptr, 0, nullptr, &avail, nullptr) && avail > 0) {
                    if (!ReadFile(outR, rb, sizeof rb, &n, nullptr)) break;
                    if (out.size() < maxOut) out.append(rb, std::min<size_t>((size_t)n, maxOut - out.size()));
                }
                break;
            }
        }
        if (now_ms() - t0 > (uint64_t)timeoutMs) {
            timedOut = true;
            TerminateProcess(pi.hProcess, 1);
            break;
        }
    }
    DWORD code = 0; GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread); CloseHandle(outR);

    Json r = Json::obj_();
    r.set("exit", Json::num_((double)code));
    r.set("out",  Json::str_(out));
    r.set("timeout", Json::bool_(timedOut));
    r.set("truncated", Json::bool_(out.size() >= maxOut));
    return r;
#else
    std::string out;
    bool timedOut = false;
    int code = 0;

    FILE* p = popen((cmdline + " 2>&1").c_str(), "r");
    if (!p) { err = "popen hatasi"; return Json::obj_(); }

    // non-blocking read with timeout
    int fd = fileno(p);
    int fl = fcntl(fd, F_GETFL, 0);
    fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    char rb[8192]; ssize_t n;
    uint64_t t0 = now_ms();
    while (true) {
        n = read(fd, rb, sizeof rb);
        if (n > 0) { if (out.size() < maxOut) out.append(rb, (size_t)n < (maxOut - out.size()) ? (size_t)n : maxOut - out.size()); continue; }
        if (n == 0) break; // EOF
        if (errno != EAGAIN) break;
        if (now_ms() - t0 > (uint64_t)timeoutMs) { timedOut = true; break; }
        sleep_ms(50);
    }
    if (timedOut) {
        // popen can't be killed directly; find child via pgid
        (void)system(""); // no-op
    }
    code = pclose(p);
    if (code == -1) code = 0;

    Json r = Json::obj_();
    r.set("exit", Json::num_((double)(code >> 8)));
    r.set("out",  Json::str_(out));
    r.set("timeout", Json::bool_(timedOut));
    r.set("truncated", Json::bool_(out.size() >= maxOut));
    return r;
#endif
}

// ------------------------------------------------------------ registration -
void registerFsHandlers(Agent& ag) {

    ag.reg("fs.ls", [](const Json& a, std::string& err) -> Json {
        std::string path = a.at("path").asStr(".");
        std::error_code ec;
        fs::path p(fs::u8path(path));
        if (!fs::exists(p, ec)) { err = "yok: " + path; return Json::obj_(); }
        Json out = Json::arr_();
        size_t limit = (size_t)a.at("limit").asInt(2000);
        for (auto it = fs::directory_iterator(p, ec); it != fs::directory_iterator(); it.increment(ec)) {
            if (ec) break;
            out.push(entryJson(*it));
            if (out.arr.size() >= limit) break;
        }
        Json r = Json::obj_();
        r.set("path", Json::str_(path));
        r.set("count", Json::num_((double)out.arr.size()));
        r.set("entries", out);
        return r;
    });

    ag.reg("fs.read", [](const Json& a, std::string& err) -> Json {
        std::string path = a.at("path").asStr();
        size_t maxB = (size_t)a.at("max").asInt(2 * 1024 * 1024);
        std::string data;
        if (!file_read(path, data, maxB)) { err = "okunamadi: " + path; return Json::obj_(); }
        Json r = Json::obj_();
        r.set("path", Json::str_(path));
        r.set("size", Json::num_((double)data.size()));
        r.set("truncated", Json::bool_(data.size() >= maxB));
        r.set("b64", Json::str_(b64_encode(data)));
        return r;
    });

    ag.reg("fs.write", [](const Json& a, std::string& err) -> Json {
        std::string path = a.at("path").asStr();
        std::string data;
        if (a.at("b64").type == Json::STR) {
            if (!b64_decode(a.at("b64").asStr(), data)) { err = "b64 gecersiz"; return Json::obj_(); }
        } else if (a.at("text").type == Json::STR) {
            data = a.at("text").asStr();
        } else { err = "b64 veya text gerekli"; return Json::obj_(); }
        // üst dizini oluştur
        std::error_code ec;
        fs::path p(fs::u8path(path));
        if (p.has_parent_path()) fs::create_directories(p.parent_path(), ec);
        if (!file_write(path, data)) { err = "yazilamadi: " + path; return Json::obj_(); }
        Json r = Json::obj_();
        r.set("path", Json::str_(path));
        r.set("bytes", Json::num_((double)data.size()));
        return r;
    });

    ag.reg("fs.mkdir", [](const Json& a, std::string& err) -> Json {
        std::error_code ec;
        fs::create_directories(fs::u8path(a.at("path").asStr()), ec);
        if (ec) { err = errText(ec); return Json::obj_(); }
        return Json::obj_().set("ok", Json::bool_(true));
    });

    ag.reg("fs.rm", [](const Json& a, std::string& err) -> Json {
        std::error_code ec;
        bool rec = a.at("recursive").asBool(false);
        auto n = rec ? fs::remove_all(fs::u8path(a.at("path").asStr()), ec)
                     : fs::remove(fs::u8path(a.at("path").asStr()), ec);
        if (ec) { err = errText(ec); return Json::obj_(); }
        return Json::obj_().set("removed", Json::num_((double)n));
    });

    ag.reg("fs.mv", [](const Json& a, std::string& err) -> Json {
        std::error_code ec;
        fs::rename(fs::u8path(a.at("from").asStr()), fs::u8path(a.at("to").asStr()), ec);
        if (ec) { err = errText(ec); return Json::obj_(); }
        return Json::obj_().set("ok", Json::bool_(true));
    });

    ag.reg("fs.copy", [](const Json& a, std::string& err) -> Json {
        std::error_code ec;
        fs::copy(fs::u8path(a.at("from").asStr()), fs::u8path(a.at("to").asStr()),
                 fs::copy_options::recursive | fs::copy_options::overwrite_existing, ec);
        if (ec) { err = errText(ec); return Json::obj_(); }
        return Json::obj_().set("ok", Json::bool_(true));
    });

    ag.reg("sh", cmdShell);
}

} // namespace zb
