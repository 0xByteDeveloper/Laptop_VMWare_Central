// ============================================================================
// zb_common.h — ZBX v4 ortak yardımcılar (Proje 1 + Proje 2)
// Blok başlıkları Türkçe, satır içi yorumlar İngilizce (kullanıcı tercihi).
//
// İçerik: Base64, Hex, UTF-8 <-> UTF-16 (Windows), zaman, string araçları,
//         minimal JSON (parser + serializer) — harici kütüphane YOK.
// ============================================================================
#pragma once
#include <string>
#include <vector>
#include <cstring>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cmath>
#include <ctime>
#include <algorithm>
#include <chrono>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <bcrypt.h>          // BCryptGenRandom (rand_bytes)
#endif

namespace zb {

// ---------------------------------------------------------------- base64 ---
static const char B64T[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

inline std::string b64_encode(const uint8_t* data, size_t len) {
    std::string out;
    out.reserve(((len + 2) / 3) * 4);
    size_t i = 0;
    for (; i + 2 < len; i += 3) {
        uint32_t v = (data[i] << 16) | (data[i+1] << 8) | data[i+2];
        out += B64T[(v >> 18) & 63]; out += B64T[(v >> 12) & 63];
        out += B64T[(v >> 6) & 63];  out += B64T[v & 63];
    }
    if (i + 1 == len) { // 1 byte left
        uint32_t v = data[i] << 16;
        out += B64T[(v >> 18) & 63]; out += B64T[(v >> 12) & 63];
        out += "==";
    } else if (i + 2 == len) { // 2 bytes left
        uint32_t v = (data[i] << 16) | (data[i+1] << 8);
        out += B64T[(v >> 18) & 63]; out += B64T[(v >> 12) & 63];
        out += B64T[(v >> 6) & 63];  out += '=';
    }
    return out;
}
inline std::string b64_encode(const std::string& s) { return b64_encode((const uint8_t*)s.data(), s.size()); }

inline bool b64_decode(const std::string& in, std::string& out) {
    out.clear();
    int val = 0, valb = -8;
    for (char c : in) {
        if (c == '=' ) { valb -= 2; continue; }          // padding
        if (c == '\n' || c == '\r' || c == ' ') continue; // tolerate ws
        const char* p = strchr(B64T, c);
        if (!p || c == '\0') return false;
        val = (val << 6) + (int)(p - B64T);
        valb += 6;
        if (valb >= 0) { out.push_back(char((val >> valb) & 0xFF)); valb -= 8; }
        if (out.size() > (64u << 20)) return false; // 64MB sanity cap
    }
    return true;
}

// ------------------------------------------------------------------- hex ---
inline std::string hex_encode(const uint8_t* d, size_t n) {
    static const char* H = "0123456789abcdef";
    std::string s; s.reserve(n * 2);
    for (size_t i = 0; i < n; i++) { s += H[d[i] >> 4]; s += H[d[i] & 15]; }
    return s;
}
inline std::string hex_encode(const std::string& s) { return hex_encode((const uint8_t*)s.data(), s.size()); }

inline bool hex_decode(const std::string& in, std::string& out) {
    out.clear(); out.reserve(in.size() / 2);
    auto hv = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (size_t i = 0; i + 1 < in.size(); i += 2) {
        int h = hv(in[i]), l = hv(in[i+1]);
        if (h < 0 || l < 0) return false;
        out.push_back(char((h << 4) | l));
    }
    return true;
}

// ------------------------------------------------------- string helpers ---
inline std::string to_lower(std::string s) { for (auto& c : s) c = (char)tolower((unsigned char)c); return s; }
inline std::string to_upper(std::string s) { for (auto& c : s) c = (char)toupper((unsigned char)c); return s; }
inline bool starts_with(const std::string& s, const std::string& p) { return s.size() >= p.size() && s.compare(0, p.size(), p) == 0; }
inline bool ends_with(const std::string& s, const std::string& p) { return s.size() >= p.size() && s.compare(s.size()-p.size(), p.size(), p) == 0; }
inline bool contains_i(const std::string& hay, const std::string& nee) {
    return to_lower(hay).find(to_lower(nee)) != std::string::npos;
}
inline std::string trim(const std::string& s) {
    size_t a = s.find_first_not_of(" \t\r\n");
    if (a == std::string::npos) return "";
    size_t b = s.find_last_not_of(" \t\r\n");
    return s.substr(a, b - a + 1);
}

// ------------------------------------------------------------------ time ---
inline double now_epoch() {
    using namespace std::chrono;
    return duration_cast<duration<double>>(system_clock::now().time_since_epoch()).count();
}
inline std::string now_iso() {
    time_t t = time(nullptr);
    struct tm tmv;
#ifdef _WIN32
    gmtime_s(&tmv, &t);
#else
    gmtime_r(&t, &tmv);
#endif
    char buf[40];
    snprintf(buf, sizeof buf, "%04d-%02d-%02dT%02d:%02d:%02dZ",
             tmv.tm_year + 1900, tmv.tm_mon + 1, tmv.tm_mday, tmv.tm_hour, tmv.tm_min, tmv.tm_sec);
    return buf;
}
inline uint64_t now_ms() { return (uint64_t)(now_epoch() * 1000.0); }
inline void sleep_ms(int ms) {
#ifdef _WIN32
    Sleep((DWORD)ms);
#else
    struct timespec ts { ms / 1000, (ms % 1000) * 1000000L };
    nanosleep(&ts, nullptr);
#endif
}

// ------------------------------------------------------------ rand utils ---
inline void rand_bytes(uint8_t* d, size_t n) {
#ifdef _WIN32
    // CNG system-preferred RNG
    if (BCryptGenRandom(nullptr, (PUCHAR)d, (ULONG)n, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        for (size_t i = 0; i < n; i++) d[i] = (uint8_t)(rand() & 0xFF);
    }
#else
    static FILE* f = nullptr;
    if (!f) f = fopen("/dev/urandom", "rb");
    if (f) { size_t got = fread(d, 1, n, f); (void)got; return; }
    for (size_t i = 0; i < n; i++) d[i] = (uint8_t)(random() & 0xFF);
#endif
}
inline std::string rand_hex(size_t nbytes) {
    std::string b(nbytes, '\0');
    rand_bytes((uint8_t*)b.data(), nbytes);
    return hex_encode(b);
}

// ----------------------------------------------------- Windows wide/utf8 ---
#ifdef _WIN32
inline std::string wide_to_utf8(const std::wstring& w) {
    if (w.empty()) return "";
    int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    std::string s((size_t)(n > 0 ? n : 0), '\0');
    if (n > 0) WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), &s[0], n, nullptr, nullptr);
    return s;
}
inline std::wstring utf8_to_wide(const std::string& s) {
    if (s.empty()) return L"";
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
    std::wstring w((size_t)(n > 0 ? n : 0), L'\0');
    if (n > 0) MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), &w[0], n);
    return w;
}
#endif

// ------------------------------------------------------------------ file ---
inline bool file_read(const std::string& path, std::string& out, size_t maxBytes = (32u << 20)) {
    FILE* f = fopen(path.c_str(), "rb");
    if (!f) return false;
    out.clear();
    char buf[65536]; size_t n;
    while ((n = fread(buf, 1, sizeof buf, f)) > 0) {
        out.append(buf, n);
        if (out.size() > maxBytes) { out.resize(maxBytes); fclose(f); return true; } // truncated
    }
    fclose(f);
    return true;
}
inline bool file_write(const std::string& path, const std::string& data) {
    FILE* f = fopen(path.c_str(), "wb");
    if (!f) return false;
    size_t n = fwrite(data.data(), 1, data.size(), f);
    fclose(f);
    return n == data.size();
}

// ============================================================================
//                                                                JSON
// Minimal recursive-descent parser + kompakt serializer.
// Sıra korumalı object (deterministik çıktı), UTF-8 pass-through,
// \uXXXX -> UTF-8 (surrogate pair dahil).
// ============================================================================
struct Json {
    enum Type { NUL, BOOL, NUM, STR, ARR, OBJ };
    Type type = NUL;
    bool          b   = false;
    double        num = 0;
    std::string   str;
    std::vector<Json>                 arr;
    std::vector<std::pair<std::string, Json>> obj;

    Json() = default;
    static Json nul_()                     { Json j; j.type = NUL; return j; }
    static Json bool_(bool v)              { Json j; j.type = BOOL; j.b = v; return j; }
    static Json num_(double v)             { Json j; j.type = NUM; j.num = v; return j; }
    static Json str_(const std::string& v) { Json j; j.type = STR; j.str = v; return j; }
    static Json arr_()                     { Json j; j.type = ARR; return j; }
    static Json obj_()                     { Json j; j.type = OBJ; return j; }

    Json& set(const std::string& k, Json v) {
        for (auto& kv : obj) if (kv.first == k) { kv.second = std::move(v); return *this; }
        obj.emplace_back(k, std::move(v)); return *this;
    }
    Json& push(Json v) { arr.push_back(std::move(v)); return *this; }

    bool has(const std::string& k) const {
        if (type != OBJ) return false;
        for (auto& kv : obj) if (kv.first == k) return true;
        return false;
    }
    const Json& at(const std::string& k) const {
        if (type == OBJ) for (auto& kv : obj) if (kv.first == k) return kv.second;
        static Json NIL; return NIL;                 // missing -> NUL sentinel
    }
    std::string asStr (const std::string& d = "")  const { return type == STR ? str : d; }
    double      asNum (double d = 0)               const { return type == NUM ? num : d; }
    int64_t     asInt (int64_t d = 0)              const { return type == NUM ? (int64_t)llround(num) : d; }
    bool        asBool(bool d = false)             const { return type == BOOL ? b : (type == NUM ? num != 0 : d); }

    // ------------------------------------------------------------ dump ----
    static void esc(const std::string& s, std::string& out) {
        out += '"';
        for (unsigned char c : s) {
            switch (c) {
                case '"':  out += "\\\""; break;
                case '\\': out += "\\\\"; break;
                case '\b': out += "\\b";  break;
                case '\f': out += "\\f";  break;
                case '\n': out += "\\n";  break;
                case '\r': out += "\\r";  break;
                case '\t': out += "\\t";  break;
                default:
                    if (c < 0x20) { char b[8]; snprintf(b, sizeof b, "\\u%04x", c); out += b; }
                    else out += (char)c;                 // UTF-8 pass-through
            }
        }
        out += '"';
    }
    void dumpTo(std::string& out) const {
        char nbuf[64];
        switch (type) {
            case NUL:  out += "null"; break;
            case BOOL: out += b ? "true" : "false"; break;
            case NUM: {
                double r = nearbyint(num);
                if (std::isfinite(num) && num == r && fabs(num) < 9.0e15)
                    snprintf(nbuf, sizeof nbuf, "%lld", (long long)r);
                else snprintf(nbuf, sizeof nbuf, "%.17g", num);
                out += nbuf; break;
            }
            case STR: esc(str, out); break;
            case ARR:
                out += '[';
                for (size_t i = 0; i < arr.size(); i++) { if (i) out += ','; arr[i].dumpTo(out); }
                out += ']'; break;
            case OBJ:
                out += '{';
                for (size_t i = 0; i < obj.size(); i++) {
                    if (i) out += ',';
                    esc(obj[i].first, out); out += ':';
                    obj[i].second.dumpTo(out);
                }
                out += '}'; break;
        }
    }
    std::string dump() const { std::string o; o.reserve(256); dumpTo(o); return o; }

    // ----------------------------------------------------------- parse ----
    struct P {
        const char* p; const char* end; std::string err; int depth = 0;
        void skip() { while (p < end && (*p==' '||*p=='\t'||*p=='\n'||*p=='\r')) p++; }
        bool fail(const char* m) { if (err.empty()) err = m; return false; }
    };
    static bool parseVal(P& q, Json& out);
    static bool parseStr(P& q, std::string& out) {
        if (q.p >= q.end || *q.p != '"') return q.fail("string expected");
        q.p++; out.clear();
        while (q.p < q.end) {
            unsigned char c = (unsigned char)*q.p;
            if (c == '"') { q.p++; return true; }
            if (c == '\\') {
                q.p++;
                if (q.p >= q.end) return q.fail("bad escape");
                char e = *q.p++;
                switch (e) {
                    case '"': out += '"'; break;  case '\\': out += '\\'; break;
                    case '/': out += '/';  break; case 'b': out += '\b'; break;
                    case 'f': out += '\f'; break; case 'n': out += '\n'; break;
                    case 'r': out += '\r'; break; case 't': out += '\t'; break;
                    case 'u': {
                        if (q.end - q.p < 4) return q.fail("bad \\u");
                        auto hv = [](const char* s) -> int {
                            int v = 0;
                            for (int i = 0; i < 4; i++) {
                                char c = s[i]; int d;
                                if (c >= '0' && c <= '9') d = c - '0';
                                else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
                                else if (c >= 'A' && c <= 'F') d = c - 'A' + 10;
                                else return -1;
                                v = v * 16 + d;
                            }
                            return v;
                        };
                        int u = hv(q.p); q.p += 4;
                        if (u < 0) return q.fail("bad \\u digit");
                        unsigned cp = (unsigned)u;
                        if (cp >= 0xD800 && cp <= 0xDBFF && q.end - q.p >= 6 && q.p[0] == '\\' && q.p[1] == 'u') {
                            int lo = hv(q.p + 2);
                            if (lo >= 0xDC00 && lo <= 0xDFFF) { cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00); q.p += 6; }
                        }
                        if (cp < 0x80) out += (char)cp;
                        else if (cp < 0x800) { out += (char)(0xC0 | (cp >> 6)); out += (char)(0x80 | (cp & 63)); }
                        else if (cp < 0x10000) { out += (char)(0xE0 | (cp >> 12)); out += (char)(0x80 | ((cp >> 6) & 63)); out += (char)(0x80 | (cp & 63)); }
                        else { out += (char)(0xF0 | (cp >> 18)); out += (char)(0x80 | ((cp >> 12) & 63)); out += (char)(0x80 | ((cp >> 6) & 63)); out += (char)(0x80 | (cp & 63)); }
                        break;
                    }
                    default: return q.fail("bad escape char");
                }
            } else { out += (char)c; q.p++; }
        }
        return q.fail("unterminated string");
    }
    static bool parse(const std::string& in, Json& out, std::string* err = nullptr) {
        P q{ in.data(), in.data() + in.size(), "", 0 };
        q.skip();
        if (!parseVal(q, out)) { if (err) *err = q.err; return false; }
        q.skip();
        if (q.p != q.end) { if (err) *err = "trailing garbage"; return false; }
        return true;
    }
};

inline bool Json::parseVal(P& q, Json& out) {
    if (q.depth > 48) return q.fail("too deep");
    q.skip();
    if (q.p >= q.end) return q.fail("unexpected end");
    char c = *q.p;
    if (c == '{') {
        q.p++; q.depth++;
        out = Json::obj_();
        q.skip();
        if (q.p < q.end && *q.p == '}') { q.p++; q.depth--; return true; }
        while (true) {
            q.skip();
            std::string k;
            if (!parseStr(q, k)) return false;
            q.skip();
            if (q.p >= q.end || *q.p != ':') return q.fail("':' expected");
            q.p++;
            Json v;
            if (!parseVal(q, v)) return false;
            out.obj.emplace_back(std::move(k), std::move(v));
            q.skip();
            if (q.p < q.end && *q.p == ',') { q.p++; continue; }
            if (q.p < q.end && *q.p == '}') { q.p++; q.depth--; return true; }
            return q.fail("',' or '}' expected");
        }
    }
    if (c == '[') {
        q.p++; q.depth++;
        out = Json::arr_();
        q.skip();
        if (q.p < q.end && *q.p == ']') { q.p++; q.depth--; return true; }
        while (true) {
            Json v;
            if (!parseVal(q, v)) return false;
            out.arr.push_back(std::move(v));
            q.skip();
            if (q.p < q.end && *q.p == ',') { q.p++; continue; }
            if (q.p < q.end && *q.p == ']') { q.p++; q.depth--; return true; }
            return q.fail("',' or ']' expected");
        }
    }
    if (c == '"') { std::string s; if (!parseStr(q, s)) return false; out = Json::str_(s); return true; }
    if (c == 't') { if (q.end - q.p >= 4 && strncmp(q.p, "true", 4) == 0) { q.p += 4; out = Json::bool_(true); return true; } return q.fail("bad literal"); }
    if (c == 'f') { if (q.end - q.p >= 5 && strncmp(q.p, "false", 5) == 0) { q.p += 5; out = Json::bool_(false); return true; } return q.fail("bad literal"); }
    if (c == 'n') { if (q.end - q.p >= 4 && strncmp(q.p, "null", 4) == 0) { q.p += 4; out = Json::nul_(); return true; } return q.fail("bad literal"); }
    {
        char* e = nullptr;
        double d = strtod(q.p, &e);
        if (e == q.p) return q.fail("value expected");
        q.p = e;
        out = Json::num_(d);
        return true;
    }
}

} // namespace zb
