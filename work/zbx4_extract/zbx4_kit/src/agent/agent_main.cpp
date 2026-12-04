// ============================================================================
// agent_main.cpp — ZBX v4 PC agent girişi (Proje 1 + Proje 2 sunucu tarafı)
// Blok başlıkları Türkçe, satır içi yorumlar İngilizce.
//
// Kullanım:
//   zbagent.exe                     # zbx_config.json'u bul, sonsuz döngüde çalış
//   zbagent.exe --config yol.json
//   zbagent.exe --selftest          # kripto+json yerel testleri
//   zbagent.exe --genconfig yeni.json
//   zbagent.exe --list-cmds         # kayıtlı komut listesi
//
// Linux (zbagent-test): aynı protokol, kısıtlı yetenek seti (test amaçlı).
// ============================================================================
#include "../common/zb_proto.h"
#include "caps_fs.h"
#include "caps_sys.h"
#include "vmware.h"

#ifdef _WIN32
#include <windows.h>
#include <shlobj.h>
#endif

#include <csignal>
#include <cstdio>

using namespace zb;

static Agent* g_agent = nullptr;
static void onSignal(int) {
    fprintf(stderr, "\n[agent] kapanis sinyali\n");
    if (g_agent) g_agent->stop();
}

// ------------------------------------------------------------- selftest ----
static int runSelftest() {
    int fail = 0;
    auto check = [&](const char* name, bool ok) {
        printf("  [%s] %s\n", ok ? "OK " : "FAIL", name);
        if (!ok) fail++;
    };

    printf("== ZBX v4 selftest ==\n");

    // JSON roundtrip (Türkçe + unicode + kaçışlar)
    {
        Json j = Json::obj_();
        j.set("ad", Json::str_("şğöçı İĞÜŞÖÇ"));
        j.set("n", Json::num_(42));
        j.set("d", Json::num_(3.5));
        j.set("b", Json::bool_(true));
        Json arr = Json::arr_(); arr.push(Json::str_("a\"b\\c")); arr.push(Json::num_(7));
        j.set("liste", arr);
        j.set("ic", Json::obj_().set("x", Json::num_(1)));
        std::string s = j.dump();
        Json out;
        std::string perr;
        bool ok = Json::parse(s, out, &perr) && out.dump() == s;
        check("json roundtrip (utf-8 + escape)", ok);
        Json bad;
        check("json hatali metin reddi", !Json::parse("{\"a\":}", bad));
    }

    // Base64 / hex
    {
        std::string orig = "ZBX v4 -> Merhaba Dünya! 123";
        std::string b = b64_encode(orig), d;
        check("base64 roundtrip", b64_decode(b, d) && d == orig);
        std::string h = hex_encode(orig), hd;
        check("hex roundtrip", hex_decode(h, hd) && hd == orig);
    }

    // AES-256-GCM roundtrip + kurcalama tespiti
    {
        BridgeConfig c = BridgeConfig::generate();
        Crypto cr;
        check("anahtar set (64hex)", cr.setKeyHex(c.encryption_key));
        std::string pt = "gizli komut: vm.start Windows 10 — şğöçı";
        std::string aad = "ZBX4";
        std::string sealed;
        check("aes-256-gcm seal", cr.seal(pt, aad, sealed));
        std::string back;
        check("aes-256-gcm open", cr.open(sealed, aad, back) && back == pt);
        // ciphertext'i boz -> auth fail
        std::string broken = sealed;
        broken[broken.size() / 2] ^= 0x01;
        std::string b2;
        check("aes-256-gcm tasmalar reddi", !cr.open(broken, aad, b2));
        // AAD değişmişse -> fail
        std::string b3;
        check("aes-256-gcm aad dogrulamasi", !cr.open(sealed, "ZBX5", b3));
        // SHA-256 bilinen vektör
        std::string dg;
        bool sh = Crypto::sha256("abc", dg) && hex_encode(dg).rfind("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", 0) == 0;
        check("sha256('abc') vektoru", sh);
    }

    printf(fail ? "== %d HATA ==\n" : "== TUMU GECTI ==\n", fail);
    return fail;
}

// ------------------------------------------------------------------ main ----
int main(int argc, char** argv) {
#ifdef _WIN32
    SetConsoleOutputCP(65001);   // UTF-8 konsol
    SetConsoleCP(65001);
#endif

    std::string cfgPath;
    bool selftest = false, listCmds = false;
    for (int i = 1; i < argc; i++) {
        std::string a = argv[i];
        if (a == "--selftest" || a == "selftest") selftest = true;
        else if (a == "--list-cmds") listCmds = true;
        else if (a == "--config" && i + 1 < argc) cfgPath = argv[++i];
        else if (a == "--genconfig" && i + 1 < argc) {
            BridgeConfig c = BridgeConfig::generate();
            if (!c.save(argv[i + 1])) { fprintf(stderr, "yazilamadi: %s\n", argv[i + 1]); return 1; }
            printf("yeni config: %s\n  session_id=%s\n", argv[i + 1], c.session_id.c_str());
            return 0;
        } else if (a == "--help" || a == "-h") {
            printf("zbagent [ZBX v4 — %s]\n"
                   "  --config <yol>   config dosyasi (default: zbx_config.json)\n"
                   "  --selftest       yerel kripto/json testleri\n"
                   "  --genconfig <yol> yeni anahtar uret\n"
                   "  --list-cmds      kayitli komutlar\n",
#ifdef _WIN32
                   "Windows PC agent"
#else
                   "Linux TEST agent"
#endif
            );
            return 0;
        }
    }

    if (selftest) return runSelftest();

    // config ara: --config > ./zbx_config.json > exe yaný > ~/.zbx_config.json
    if (cfgPath.empty()) {
        std::vector<std::string> cands = { "zbx_config.json" };
#ifdef _WIN32
        {
            wchar_t self[MAX_PATH] = {0};
            GetModuleFileNameW(nullptr, self, MAX_PATH);
            std::wstring dir(self);
            size_t sl = dir.find_last_of(L'\\');
            if (sl != std::wstring::npos) cands.push_back(wide_to_utf8(dir.substr(0, sl + 1)) + "zbx_config.json");
            wchar_t ap[MAX_PATH] = {0};
            if (SUCCEEDED(SHGetFolderPathW(nullptr, CSIDL_APPDATA, nullptr, 0, ap)))
                cands.push_back(wide_to_utf8(ap) + "\\zbx\\zbx_config.json");
        }
#else
        cands.push_back(std::string(getenv("HOME") ? getenv("HOME") : ".") + "/.zbx_config.json");
#endif
        for (auto& c : cands) {
            FILE* f = fopen(c.c_str(), "rb");
            if (f) { fclose(f); cfgPath = c; break; }
        }
    }
    if (cfgPath.empty()) {
        fprintf(stderr, "[agent] zbx_config.json bulunamadi. --genconfig ile uret veya --config ile yol ver.\n");
        return 1;
    }

    BridgeConfig cfg;
    std::string err;
    if (!BridgeConfig::load(cfgPath, cfg, &err)) {
        fprintf(stderr, "[agent] config hatasi: %s\n", err.c_str());
        return 1;
    }
    printf("[agent] ZBX v4 — config: %s (session=%s, broker=%s:%u)\n",
           cfgPath.c_str(), cfg.session_id.c_str(), cfg.broker.c_str(), (unsigned)cfg.port);

    Agent ag(cfg, "pc");
    g_agent = &ag;
    signal(SIGINT, onSignal);
    signal(SIGTERM, onSignal);
#ifdef _WIN32
    signal(SIGBREAK, onSignal);
#endif

    // yetenek modülleri
    registerSysHandlers(ag);     // Proje 1: süreç/pencere/girdi/SS/pano
    registerFsHandlers(ag);      // Proje 1: dosya sistemi + kabuk
#ifdef _WIN32
    registerVmHandlers(ag);      // Proje 2: VMware (tam yetenek)
#else
    // Linux test agent: vm.* komutları bilgilendirici hata döner
    const char* vmCmds[] = {"vm.detect","vm.list","vm.start","vm.stop","vm.suspend","vm.reset",
                            "vm.pause","vm.unpause","vm.run","vm.open","vm.exec",
                            "vm.vmx.get","vm.vmx.set",
                            "vm.ui.tree","vm.ui.menus","vm.ui.cmd","vm.ui.keys","vm.ui.click",
                            "vm.msaa","vm.msaa.action",
                            "vm.mem.modules","vm.mem.read","vm.mem.write","vm.mem.regions","vm.mem.scan",
                            "vm.dbg.attach","vm.dbg.events","vm.dbg.bp","vm.dbg.status"};
    for (auto* c : vmCmds)
        ag.reg(c, [c](const Json&, std::string& err) -> Json {
            err = std::string("windows-only komut (Linux test agent): ") + c;
            return Json::obj_();
        });
#endif

    if (listCmds) {
        printf("kayitli komutlar (%zu):\n", ag.commands().size());
        for (auto& c : ag.commands()) printf("  %s\n", c.c_str());
        return 0;
    }

    printf("[agent] broker'a baglaniyor... (kapatmak icin Ctrl+C)\n");
    ag.run();
    return 0;
}
