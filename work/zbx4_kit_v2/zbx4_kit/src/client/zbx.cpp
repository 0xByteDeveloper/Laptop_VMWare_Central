// ============================================================================
// zbx.cpp — AI (sandbox) tarafı CLI istemcisi
// Blok başlıkları Türkçe, satır içi yorumlar İngilizce.
//
// Bu araç chat.z.ai sandbox'ında (Linux) veya herhangi bir makinede çalışır;
// komutları AES-256-GCM şifreleyip broker'a yollar, PC agent'ın cevabını
// bekler. Çıktı JSON'dur (AI tarafından doğrudan parse edilebilir).
//
// Kullanım (özet — help için: zbx help):
//   zbx ping                        # PC agent canlı mı?
//   zbx status                      # presence (retained kalp atışı)
//   zbx call <cmd> '<json-args>'    # genel RPC
//   zbx ps [filtre]                 # süreç listesi
//   zbx sh "komut" [timeout_ms]     # PC'de kabuk komutu
//   zbx vm list|detect|start|stop|suspend|reset|open|ui ...|mem ...|dbg ...
//   zbx listen [sn]                 # köprü trafiğini canlı izle
//   zbx selftest                    # yerel testler
//   zbx keygen [yol]                # yeni config üret
// ============================================================================
#include "../common/zb_proto.h"
#include <csignal>
#include <cstring>

using namespace zb;

// ---------------------------------------------------------------- util -----
static Json parseJsonOrEmpty(const char* s) {
    Json j;
    if (s && *s) {
        std::string e;
        if (!Json::parse(s, j, &e)) {
            fprintf(stderr, "UYARI: JSON parse hatasi (%s) — '{}' kullanildi\n", e.c_str());
            return Json::obj_();
        }
    }
    if (j.type != Json::OBJ) return Json::obj_();
    return j;
}

static void printRet(const Json& r) { printf("%s\n", r.dump().c_str()); }

struct Opts {
    std::string cfgPath;
    int waitMs = 30000;
};

// config bul
static bool findConfig(Opts& o) {
    std::vector<std::string> cands;
    if (!o.cfgPath.empty()) cands.push_back(o.cfgPath);
    else {
        cands.push_back("zbx_config.json");
        cands.push_back("bridge_test/zbx_config.json");
        if (const char* h = getenv("HOME")) {
            cands.push_back(std::string(h) + "/.zbx_config.json");
            cands.push_back(std::string(h) + "/zbx_config.json");
        }
    }
    for (auto& c : cands) {
        FILE* f = fopen(c.c_str(), "rb");
        if (f) { fclose(f); o.cfgPath = c; return true; }
    }
    fprintf(stderr, "HATA: zbx_config.json bulunamadi (--config <yol>)\n");
    return false;
}

// tek RPC: bağlan → komut → cevap → kapat
// (sandbox egress'i ~%10 bağlantıyı sessizce düşürüyor → 3 deneme)
static bool connectWithRetry(MqttClient& mq, int attempts = 3) {
    for (int i = 0; i < attempts; i++) {
        if (mq.connect("zbx-ai-" + rand_hex(4))) return true;
        sleep_ms(700);
    }
    return false;
}

static bool rpc(const Opts& o, const std::string& cmd, const Json& args, Json& ret) {
    BridgeConfig cfg;
    std::string err;
    if (!BridgeConfig::load(o.cfgPath, cfg, &err)) {
        fprintf(stderr, "HATA: config: %s\n", err.c_str());
        return false;
    }
    Protocol proto(cfg);
    MqttClient mq(cfg.broker, cfg.port);
    mq.onLog = [](const std::string& s) { fprintf(stderr, "[mqtt] %s\n", s.c_str()); };
    if (!connectWithRetry(mq)) {
        fprintf(stderr, "HATA: broker baglantisi (%s:%u, 3 deneme)\n", cfg.broker.c_str(), (unsigned)cfg.port);
        return false;
    }
    if (!mq.subscribe(cfg.topicPcEvt(), 1)) {
        fprintf(stderr, "HATA: subscribe\n");
        return false;
    }
    bool ok = proto.rpcCall(mq, cmd, args, ret, err, o.waitMs);
    mq.disconnect();
    if (!ok) { fprintf(stderr, "HATA: %s\n", err.c_str()); }
    return ok;
}

// -------------------------------------------------------------- commands ---
static int cmdPing(Opts& o) {
    Json r;
    if (!rpc(o, "sys.info", Json::obj_(), r)) return 1;
    Json full = Json::obj_();
    full.set("roundtrip_ms", Json::num_(0)); // rpc içinde ölçmedik; sadece ret
    printRet(r);
    return 0;
}

static int cmdStatus(Opts& o) {
    BridgeConfig cfg;
    std::string err;
    if (!BridgeConfig::load(o.cfgPath, cfg, &err)) { fprintf(stderr, "HATA: %s\n", err.c_str()); return 1; }

    MqttClient mq(cfg.broker, cfg.port);
    volatile bool got = false;
    std::string lastMsg, lastTopic;
    mq.onMessage = [&](const MqttMessage& m) {
        if (m.topic == cfg.topicPresence()) { lastMsg = m.payload; lastTopic = m.topic; got = true; }
    };
    if (!connectWithRetry(mq)) return 1;
    if (!mq.subscribe(cfg.topicPresence(), 1)) return 1;
    printf("presence bekleniyor (retained)... 3 sn\n");
    for (int i = 0; i < 12 && !got; i++) mq.poll(250);
    mq.disconnect();

    if (!got) {
        printf("{\"online\":false,\"hint\":\"PC agent kapali ya da hic baglanmamis\"}\n");
        return 1;
    }
    printf("%s\n", lastMsg.c_str());
    return 0;
}

static int cmdListen(Opts& o, int secs) {
    BridgeConfig cfg;
    std::string err;
    if (!BridgeConfig::load(o.cfgPath, cfg, &err)) { fprintf(stderr, "HATA: %s\n", err.c_str()); return 1; }
    Protocol proto(cfg);
    MqttClient mq(cfg.broker, cfg.port);
    mq.onMessage = [&](const MqttMessage& m) {
        // tüm kanallar: zbx4/<sess>/#
        if (starts_with(m.payload, "ZBX4.")) {
            Envelope e;
            if (proto.decode(m.payload, e))
                printf("[%s] %s %s %s\n", e.type.c_str(), e.from.c_str(),
                       e.cmd.empty() ? (std::string("id=") + e.id).c_str() : e.cmd.c_str(),
                       e.err.empty() ? e.ret.dump().substr(0, 400).c_str() : ("ERR " + e.err).c_str());
            else
                printf("[?] sifresiz/bozuk paket (%zu b, %s)\n", m.payload.size(), m.topic.c_str());
            fflush(stdout);
        } else {
            printf("[raw] %s <- %s\n", m.topic.c_str(), m.payload.substr(0, 200).c_str());
            fflush(stdout);
        }
    };
    if (!connectWithRetry(mq)) return 1;
    if (!mq.subscribe("zbx4/" + cfg.session_id + "/#", 1)) return 1;
    printf("dinleniyor: zbx4/%s/# (%d sn, Ctrl+C ile kes)\n", cfg.session_id.c_str(), secs);
    uint64_t t0 = now_ms();
    while (now_ms() - t0 < (uint64_t)secs * 1000) mq.poll(500);
    mq.disconnect();
    return 0;
}

static int cmdPs(Opts& o, const char* filter) {
    Json args = Json::obj_();
    if (filter) args.set("filter", Json::str_(filter));
    args.set("limit", Json::num_(600));
    Json r;
    if (!rpc(o, "ps.list", args, r)) return 1;
    // özet tablo + ham JSON
    printf("%-8s %-28s %-10s %s\n", "PID", "NAME", "MEM(MB)", "PATH");
    for (auto& p : r.at("procs").arr) {
        printf("%-8lld %-28.28s %-10.1f %.60s\n",
               (long long)p.at("pid").asInt(),
               p.at("name").asStr().c_str(),
               p.at("mem_mb").asNum(0),
               p.at("path").asStr().c_str());
    }
    printf("-- toplam: %s\n", r.at("count").dump().c_str());
    return 0;
}

// vm alt komutları → RPC arg üret
static int cmdVm(Opts& o, std::vector<std::string>& rest) {
    if (rest.empty()) { fprintf(stderr, "kullanim: zbx vm list|detect|info|start|stop|suspend|reset|run|open|ui|mem|dbg ...\n"); return 1; }
    std::string sub = rest[0];
    auto needArg = [&](const char* msg) -> std::string {
        if (rest.size() < 2) { fprintf(stderr, "HATA: %s\n", msg); exit(2); }
        return rest[1];
    };
    Json args = Json::obj_();

    if (sub == "list") { /* bos */ }
    else if (sub == "detect") { }
    else if (sub == "info") { std::string n = needArg("vm info <index|name>"); if (isdigit(n[0])) args.set("index", Json::num_(atoll(n.c_str()))); else args.set("name", Json::str_(n)); }
    else if (sub == "start") {
        std::string n = needArg("vm start <index|name> [--nogui]");
        if (isdigit(n[0])) args.set("index", Json::num_(atoll(n.c_str()))); else args.set("name", Json::str_(n));
        std::string mode = "gui";
        for (auto& r : rest) if (r == "--nogui") mode = "nogui";
        args.set("mode", Json::str_(mode));
        o.waitMs = 300000; // vmrun başlatma uzun sürebilir
    }
    else if (sub == "stop" || sub == "suspend" || sub == "reset" || sub == "pause" || sub == "unpause") {
        std::string n = needArg(("vm " + sub + " <index|name> [hard]").c_str());
        if (isdigit(n[0])) args.set("index", Json::num_(atoll(n.c_str()))); else args.set("name", Json::str_(n));
        for (auto& r : rest) if (r == "hard") args.set("hard", Json::bool_(true));
        o.waitMs = 180000;
    }
    else if (sub == "run") {
        // vm run <index|name> <vmrun-alt> [ek arglar...]
        if (rest.size() < 3) { fprintf(stderr, "HATA: vm run <index|name> <sub> [args...]\n"); return 1; }
        std::string n = rest[1];
        if (isdigit(n[0])) args.set("index", Json::num_(atoll(n.c_str()))); else args.set("name", Json::str_(n));
        args.set("sub", Json::str_(rest[2]));
        Json extra = Json::arr_();
        for (size_t i = 3; i < rest.size(); i++) extra.push(Json::str_(rest[i]));
        if (extra.arr.size()) args.set("args", extra);
        o.waitMs = 300000;
    }
    else if (sub == "open") {
        if (rest.size() >= 2) { std::string n = rest[1]; if (isdigit(n[0])) args.set("index", Json::num_(atoll(n.c_str()))); else args.set("name", Json::str_(n)); }
    }
    else if (sub == "ui") {
        if (rest.size() < 2) { fprintf(stderr, "HATA: vm ui tree|menus|cmd <id>|keys \"<keys>\"|click <x> <y>\n"); return 1; }
        std::string u = rest[1];
        if (u == "tree" || u == "menus") { }
        else if (u == "cmd") { if (rest.size() < 3) { fprintf(stderr, "HATA: vm ui cmd <id>\n"); return 1; } args.set("id", Json::num_(atoll(rest[2].c_str()))); }
        else if (u == "keys") { if (rest.size() < 3) { fprintf(stderr, "HATA: vm ui keys \"{{CTRL}}s\"\n"); return 1; } args.set("keys", Json::str_(rest[2])); }
        else if (u == "click") { if (rest.size() < 4) { fprintf(stderr, "HATA: vm ui click <x> <y>\n"); return 1; } args.set("x", Json::num_(atoll(rest[2].c_str()))); args.set("y", Json::num_(atoll(rest[3].c_str()))); }
        else { fprintf(stderr, "HATA: bilinmeyen vm ui alt komutu: %s\n", u.c_str()); return 1; }
    }
    else if (sub == "msaa") {
        if (rest.size() >= 2 && (rest[1] == "menu" || rest[1] == "client" || rest[1] == "sysmenu")) args.set("objid", Json::str_(rest[1]));
        if (rest.size() >= 2 && rest[1] == "action") {
            if (rest.size() < 3) { fprintf(stderr, "HATA: vm msaa action [objid] <[0,1,...] yolu>\n"); return 1; }
            size_t pi = 2;
            if (rest[2] == "menu" || rest[2] == "client") { args.set("objid", Json::str_(rest[2])); pi = 3; }
            if (rest.size() <= pi) { fprintf(stderr, "HATA: yol gerekli: vm msaa action [objid] 0 1 2\n"); return 1; }
            Json path = Json::arr_();
            for (size_t i = pi; i < rest.size(); i++) path.push(Json::num_(atoll(rest[i].c_str())));
            args.set("path", path);
        }
    }
    else if (sub == "mem") {
        if (rest.size() < 3) { fprintf(stderr, "HATA: vm mem modules|read|write|regions|scan <pid> ...\n"); return 1; }
        std::string m = rest[1];
        long long pidVal = atoll(rest[2].c_str());
        args.set("pid", Json::num_((double)pidVal));
        if (m == "modules" || m == "regions") { }
        else if (m == "read") {
            if (rest.size() < 5) { fprintf(stderr, "HATA: vm mem read <pid> <addr> <len>\n"); return 1; }
            args.set("addr", Json::str_(rest[3]));
            args.set("len", Json::num_(atoll(rest[4].c_str())));
        }
        else if (m == "write") {
            if (rest.size() < 5) { fprintf(stderr, "HATA: vm mem write <pid> <addr> <hex>\n"); return 1; }
            args.set("addr", Json::str_(rest[3]));
            args.set("hex", Json::str_(rest[4]));
        }
        else if (m == "scan") {
            if (rest.size() < 5) { fprintf(stderr, "HATA: vm mem scan <pid> ascii|utf16|hex <pattern> [max]\n"); return 1; }
            args.set("kind", Json::str_(rest[3]));
            args.set("pattern", Json::str_(rest[4]));
            if (rest.size() >= 6) args.set("max", Json::num_(atoll(rest[5].c_str())));
            o.waitMs = 120000; // tarama uzun sürebilir
        }
        else { fprintf(stderr, "HATA: bilinmeyen vm mem alt komutu\n"); return 1; }
    }
    else if (sub == "dbg") {
        if (rest.size() < 2) { fprintf(stderr, "HATA: vm dbg attach|events|bp|status ...\n"); return 1; }
        std::string d = rest[1];
        if (d == "attach") {
            if (rest.size() < 3) { fprintf(stderr, "HATA: vm dbg attach <pid> [ms]\n"); return 1; }
            args.set("pid", Json::num_(atoll(rest[2].c_str())));
            if (rest.size() >= 4) args.set("ms", Json::num_(atoll(rest[3].c_str())));
            o.waitMs = 180000;
        } else if (d == "events") { }
        else if (d == "status") { }
        else if (d == "bp") {
            if (rest.size() < 4) { fprintf(stderr, "HATA: vm dbg bp <pid> <addr>\n"); return 1; }
            args.set("pid", Json::num_(atoll(rest[2].c_str())));
            args.set("addr", Json::str_(rest[3]));
        }
        else { fprintf(stderr, "HATA: bilinmeyen vm dbg alt komutu\n"); return 1; }
    }
    else if (sub == "vmx") {
        if (rest.size() < 3) { fprintf(stderr, "HATA: vm vmx get <index|name|path> | vm vmx set <path> <key> <value>\n"); return 1; }
        if (rest[1] == "get") { std::string n = rest[2]; if (n.find(':') != std::string::npos || ends_with(to_lower(n), ".vmx")) args.set("path", Json::str_(n)); else if (isdigit(n[0])) args.set("index", Json::num_(atoll(n.c_str()))); else args.set("name", Json::str_(n)); }
        else if (rest[1] == "set") {
            if (rest.size() < 5) { fprintf(stderr, "HATA: vm vmx set <path> <key> <value>\n"); return 1; }
            args.set("path", Json::str_(rest[2]));
            args.set("key", Json::str_(rest[3]));
            args.set("value", Json::str_(rest[4]));
        }
    }
    else { fprintf(stderr, "HATA: bilinmeyen vm alt komutu: %s\n", sub.c_str()); return 1; }

    // tam RPC komut adini kur (vm.<sub>[.<alt>])
    std::string full = "vm." + sub;
    if (sub == "ui" && rest.size() >= 2) full = "vm.ui." + rest[1];
    else if (sub == "msaa" && rest.size() >= 2 && rest[1] == "action") full = "vm.msaa.action";
    else if (sub == "mem" && rest.size() >= 2) full = "vm.mem." + rest[1];
    else if (sub == "dbg" && rest.size() >= 2) full = "vm.dbg." + rest[1];
    else if (sub == "vmx" && rest.size() >= 2) full = "vm.vmx." + rest[1];

    Json r;
    if (!rpc(o, full, args, r)) return 1;
    printRet(r);
    return 0;
}

// ------------------------------------------------------------------ main ---
int main(int argc, char** argv) {
#ifdef _WIN32
    SetConsoleOutputCP(65001); SetConsoleCP(65001);
#endif
    Opts o;
    std::vector<std::string> positional;

    for (int i = 1; i < argc; i++) {
        std::string a = argv[i];
        if (a == "--config" && i + 1 < argc) o.cfgPath = argv[++i];
        else if (a == "--wait" && i + 1 < argc) o.waitMs = atoi(argv[++i]);
        else positional.push_back(a);
    }

    if (positional.empty()) { goto usage; }

    // config gerektirmeyen komutlar
    if (positional[0] == "selftest") {
        // agent_main'dekiyle aynı testler — basit sürüm
        BridgeConfig c = BridgeConfig::generate();
        Crypto cr; cr.setKeyHex(c.encryption_key);
        std::string pt = "test şğöçı", sealed, back;
        int fail = 0;
        if (!cr.seal(pt, "ZBX4", sealed)) fail++;
        if (!cr.open(sealed, "ZBX4", back) || back != pt) fail++;
        Json j = Json::obj_().set("x", Json::str_("ok"));
        std::string s = j.dump(); Json j2;
        if (!Json::parse(s, j2) || j2.dump() != s) fail++;
        printf(fail ? "SELFTEST FAIL\n" : "SELFTEST OK (aes-gcm + json)\n");
        return fail;
    }
    if (positional[0] == "keygen") {
        std::string path = positional.size() > 1 ? positional[1] : "zbx_config.json";
        BridgeConfig c = BridgeConfig::generate();
        if (!c.save(path)) { fprintf(stderr, "HATA: yazilamadi %s\n", path.c_str()); return 1; }
        printf("OK %s (session=%s)\n", path.c_str(), c.session_id.c_str());
        return 0;
    }
    if (positional[0] == "help" || positional[0] == "--help") { goto usage; }

    if (!findConfig(o)) return 1;

    if (positional[0] == "ping")        return cmdPing(o);
    if (positional[0] == "status")      return cmdStatus(o);
    if (positional[0] == "listen")      return cmdListen(o, positional.size() > 1 ? atoi(positional[1].c_str()) : 60);
    if (positional[0] == "ps")          return cmdPs(o, positional.size() > 1 ? positional[1].c_str() : nullptr);
    if (positional[0] == "sh") {
        if (positional.size() < 2) { fprintf(stderr, "HATA: zbx sh \"komut\" [timeout_ms]\n"); return 1; }
        Json args = Json::obj_();
        args.set("cmd", Json::str_(positional[1]));
        if (positional.size() > 2) args.set("timeout_ms", Json::num_(atoll(positional[2].c_str())));
        Json r;
        if (!rpc(o, "sh", args, r)) return 1;
        printRet(r);
        return 0;
    }
    if (positional[0] == "call") {
        if (positional.size() < 2) { fprintf(stderr, "HATA: zbx call <cmd> '<json>' | @dosya.json\n"); return 1; }
        // arg kaynagi: @dosya -> dosyadan oku (buyuk b64 payload'lar icin)
        Json args = Json::obj_();
        std::string a2 = positional.size() > 2 ? positional[2] : "{}";
        if (!a2.empty() && a2[0] == '@') {
            std::string data;
            if (!file_read(a2.substr(1), data, (64u << 20))) {
                fprintf(stderr, "HATA: okunamadi: %s\n", a2.c_str() + 1); return 1;
            }
            // bashi/sonu bosluk ve BOM temizligi
            size_t b = data.find_first_not_of(" \t\r\n");
            if (b != std::string::npos && (unsigned char)data[b] == 0xEF) b += 3;
            size_t e = data.find_last_not_of(" \t\r\n");
            if (b != std::string::npos && e >= b) data = data.substr(b, e - b + 1);
            std::string perr;
            if (!Json::parse(data, args, &perr) || args.type != Json::OBJ) {
                fprintf(stderr, "HATA: %s icinde JSON parse hatasi (%s)\n", a2.c_str() + 1, perr.c_str());
                return 1;
            }
        } else {
            args = parseJsonOrEmpty(a2.c_str());
        }
        Json r;
        if (!rpc(o, positional[1], args, r)) return 1;
        printRet(r);
        return 0;
    }
    if (positional[0] == "vm") {
        positional.erase(positional.begin());
        return cmdVm(o, positional);
    }
    // kısayollar
    if (positional[0] == "detect") { Json r; if (!rpc(o, "vm.detect", Json::obj_(), r)) return 1; printRet(r); return 0; }

    fprintf(stderr, "HATA: bilinmeyen komut: %s\n", positional[0].c_str());

usage:
    printf(
    "zbx — ZBX v4 AI tarafi istemcisi\n"
    "\n"
    "  zbx ping                       PC agent canli mi (sys.info)\n"
    "  zbx status                     presence (retained kalp atisi)\n"
    "  zbx ps [filtre]                surec listesi (pid, ad, yol)\n"
    "  zbx sh \"komut\" [ms]            PC'de kabuk komutu calistir\n"
    "  zbx call <cmd> '<json>'        genel RPC (tum komutlar)\n"
    "  zbx listen [sn]                kopru trafiklerini canli izle\n"
    "\n"
    "  zbx vm list                    VM envanteri (vmrun + inventory.vmls)\n"
    "  zbx vm detect                  VMware UI framework TESPITI (Qt mi?)\n"
    "  zbx vm start <idx|ad> [--nogui]  \"sunu sanal pcyi calistir\"\n"
    "  zbx vm stop <idx|ad> [hard] / suspend / reset / pause / unpause\n"
    "  zbx vm run <idx|ad> <sub> [a..]  genel vmrun (snapshot, guest dosya...)\n"
    "  zbx vm open <idx|ad>           VMware UI'da VM sekmesi ac\n"
    "  zbx vm info <idx|ad>           vmx ayarlari (memsize, guestos...)\n"
    "  zbx vm vmx get <p> | set <p> <k> <v>\n"
    "\n"
    "  zbx vm ui tree                 vmware.exe pencere agaci\n"
    "  zbx vm ui menus                menu agaci + komut IDleri (HMENU)\n"
    "  zbx vm ui cmd <id>             WM_COMMAND tetikle\n"
    "  zbx vm ui keys \"[CTRL]s\"       pencereye tus gonder\n"
    "  zbx vm msaa [menu|client]      MSAA erisilebilirlik agaci\n"
    "  zbx vm msaa action [o] 0 1 ..  accDoAction ile tikla\n"
    "\n"
    "  zbx vm mem modules <pid>       moduller (base adresleri)\n"
    "  zbx vm mem read <pid> <a> <n>  bellek oku (hex döküm)\n"
    "  zbx vm mem write <pid> <a> <hex>\n"
    "  zbx vm mem scan <pid> ascii|utf16|hex <kalip> [max]\n"
    "  zbx vm mem regions <pid>       bellek bolgeleri\n"
    "  zbx vm dbg attach <pid> [ms]   debugger bagla (olay gunlugu)\n"
    "  zbx vm dbg bp <pid> <addr>     INT3 breakpoint (tek atis)\n"
    "  zbx vm dbg events [clear]      olay tamponu\n"
    "  zbx vm dbg status\n"
    "\n"
    "  zbx keygen [yol]               yeni config/anahtar uret\n"
    "  zbx selftest                   yerel kripto/json testi\n"
    "Secenekler: --config <yol>  --wait <ms>\n");
    return positional.empty() ? 0 : 1;
}
