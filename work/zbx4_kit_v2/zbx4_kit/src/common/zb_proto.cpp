// ============================================================================
// zb_proto.cpp — ZBX v4 protokol: config, zarf şifreleme, RPC, agent döngüsü
// ============================================================================
#include "zb_proto.h"
#include <map>
#include <thread>
#ifndef _WIN32
#include <unistd.h>
#endif

namespace zb {

// ------------------------------------------------------------- BridgeConfig
BridgeConfig BridgeConfig::generate() {
    BridgeConfig c;
    c.session_id     = rand_hex(6);     // 12 hex karakter
    c.encryption_key = rand_hex(32);    // 64 hex = 32 byte
    c.auth_token     = rand_hex(16);    // 32 hex
    c.broker         = "test.mosquitto.org";
    c.port           = 1883;
    return c;
}

bool BridgeConfig::save(const std::string& path) const {
    Json j = Json::obj_();
    j.set("session_id", Json::str_(session_id));
    j.set("encryption_key", Json::str_(encryption_key));
    j.set("auth_token", Json::str_(auth_token));
    j.set("broker", Json::str_(broker));
    j.set("port", Json::num_(port));
    return file_write(path, j.dump() + "\n");
}

bool BridgeConfig::load(const std::string& path, BridgeConfig& out, std::string* err) {
    std::string raw;
    if (!file_read(path, raw)) { if (err) *err = "config okunamadi: " + path; return false; }
    Json j;
    std::string perr;
    if (!Json::parse(raw, j, &perr)) { if (err) *err = "config JSON hatasi: " + perr; return false; }
    std::string sid  = j.at("session_id").asStr();
    std::string ekey = j.at("encryption_key").asStr();
    std::string tok  = j.at("auth_token").asStr();
    if (sid.empty() || ekey.size() != 64 || tok.empty()) {
        if (err) *err = "config alanlari eksik/gecersiz (session_id, encryption_key[64hex], auth_token)";
        return false;
    }
    std::string probe;
    if (!hex_decode(ekey, probe) || probe.size() != 32) {
        if (err) *err = "encryption_key gecersiz hex(64)";
        return false;
    }
    out.session_id     = sid;
    out.encryption_key = ekey;
    out.auth_token     = tok;
    out.broker         = j.at("broker").asStr("broker.hivemq.com");
    out.port           = (uint16_t)j.at("port").asInt(1883);
    return true;
}

// ---------------------------------------------------------------- Protocol
std::string Protocol::encode(const Envelope& e) {
    Json j = Json::obj_();
    j.set("v",    Json::num_(4));
    j.set("id",   Json::str_(e.id));
    j.set("ts",   Json::num_(now_epoch()));
    j.set("from", Json::str_(e.from));
    j.set("token",Json::str_(e.token));
    j.set("type", Json::str_(e.type));
    if (!e.cmd.empty()) j.set("cmd", Json::str_(e.cmd));
    if (e.args.type == Json::OBJ) j.set("args", e.args);
    if (!e.err.empty()) j.set("err", Json::str_(e.err));
    if (e.ret.type == Json::OBJ) j.set("ret", e.ret);

    std::string sealed;
    // AAD: kanal adı payload'a değil topic'e bağlı olduğundan sabit protokol etiketi
    if (!crypto_.seal(j.dump(), "ZBX4", sealed)) return "";
    return "ZBX4." + b64_encode(sealed);
}

bool Protocol::decode(const std::string& mqttPayload, Envelope& out) {
    if (!starts_with(mqttPayload, "ZBX4.")) return false;
    std::string sealed;
    if (!b64_decode(mqttPayload.substr(5), sealed)) return false;
    std::string plain;
    if (!crypto_.open(sealed, "ZBX4", plain)) return false;

    Json j;
    std::string perr;
    if (!Json::parse(plain, j, &perr)) return false;
    if (j.at("v").asInt(0) != 4) return false;
    out.token = j.at("token").asStr();
    if (out.token != cfg_.auth_token) return false;   // ikinci sır doğrulaması
    out.id   = j.at("id").asStr();
    out.from = j.at("from").asStr();
    out.type = j.at("type").asStr();
    out.cmd  = j.at("cmd").asStr();
    out.err  = j.at("err").asStr();
    out.args = j.at("args");
    out.ret  = j.at("ret");
    out.ts   = j.at("ts").asNum(0);
    return true;
}

// ------------------------------------------------------------------- RPC ---
bool Protocol::rpcCall(MqttClient& mq, const std::string& cmd, const Json& args,
                       Json& ret, std::string& err, int timeoutMs) {
    Envelope e;
    e.id    = newId();
    e.from  = "ai";
    e.token = cfg_.auth_token;
    e.type  = "cmd";
    e.cmd   = cmd;
    e.args  = args;

    std::string payload = encode(e);
    if (payload.empty()) { err = "encode hatasi"; return false; }

    // cevap bayrağı — onMessage (publish bekleme döngüsü VE poll içinden) set eder
    std::mutex m;
    bool got = false; Envelope reply;
    mq.onMessage = [&](const MqttMessage& mm) {
        if (mm.topic != cfg_.topicPcEvt()) return;
        Envelope in;
        if (!decode(mm.payload, in)) return;
        if (in.id != e.id) return;                    // RPC eşleşmesi
        if (in.type != "ret") return;
        std::lock_guard<std::mutex> lk(m);
        reply = in; got = true;
    };

    if (!mq.publish(cfg_.topicPcCmd(), payload, 1, false, 10000)) {
        err = "publish hatasi (baglanti?)"; return false;
    }

    // cevabı bekle — bu döngüde poll ÇAĞRILMAZSA socket'ten okuma olmaz!
    uint64_t t0 = now_ms();
    while (!got) {
        if (now_ms() - t0 >= (uint64_t)timeoutMs) break;
        mq.poll(250);
        { std::lock_guard<std::mutex> lk(m); if (got) break; }
    }
    if (!got) { err = "zaman asimi: PC agent cevap vermedi (bagli mi? zbx status)"; return false; }

    if (!reply.err.empty()) { err = reply.err; return false; }
    ret = reply.ret;
    return true;
}

// ------------------------------------------------------------------ Agent --
Agent::Agent(const BridgeConfig& cfg, const std::string& role)
    : cfg_(cfg), proto_(cfg), role_(role), clientId_("zbx-" + role + "-" + rand_hex(4)) {}

Agent::~Agent() { stop(); }

std::vector<std::string> Agent::commands() const {
    std::vector<std::string> v;
    for (auto& kv : handlers_) v.push_back(kv.first);
    return v;
}

bool Agent::publishRet(const std::string& id, const Json& ret, const std::string& err) {
    Envelope e;
    e.id = id; e.from = role_; e.token = cfg_.auth_token; e.type = "ret";
    e.ret = ret; e.err = err;
    std::string payload = proto_.encode(e);
    if (payload.empty()) return false;
    std::lock_guard<std::mutex> lk(pubMtx_);
    if (!mq_) return false;
    return mq_->publish(cfg_.topicPcEvt(), payload, 1, false, 15000);
}

void Agent::dispatch(const Envelope& env) {
    auto it = handlers_.find(env.cmd);
    if (it == handlers_.end()) {
        publishRet(env.id, Json::obj_(), "bilinmeyen komut: " + env.cmd);
        return;
    }
    std::string err;
    Json ret = it->second(env.args, err);             // sync çalıştır
    publishRet(env.id, ret, err);
}

void Agent::handleMqtt(const MqttMessage& m) {
    if (m.topic != cfg_.topicPcCmd()) return;
    Envelope env;
    if (!proto_.decode(m.payload, env)) {
        fprintf(stderr, "[agent] decode/auth hatasi (konu: %s, boyut: %zu)\n",
                m.topic.c_str(), m.payload.size());
        return;
    }
    if (env.type != "cmd") return;                    // sadece komutlar
    printf("[agent] cmd: %s (id=%s)\n", env.cmd.c_str(), env.id.c_str());
    fflush(stdout);

    // uzun sürebilecek komutlar için thread — MQTT keepalive kesilmesin
    std::thread([this, env]() {
        try { dispatch(env); }
        catch (const std::exception& ex) {
            publishRet(env.id, Json::obj_(), std::string("istisna: ") + ex.what());
        }
        catch (...) {
            publishRet(env.id, Json::obj_(), "bilinmeyen istisna");
        }
    }).detach();
}

void Agent::run() {
    std::string lastWill = "{\"online\":false,\"role\":\"" + role_ + "\",\"ts\":" +
                           std::to_string(now_epoch()) + ",\"proto\":\"zbx4\"}";
    while (!stopFlag_) {
        MqttClient mq(cfg_.broker, cfg_.port);
        mq.onLog = [](const std::string& s) { fprintf(stderr, "[mqtt] %s\n", s.c_str()); };
        mq.onMessage = [this](const MqttMessage& m) { handleMqtt(m); };

        if (!mq.connect(clientId_, cfg_.topicPresence(), lastWill, 30)) {
            fprintf(stderr, "[agent] broker hatasi, 5 sn sonra tekrar\n");
            sleep_ms(5000);
            continue;
        }
        {
            std::lock_guard<std::mutex> lk(pubMtx_);
            mq_ = &mq;
        }
        if (!mq.subscribe(cfg_.topicPcCmd(), 1)) {
            fprintf(stderr, "[agent] subscribe hatasi\n");
            { std::lock_guard<std::mutex> lk(pubMtx_); mq_ = nullptr; }
            sleep_ms(5000);
            continue;
        }
        printf("[agent] hazir (role=%s, session=%s)\n", role_.c_str(), cfg_.session_id.c_str());
        fflush(stdout);

        uint64_t lastBeat = 0;
        while (!stopFlag_) {
            if (!mq.poll(1000)) break;                // bağlantı koptu

            uint64_t now = now_ms();
            if (now - lastBeat > 15000) {             // kalp atışı (retained)
                lastBeat = now;
                Json h = Json::obj_();
                h.set("online", Json::bool_(true));
                h.set("role",  Json::str_(role_));
                h.set("host",  Json::str_(hostName()));
                h.set("ts",    Json::num_(now_epoch()));
                h.set("proto", Json::str_("zbx4"));
                h.set("cmds",  Json::num_((double)handlers_.size()));
                std::lock_guard<std::mutex> lk(pubMtx_);
                mq.publish(cfg_.topicPresence(), h.dump(), 1, true, 5000);
            }
        }
        {
            std::lock_guard<std::mutex> lk(pubMtx_);
            mq_ = nullptr;
        }
        if (!stopFlag_) {
            fprintf(stderr, "[agent] baglanti koptu, 3 sn sonra tekrar\n");
            sleep_ms(3000);
        }
    }
    printf("[agent] kapatildi\n");
}

// hostName helper (her iki platform)
std::string hostName() {
#ifdef _WIN32
    WCHAR b[MAX_COMPUTERNAME_LENGTH + 1] = {0};
    DWORD n = MAX_COMPUTERNAME_LENGTH + 1;
    GetComputerNameW(b, &n);
    return wide_to_utf8(b);
#else
    char b[256] = {0};
    gethostname(b, sizeof b - 1);
    return b;
#endif
}

} // namespace zb
