// ============================================================================
// zb_proto.h — ZBX v4 protokol zarfı
// Blok başlıkları Türkçe, satır içi yorumlar İngilizce.
//
// Mimarî (zbridge_v3 kitinin C++ halefi, HiveMQ 1883 + AES-256-GCM):
//
//   Topic'ler (session = config'ten):
//     zbx4/<sess>/pc_cmd   : AI → PC   komutlar   (AI publish, PC subscribe)
//     zbx4/<sess>/pc_evt   : PC → AI   dönüş/olay (PC publish,  AI subscribe)
//     zbx4/<sess>/ai_cmd   : PC → AI   (ileride; simetrik kanal)
//     zbx4/<sess>/ai_evt   : AI → PC
//     zbx4/<sess>/presence : PC agent retained kalp atışı + LWT offline
//
//   MQTT payload: "ZBX4." + base64( nonce12 || AESGCM_ct || tag16 )
//   AAD (ilave auth verisi): kanal adı ("pc_cmd" vb.)
//   Zarf (JSON, şifreli gövde içinde):
//     { "v":4, "id":"...", "ts":..., "from":"ai|pc",
//       "token":"...",                 // ikinci sır (config auth_token)
//       "type":"cmd|ret|evt",
//       "cmd":"ps.list", "args":{...},
//       "ret":{...}, "err":"..." }
// ============================================================================
#pragma once
#include "zb_common.h"
#include "zb_crypto.h"
#include "zb_net.h"
#include <atomic>
#include <mutex>
#include <condition_variable>
#include <map>
#include <functional>

namespace zb {

// platform hostname yardımcısı
std::string hostName();

struct BridgeConfig {
    std::string session_id;      // rastgele 12 hex
    std::string encryption_key;  // 64 hex (32 byte AES-256)
    std::string auth_token;      // 32+ hex, zarf içinde ikinci sır
    std::string broker   = "broker.hivemq.com";
    uint16_t    port     = 1883;

    // zbx_config.json'dan yükle; eksik alanlar üretilebilir (gen=true)
    static bool load(const std::string& path, BridgeConfig& out, std::string* err = nullptr);
    bool save(const std::string& path) const;
    static BridgeConfig generate();   // yeni rastgele anahtarlar

    std::string topicPcCmd()   const { return "zbx4/" + session_id + "/pc_cmd"; }
    std::string topicPcEvt()   const { return "zbx4/" + session_id + "/pc_evt"; }
    std::string topicAiCmd()   const { return "zbx4/" + session_id + "/ai_cmd"; }
    std::string topicAiEvt()   const { return "zbx4/" + session_id + "/ai_evt"; }
    std::string topicPresence()const { return "zbx4/" + session_id + "/presence"; }
};

// --------------------------------------------------------------- Envelope --
struct Envelope {
    std::string id;             // benzersiz mesaj kimliği (RPC eşleştirme)
    std::string from;           // "ai" | "pc"
    std::string token;          // auth_token doğrulaması
    std::string type;           // "cmd" | "ret" | "evt"
    std::string cmd;            // cmd için komut adı
    Json        args;           // cmd argümanları (obj)
    Json        ret;            // ret için dönüş değeri (obj)
    std::string err;            // hata mesajı (ret'te)
    double      ts = 0;
};

class Protocol {
public:
    Protocol(const BridgeConfig& cfg) : cfg_(cfg) {
        crypto_.setKeyHex(cfg.encryption_key);
    }

    // Zarf -> MQTT payload ("ZBX4." + b64(sealed(json)))
    std::string encode(const Envelope& e);
    // MQTT payload -> zarf; hatalıysa false (decrypt/auth fail)
    bool decode(const std::string& mqttPayload, Envelope& out);

    const BridgeConfig& config() const { return cfg_; }

    // yardımcı: yeni mesaj kimliği
    static std::string newId() { return rand_hex(8); }

    // RPC istemcisi (zbx tarafı): komut yayınla, id eşleşen cevabı bekle
    // pollThread'siz tek thread: publish sonra poll döngüsü
    bool rpcCall(MqttClient& mq, const std::string& cmd, const Json& args,
                 Json& ret, std::string& err, int timeoutMs);

private:
    BridgeConfig cfg_;
    Crypto       crypto_;
};

// =========================================================== Agent (PC) ====
// Komut işleyici tablosu + MQTT döngüsü. Handler imzası: args -> (ret | err)
class Agent {
public:
    using Handler = std::function<Json(const Json& args, std::string& err)>;

    Agent(const BridgeConfig& cfg, const std::string& role /*"pc"*/);
    ~Agent();

    void reg(const std::string& cmd, Handler h) { handlers_[cmd] = std::move(h); }
    std::vector<std::string> commands() const;

    // sonsuz döngü (reconnect dahil); stop() ile çıkılır
    void run();
    void stop() { stopFlag_ = true; }

    // ret publish etmek için (asenkron işler içinden)
    bool publishRet(const std::string& id, const Json& ret, const std::string& err);

private:
    BridgeConfig cfg_;
    Protocol     proto_;
    std::string  role_ = "pc";
    std::map<std::string, Handler> handlers_;
    std::atomic<bool> stopFlag_{false};
    std::mutex   pubMtx_;
    MqttClient*  mq_ = nullptr; // aktif bağlantı (publishRet için)
    std::string  clientId_;

    void handleMqtt(const MqttMessage& m);
    void dispatch(const Envelope& env);
};

} // namespace zb
