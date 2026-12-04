// ============================================================================
// zb_net.h — TCP soket soyutlaması (Winsock2 / POSIX) + MQTT 3.1.1 istemcisi
// Blok başlıkları Türkçe, satır içi yorumlar İngilizce.
//
// Sıfır harici bağımlılık: ham TCP üzerinde elle kodlanmış MQTT paketleri.
// QoS1 (PUBACK) destekli; keepalive otomatik PINGREQ.
// ============================================================================
#pragma once
#include "zb_common.h"
#include <functional>
#include <mutex>
#include <map>

namespace zb {

// ------------------------------------------------------------- TcpConn ----
class TcpConn {
public:
    TcpConn() = default;
    ~TcpConn() { close(); }

    bool connectHost(const std::string& host, uint16_t port, int timeoutMs);
    void close();
    bool isOpen() const { return fd_ != INVALID_; }

    // blocking send (all bytes)
    bool sendAll(const void* data, size_t len);
    // recv up to bufCap bytes; returns count (0 = conn closed), -1 = timeout/no data
    int  recvSome(void* buf, size_t bufCap, int timeoutMs);
    bool waitReadable(int timeoutMs);

private:
#ifdef _WIN32
    typedef unsigned long long Fd; static const Fd INVALID_ = (Fd)(~0);
    static bool wsaInit();
#else
    typedef int Fd; static const Fd INVALID_ = -1;
#endif
    Fd fd_ = INVALID_;
};

// ----------------------------------------------------------- MqttClient ---
struct MqttMessage {
    std::string topic;
    std::string payload;
    int qos = 0;
};

class MqttClient {
public:
    // onMessage: gelen PUBLISH'ler poll() içinde çağrılır
    // onLog: opsiyonel bağlantı olay logu
    std::function<void(const MqttMessage&)> onMessage;
    std::function<void(const std::string&)> onLog;

    MqttClient(const std::string& host, uint16_t port);
    ~MqttClient() { disconnect(); }

    // willTopic boş değilse LWT set edilir (retained önerilir)
    bool connect(const std::string& clientId,
                 const std::string& willTopic = "", const std::string& willPayload = "",
                 int keepaliveSec = 30);
    void disconnect();
    bool isConnected() const { return sock_.isOpen(); }

    bool subscribe(const std::string& topicFilter, int qos = 1);

    // QoS1 publish — PUBACK bekler (timeoutMs). Büyük payload destekli.
    bool publish(const std::string& topic, const std::string& payload,
                 int qos = 1, bool retain = false, int timeoutMs = 15000);

    // event loop: timeoutMs kadar bekler, gelen mesajları onMessage'a verir,
    // keepalive PINGREQ atar, bağlantı koptuysa false döner.
    bool poll(int timeoutMs);

    // yardımcılar
    static std::string lastErr();

private:
    std::string host_; uint16_t port_;
    TcpConn sock_;
    int  keepalive_ = 30;
    uint64_t lastSend_ = 0, lastRecv_ = 0;
    uint16_t nextPid_ = 1;

    // thread güvenliği: publish (worker) + poll (ana döngü) aynı socket'i
    // paylaşır → tüm I/O bu mutex altında; PUBACK'ler paylaşımlı haritada
    std::mutex ioMtx_;
    std::map<uint16_t, bool> pendingAcks_;   // pid -> acked

    bool sendPacket(const std::string& buf);
    bool readPacket(std::string& hdrAndBody, int timeoutMs);
    bool sendPing();
    void handlePublish(const std::string& rawPacket);
    uint16_t nextPid() { uint16_t p = nextPid_++; if (nextPid_ == 0) nextPid_ = 1; return p; }

    // paket kodlayıcılar
    static std::string encRemainLen(size_t n);
    static std::string encStr(const std::string& s);
};

} // namespace zb
