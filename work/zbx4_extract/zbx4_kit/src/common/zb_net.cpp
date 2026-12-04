// ============================================================================
// zb_net.cpp — TCP + MQTT 3.1.1 istemci implementasyonu
// ============================================================================
#include "zb_net.h"
#include <mutex>
#include <map>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/ioctl.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#endif

namespace zb {

#ifdef _WIN32
// ---------------------------------------------------------- Winsock init ---
static std::mutex g_wsa_mtx;
static bool g_wsa_ok = false;
bool TcpConn::wsaInit() {
    std::lock_guard<std::mutex> lk(g_wsa_mtx);
    if (g_wsa_ok) return true;
    WSADATA d;
    g_wsa_ok = WSAStartup(MAKEWORD(2, 2), &d) == 0;
    return g_wsa_ok;
}
std::string MqttClient::lastErr() {
    char b[64]; snprintf(b, sizeof b, "WSA %d", WSAGetLastError()); return b;
}
#else
std::string MqttClient::lastErr() { return std::string(strerror(errno)); }
#endif

static int payloadQos(char h) { return ((uint8_t)h >> 1) & 3; }

// ---------------------------------------------------------------- TcpConn --
bool TcpConn::connectHost(const std::string& host, uint16_t port, int timeoutMs) {
    close();
#ifdef _WIN32
    if (!wsaInit()) return false;
#endif
    struct addrinfo hints; memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC;      // IPv4/IPv6
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo* res = nullptr;
    char portStr[16]; snprintf(portStr, sizeof portStr, "%u", (unsigned)port);
    if (getaddrinfo(host.c_str(), portStr, &hints, &res) != 0 || !res) return false;

    for (struct addrinfo* ai = res; ai; ai = ai->ai_next) {
#ifdef _WIN32
        SOCKET s = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (s == INVALID_SOCKET) continue;
        u_long nb = 1; ioctlsocket(s, FIONBIO, &nb);            // non-blocking connect
        int r = connect(s, ai->ai_addr, (int)ai->ai_addrlen);
        if (r == SOCKET_ERROR) {
            if (WSAGetLastError() != WSAEWOULDBLOCK) { closesocket(s); continue; }
            fd_set w; FD_ZERO(&w); FD_SET(s, &w);
            struct timeval tv { (long)(timeoutMs / 1000), (long)((timeoutMs % 1000) * 1000) };
            r = select(0, nullptr, &w, nullptr, &tv);
            if (r <= 0) { closesocket(s); continue; }
        }
        u_long bl = 0; ioctlsocket(s, FIONBIO, &bl);            // blocking again
        int nodelay = 1;
        setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (const char*)&nodelay, sizeof nodelay);
        fd_ = (Fd)s;
        freeaddrinfo(res);
        return true;
#else
        int s = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (s < 0) continue;
        int fl = fcntl(s, F_GETFL, 0);
        fcntl(s, F_SETFL, fl | O_NONBLOCK);
        int r = connect(s, ai->ai_addr, ai->ai_addrlen);
        if (r < 0 && errno != EINPROGRESS) { ::close(s); continue; }
        if (r < 0) {
            fd_set w; FD_ZERO(&w); FD_SET(s, &w);
            struct timeval tv { timeoutMs / 1000, (timeoutMs % 1000) * 1000 };
            r = select(s + 1, nullptr, &w, nullptr, &tv);
            if (r <= 0) { ::close(s); continue; }
            int soerr = 0; socklen_t slen = sizeof soerr;
            getsockopt(s, SOL_SOCKET, SO_ERROR, &soerr, &slen);
            if (soerr != 0) { ::close(s); continue; }
        }
        fcntl(s, F_SETFL, fl);                                   // blocking again
        int nodelay = 1;
        setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof nodelay);
        fd_ = s;
        freeaddrinfo(res);
        return true;
#endif
    }
    freeaddrinfo(res);
    return false;
}

void TcpConn::close() {
    if (fd_ == INVALID_) return;
#ifdef _WIN32
    closesocket((SOCKET)fd_);
#else
    ::close(fd_);
#endif
    fd_ = INVALID_;
}

bool TcpConn::sendAll(const void* data, size_t len) {
    if (fd_ == INVALID_) return false;
    const char* p = (const char*)data;
    size_t left = len;
    while (left > 0) {
#ifdef _WIN32
        int n = send((SOCKET)fd_, p, (int)left, 0);
        if (n == SOCKET_ERROR || n <= 0) {
            if (WSAGetLastError() == WSAEWOULDBLOCK) { waitReadable(50); continue; }
            return false;
        }
#else
        ssize_t n = ::send(fd_, p, left, MSG_NOSIGNAL);
        if (n <= 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) { waitReadable(50); continue; }
            return false;
        }
#endif
        p += n; left -= (size_t)n;
    }
    return true;
}

bool TcpConn::waitReadable(int timeoutMs) {
    if (fd_ == INVALID_) return false;
    fd_set r; FD_ZERO(&r);
#ifdef _WIN32
    FD_SET((SOCKET)fd_, &r);
    struct timeval tv { (long)(timeoutMs / 1000), (long)((timeoutMs % 1000) * 1000) };
    return select(0, &r, nullptr, nullptr, &tv) > 0;
#else
    FD_SET(fd_, &r);
    struct timeval tv { timeoutMs / 1000, (timeoutMs % 1000) * 1000 };
    return select(fd_ + 1, &r, nullptr, nullptr, &tv) > 0;
#endif
}

int TcpConn::recvSome(void* buf, size_t bufCap, int timeoutMs) {
    if (fd_ == INVALID_) return -1;
    if (!waitReadable(timeoutMs)) return -1;
#ifdef _WIN32
    int n = recv((SOCKET)fd_, (char*)buf, (int)bufCap, 0);
    if (n == SOCKET_ERROR) { int e = WSAGetLastError(); return (e == WSAEWOULDBLOCK) ? -1 : 0; }
    return n; // 0 = closed
#else
    ssize_t n = ::recv(fd_, buf, bufCap, 0);
    if (n < 0) return (errno == EAGAIN || errno == EWOULDBLOCK) ? -1 : 0;
    return (int)n;
#endif
}

// ------------------------------------------------------------- MQTT kodlama
std::string MqttClient::encRemainLen(size_t n) {
    std::string o;
    do {
        uint8_t b = n % 128; n /= 128;
        if (n > 0) b |= 0x80;
        o += (char)b;
    } while (n > 0);
    return o;
}
std::string MqttClient::encStr(const std::string& s) {
    std::string o;
    o += (char)((s.size() >> 8) & 0xFF); o += (char)(s.size() & 0xFF);
    o += s;
    return o;
}

MqttClient::MqttClient(const std::string& host, uint16_t port) : host_(host), port_(port) {}

bool MqttClient::sendPacket(const std::string& buf) {
    if (!sock_.sendAll(buf.data(), buf.size())) return false;
    lastSend_ = now_ms();
    return true;
}

bool MqttClient::sendPing() { return sendPacket(std::string("\xC0\x00", 2)); }

// PUBLISH paketini ayrıştır: PUBACK yolla (QoS1) + onMessage çağır
void MqttClient::handlePublish(const std::string& buf) {
    if (buf.size() < 2) return;
    size_t rl = 0, mul = 1, i = 1; uint8_t b;
    do {
        if (i >= buf.size()) return;
        b = (uint8_t)buf[i]; rl += (b & 127) * mul; mul *= 128; i++;
    } while (b & 0x80);
    if (buf.size() < i + 2) return;
    size_t tl = ((uint8_t)buf[i] << 8) | (uint8_t)buf[i + 1];
    if (buf.size() < i + 2 + tl) return;
    std::string topic = buf.substr(i + 2, tl);
    size_t pos = i + 2 + tl;
    int qos = payloadQos(buf[0]);
    if (qos > 0) {
        if (buf.size() < pos + 2) return;
        uint16_t pid = ((uint8_t)buf[pos] << 8) | (uint8_t)buf[pos + 1];
        pos += 2;
        std::string ack;
        ack += (char)0x40; ack += (char)0x02;                 // PUBACK, remaining len 2
        ack += (char)((pid >> 8) & 0xFF); ack += (char)(pid & 0xFF);
        sendPacket(ack);
    }
    if (onMessage && buf.size() > pos) {
        MqttMessage m;
        m.topic = topic;
        m.payload = buf.substr(pos);
        m.qos = qos;
        onMessage(m);
    }
}

bool MqttClient::connect(const std::string& clientId,
                         const std::string& willTopic, const std::string& willPayload,
                         int keepaliveSec) {
    disconnect();
    if (onLog) onLog("baglaniyor: " + host_ + ":" + std::to_string(port_));
    if (!sock_.connectHost(host_, port_, 6000)) {
        if (onLog) onLog("TCP baglanti hatasi");
        return false;
    }
    keepalive_ = keepaliveSec;

    uint8_t flags = 0x02;                          // clean session
    if (!willTopic.empty()) flags |= 0x04 | 0x08 | 0x20; // will flag + will QoS1 + will retain

    std::string vh = encStr("MQTT");
    vh += (char)4;                                 // protocol level 4 (3.1.1)
    vh += (char)flags;
    vh += (char)((keepaliveSec >> 8) & 0xFF); vh += (char)(keepaliveSec & 0xFF);
    std::string payload = encStr(clientId);
    if (!willTopic.empty()) { payload += encStr(willTopic); payload += encStr(willPayload); }

    std::string pkt = std::string(1, (char)0x10) + encRemainLen(vh.size() + payload.size()) + vh + payload;
    if (!sendPacket(pkt)) return false;

    std::string buf;
    if (!readPacket(buf, 4000)) { if (onLog) onLog("CONNACK yok"); return false; }
    if (buf.size() < 4 || (uint8_t)buf[0] != 0x20) { if (onLog) onLog("CONNACK bozuk"); return false; }
    if ((uint8_t)buf[3] != 0) {
        if (onLog) onLog("CONNACK red, kod=" + std::to_string((uint8_t)buf[3]));
        return false;
    }
    lastRecv_ = now_ms();
    if (onLog) onLog("broker baglantisi OK");
    return true;
}

void MqttClient::disconnect() {
    if (sock_.isOpen()) sendPacket(std::string("\xE0\x00", 2));
    sock_.close();
}

bool MqttClient::subscribe(const std::string& topicFilter, int qos) {
    std::lock_guard<std::mutex> io(ioMtx_);
    uint16_t pid = nextPid();
    std::string body;
    body += (char)((pid >> 8) & 0xFF); body += (char)(pid & 0xFF);
    body += encStr(topicFilter);
    body += (char)qos;
    std::string pkt = std::string(1, (char)0x82) + encRemainLen(body.size()) + body;
    if (!sendPacket(pkt)) return false;

    std::string buf;
    if (!readPacket(buf, 10000)) return false;
    if (buf.size() >= 5 && (uint8_t)buf[0] == 0x90) {
        lastRecv_ = now_ms();
        return (uint8_t)buf.back() != 0x80;
    }
    return false;
}

bool MqttClient::publish(const std::string& topic, const std::string& payload,
                         int qos, bool retain, int timeoutMs) {
    if (!sock_.isOpen()) return false;

    uint8_t hdr = 0x30 | (uint8_t)((qos & 3) << 1) | (retain ? 1 : 0);
    std::string body = encStr(topic);
    uint16_t pid = 0;
    if (qos > 0) { pid = nextPid(); body += (char)((pid >> 8) & 0xFF); body += (char)(pid & 0xFF); }
    body += payload;
    std::string pkt = std::string(1, (char)hdr) + encRemainLen(body.size()) + body;

    {   // kritik bölüm: SADECE gönderim (kısa)
        std::lock_guard<std::mutex> io(ioMtx_);
        if (qos > 0) pendingAcks_[pid] = false;
        if (!sendPacket(pkt)) {
            if (qos > 0) pendingAcks_.erase(pid);
            return false;
        }
    }
    if (qos == 0) return true;

    // PUBACK bekle — kilit YOK (poll da aynı haritaya işaret eder)
    uint64_t t0 = now_ms();
    while (now_ms() - t0 < (uint64_t)timeoutMs) {
        {
            std::lock_guard<std::mutex> io(ioMtx_);
            auto it = pendingAcks_.find(pid);
            if (it != pendingAcks_.end() && it->second) {
                pendingAcks_.erase(it);
                return true;
            }
            if (it == pendingAcks_.end() && now_ms() - t0 > 1000) {
                // başka okuyucu ack'i görüp sildi olabilir
                return true;
            }
        }
        if (!sock_.waitReadable(150)) continue;    // bekleme KİLİTSİZ
        {
            std::lock_guard<std::mutex> io(ioMtx_);
            std::string buf;
            if (readPacket(buf, 200)) {
                if (buf.empty()) continue;
                uint8_t type = (uint8_t)buf[0] >> 4;
                if (type == 4) { // PUBACK
                    if (buf.size() >= 4) {
                        uint16_t rpid = ((uint8_t)buf[2] << 8) | (uint8_t)buf[3];
                        auto it = pendingAcks_.find(rpid);
                        if (it != pendingAcks_.end()) it->second = true;
                        if (rpid == pid) { pendingAcks_.erase(pid); return true; }
                    }
                } else if (type == 3) {
                    handlePublish(buf);
                }
            }
        }
        {
            std::lock_guard<std::mutex> io(ioMtx_);
            auto it = pendingAcks_.find(pid);
            if (it != pendingAcks_.end() && it->second) {
                pendingAcks_.erase(it);
                return true;
            }
        }
    }
    return false;
}

bool MqttClient::readPacket(std::string& out, int timeoutMs) {
    out.clear();
    uint64_t t0 = now_ms();

    while (out.empty()) {                       // fixed header byte
        char c;
        int n = sock_.recvSome(&c, 1, 200);
        if (n == 0) return false;               // closed
        if (n < 0) { if (now_ms() - t0 > (uint64_t)timeoutMs) return false; continue; }
        out += c;
    }
    size_t rl = 0, mul = 1;                     // varint remaining length
    while (true) {
        char c; int n = sock_.recvSome(&c, 1, 200);
        if (n == 0) return false;
        if (n < 0) { if (now_ms() - t0 > (uint64_t)timeoutMs) return false; continue; }
        out += c;
        rl += ((uint8_t)c & 127) * mul;
        mul *= 128;
        if (!((uint8_t)c & 0x80)) break;
        if (mul > 128ull * 128 * 128 * 128) return false;
    }
    std::string body(rl, '\0');                 // body
    size_t got = 0;
    while (got < rl) {
        int n = sock_.recvSome(&body[got], rl - got, 500);
        if (n == 0) return false;
        if (n < 0) { if (now_ms() - t0 > (uint64_t)timeoutMs + 500) return false; continue; }
        got += (size_t)n;
    }
    out += body;
    lastRecv_ = now_ms();
    return true;
}

bool MqttClient::poll(int timeoutMs) {
    if (!sock_.isOpen()) return false;

    uint64_t t0 = now_ms();
    while (true) {
        int64_t left = (int64_t)timeoutMs - (int64_t)(now_ms() - t0);
        if (left <= 0) break;

        {   // keepalive — kısa kilit
            std::lock_guard<std::mutex> io(ioMtx_);
            if (now_ms() - lastSend_ > (uint64_t)(keepalive_ * 500)) {
                if (!sendPing()) return false;
            }
        }

        // bekleme KİLİTSİZ (publish açlık yaratmasın)
        if (!sock_.waitReadable(left > 100 ? 100 : (int)left)) {
            if (!sock_.isOpen()) return false;
            continue;
        }

        {   // veri hazır — kilitle, tek paket oku
            std::lock_guard<std::mutex> io(ioMtx_);
            std::string buf;
            if (!readPacket(buf, 500)) {
                if (!sock_.isOpen()) return false;
                continue;
            }
            if (buf.empty()) continue;
            uint8_t type = (uint8_t)buf[0] >> 4;
            if (type == 3) {
                handlePublish(buf);
            } else if (type == 4) { // PUBACK — bir publish bekliyor olabilir
                if (buf.size() >= 4) {
                    uint16_t rpid = ((uint8_t)buf[2] << 8) | (uint8_t)buf[3];
                    auto it = pendingAcks_.find(rpid);
                    if (it != pendingAcks_.end()) it->second = true;
                }
            }
            // PINGRESP(13) vs. sessizce geçilir
            break;                                  // poll başına bir paket
        }
    }
    return sock_.isOpen();
}

} // namespace zb
