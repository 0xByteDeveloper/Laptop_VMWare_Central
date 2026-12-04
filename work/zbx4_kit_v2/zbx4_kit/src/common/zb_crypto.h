// ============================================================================
// zb_crypto.h — AES-256-GCM (AEAD) — Windows: CNG (bcrypt), Linux: OpenSSL
// Blok başlıkları Türkçe, satır içi yorumlar İngilizce.
//
// Güvenlik notu: kendi kriptomuzü yazmıyoruz; her iki platformda da
// işletim sisteminin sertifikalı kripto kütüphanesi kullanılır.
// Wire format: nonce(12) || ciphertext || tag(16)
// ============================================================================
#pragma once
#include "zb_common.h"

namespace zb {

class Crypto {
public:
    // key: 32 bytes (config dosyasında 64 hex karakter)
    bool setKeyHex(const std::string& hex64);
    bool setKey(const uint8_t* key32);

    // GCM encrypt: plaintext + aad -> nonce||ct||tag  (out başına nonce gömülür)
    bool seal(const std::string& plaintext, const std::string& aad, std::string& out);
    // GCM decrypt: nonce||ct||tag + aad -> plaintext (auth başarısız -> false)
    bool open(const std::string& blob, const std::string& aad, std::string& out);

    // SHA-256 (tek yönlü özet; auth/id amaçlı)
    static bool sha256(const std::string& data, std::string& digest32);

    // Rastgele nonce üret
    static void randNonce12(uint8_t* n12);

private:
    uint8_t key_[32] = {0};
    bool     hasKey_ = false;

#ifdef _WIN32
    // ---- Windows CNG implementation ----
    // BCrypt AES-GCM: BCryptGenerateSymmetricKey + BCryptEncrypt/AES_GCM
#else
    // ---- OpenSSL implementation ----
    bool gcm(bool encrypt, const uint8_t* key, const uint8_t* iv,
             const uint8_t* in, size_t inLen,
             const uint8_t* aad, size_t aadLen,
             uint8_t* out, uint8_t* tag);
#endif
};

} // namespace zb
