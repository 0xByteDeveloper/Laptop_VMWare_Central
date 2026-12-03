// ============================================================================
// zb_crypto.cpp — AES-256-GCM impl: Windows CNG / Linux OpenSSL
// ============================================================================
#include "zb_crypto.h"
#include <mutex>

#ifdef _WIN32
// ------------------------------------------------------------------ CNG ---
#pragma comment(lib, "bcrypt.lib")  // (MSVC bilgi amaçlı; mingw -lbcrypt ile)
#include <bcrypt.h>
#ifndef BCRYPT_SUCCESS
#define BCRYPT_SUCCESS(s) (((NTSTATUS)(s)) >= 0)
#endif

namespace zb {

bool Crypto::setKeyHex(const std::string& hex64) {
    std::string raw;
    if (hex64.size() != 64 || !hex_decode(hex64, raw) || raw.size() != 32) return false;
    memcpy(key_, raw.data(), 32);
    hasKey_ = true;
    return true;
}
bool Crypto::setKey(const uint8_t* k) { memcpy(key_, k, 32); hasKey_ = true; return true; }
void Crypto::randNonce12(uint8_t* n12) {
    NTSTATUS st = BCryptGenRandom(nullptr, (PUCHAR)n12, 12, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    if (!BCRYPT_SUCCESS(st)) rand_bytes(n12, 12); // fallback
}

bool Crypto::seal(const std::string& pt, const std::string& aad, std::string& out) {
    if (!hasKey_) return false;
    uint8_t nonce[12]; randNonce12(nonce);

    // CNG: AES sağlayıcısı + GCM zincir modu AÇIKÇA kurulmalı
    BCRYPT_ALG_HANDLE alg = nullptr;
    NTSTATUS st = BCryptOpenAlgorithmProvider(&alg, BCRYPT_AES_ALGORITHM, nullptr, 0);
    if (!BCRYPT_SUCCESS(st)) return false;
    st = BCryptSetProperty(alg, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
                           sizeof(BCRYPT_CHAIN_MODE_GCM), 0);
    if (!BCRYPT_SUCCESS(st)) { BCryptCloseAlgorithmProvider(alg, 0); return false; }

    BCRYPT_KEY_HANDLE h = nullptr;
    st = BCryptGenerateSymmetricKey(alg, &h, nullptr, 0, (PUCHAR)key_, 32, 0);
    if (!BCRYPT_SUCCESS(st)) { BCryptCloseAlgorithmProvider(alg, 0); return false; }

    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
    BCRYPT_INIT_AUTH_MODE_INFO(info);
    info.pbNonce = (PUCHAR)nonce; info.cbNonce = 12;
    info.pbAuthData = (PUCHAR)aad.data(); info.cbAuthData = (ULONG)aad.size();
    uint8_t tag[16];
    info.pbTag = tag; info.cbTag = 16;

    ULONG ctLen = 0;
    std::string ct(pt.size(), '\0');
    NTSTATUS enc = BCryptEncrypt(h, pt.empty() ? nullptr : (PUCHAR)pt.data(),
                                 (ULONG)pt.size(), &info, nullptr, 0,
                                 pt.empty() ? nullptr : (PUCHAR)&ct[0], (ULONG)ct.size(), &ctLen, 0);
    BCryptDestroyKey(h);
    BCryptCloseAlgorithmProvider(alg, 0);
    if (!BCRYPT_SUCCESS(enc)) return false;

    out.clear();
    out.append((const char*)nonce, 12);
    out.append(ct.data(), ctLen);
    out.append((const char*)tag, 16);
    return true;
}

bool Crypto::open(const std::string& blob, const std::string& aad, std::string& out) {
    if (!hasKey_ || blob.size() < 12 + 16) return false;
    const uint8_t* nonce = (const uint8_t*)blob.data();
    const uint8_t* tag   = (const uint8_t*)blob.data() + blob.size() - 16;
    size_t ctLen = blob.size() - 12 - 16;
    const uint8_t* ct = (const uint8_t*)blob.data() + 12;

    BCRYPT_ALG_HANDLE alg = nullptr;
    NTSTATUS st = BCryptOpenAlgorithmProvider(&alg, BCRYPT_AES_ALGORITHM, nullptr, 0);
    if (!BCRYPT_SUCCESS(st)) return false;
    st = BCryptSetProperty(alg, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
                           sizeof(BCRYPT_CHAIN_MODE_GCM), 0);
    if (!BCRYPT_SUCCESS(st)) { BCryptCloseAlgorithmProvider(alg, 0); return false; }

    BCRYPT_KEY_HANDLE h = nullptr;
    st = BCryptGenerateSymmetricKey(alg, &h, nullptr, 0, (PUCHAR)key_, 32, 0);
    if (!BCRYPT_SUCCESS(st)) { BCryptCloseAlgorithmProvider(alg, 0); return false; }

    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
    BCRYPT_INIT_AUTH_MODE_INFO(info);
    info.pbNonce = (PUCHAR)nonce; info.cbNonce = 12;
    info.pbAuthData = (PUCHAR)aad.data(); info.cbAuthData = (ULONG)aad.size();
    info.pbTag = (PUCHAR)tag; info.cbTag = 16;

    ULONG ptLen = 0;
    std::string pt(ctLen, '\0');
    NTSTATUS dec = BCryptDecrypt(h, ctLen ? (PUCHAR)ct : nullptr, (ULONG)ctLen, &info, nullptr, 0,
                                 ctLen ? (PUCHAR)&pt[0] : nullptr, (ULONG)pt.size(), &ptLen, 0);
    BCryptDestroyKey(h);
    BCryptCloseAlgorithmProvider(alg, 0);
    if (!BCRYPT_SUCCESS(dec)) return false; // auth fail or corrupt

    out.assign(pt.data(), ptLen);
    return true;
}

bool Crypto::sha256(const std::string& data, std::string& digest32) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0)))
        return false;
    BCRYPT_HASH_HANDLE h = nullptr;
    if (!BCRYPT_SUCCESS(BCryptCreateHash(alg, &h, nullptr, 0, nullptr, 0, 0))) {
        BCryptCloseAlgorithmProvider(alg, 0); return false;
    }
    digest32.resize(32);
    BOOL ok = BCRYPT_SUCCESS(BCryptHashData(h, (PUCHAR)data.data(), (ULONG)data.size(), 0)) &&
              BCRYPT_SUCCESS(BCryptFinishHash(h, (PUCHAR)&digest32[0], 32, 0));
    BCryptDestroyHash(h);
    BCryptCloseAlgorithmProvider(alg, 0);
    return ok;
}

} // namespace zb

#else
// -------------------------------------------------------------- OpenSSL ---
#include <openssl/evp.h>

namespace zb {

static std::mutex g_ssl_mtx; // EVP context reuse isn't thread-safe

bool Crypto::setKeyHex(const std::string& hex64) {
    std::string raw;
    if (hex64.size() != 64 || !hex_decode(hex64, raw) || raw.size() != 32) return false;
    memcpy(key_, raw.data(), 32);
    hasKey_ = true;
    return true;
}
bool Crypto::setKey(const uint8_t* k) { memcpy(key_, k, 32); hasKey_ = true; return true; }
void Crypto::randNonce12(uint8_t* n12) { rand_bytes(n12, 12); }

bool Crypto::gcm(bool encrypt, const uint8_t* key, const uint8_t* iv,
                 const uint8_t* in, size_t inLen,
                 const uint8_t* aad, size_t aadLen,
                 uint8_t* out, uint8_t* tag) {
    std::lock_guard<std::mutex> lk(g_ssl_mtx);
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return false;
    bool ok = false;
    do {
        const EVP_CIPHER* c = EVP_aes_256_gcm();
        if (EVP_CipherInit_ex(ctx, c, nullptr, nullptr, nullptr, encrypt ? 1 : 0) != 1) break;
        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) != 1) break;
        if (EVP_CipherInit_ex(ctx, nullptr, nullptr, key, iv, -1) != 1) break;
        // decrypt: tag ÖNCE set edilir (Final'den önce)
        if (!encrypt && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, tag) != 1) break;
        int len = 0;
        if (aadLen && EVP_CipherUpdate(ctx, nullptr, &len, aad, (int)aadLen) != 1) break;
        if (inLen) {
            if (EVP_CipherUpdate(ctx, out, &len, in, (int)inLen) != 1) break;
        }
        int flen = 0;
        if (EVP_CipherFinal_ex(ctx, out ? out + inLen : nullptr, &flen) != 1) break; // gcm: flen=0; auth burada
        if (encrypt && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag) != 1) break;
        ok = true;
    } while (false);
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

bool Crypto::seal(const std::string& pt, const std::string& aad, std::string& out) {
    if (!hasKey_) return false;
    uint8_t nonce[12]; randNonce12(nonce);
    std::string ct(pt.size(), '\0');
    uint8_t tag[16];
    if (!gcm(true, key_, nonce,
             (const uint8_t*)pt.data(), pt.size(),
             (const uint8_t*)aad.data(), aad.size(),
             (uint8_t*)&ct[0], tag)) return false;
    out.clear();
    out.append((const char*)nonce, 12);
    out.append(ct);
    out.append((const char*)tag, 16);
    return true;
}

bool Crypto::open(const std::string& blob, const std::string& aad, std::string& out) {
    if (!hasKey_ || blob.size() < 12 + 16) return false;
    const uint8_t* nonce = (const uint8_t*)blob.data();
    const uint8_t* tag   = (const uint8_t*)blob.data() + blob.size() - 16;
    size_t ctLen = blob.size() - 12 - 16;
    const uint8_t* ct = (const uint8_t*)blob.data() + 12;
    std::string pt(ctLen, '\0');
    if (!gcm(false, key_, nonce, ct, ctLen,
             (const uint8_t*)aad.data(), aad.size(),
             ctLen ? (uint8_t*)&pt[0] : nullptr, (uint8_t*)tag)) return false;
    out = pt;
    return true;
}

bool Crypto::sha256(const std::string& data, std::string& digest32) {
    digest32.resize(32);
    unsigned int len = 32;
    return EVP_Digest(data.data(), data.size(), (unsigned char*)&digest32[0], &len, EVP_sha256(), nullptr) == 1
           && len == 32;
}

} // namespace zb
#endif
