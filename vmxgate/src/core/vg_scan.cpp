// ============================================================================
//  vmxgate — core/vg_scan.cpp
//  Desen tarama:
//    VgScanVirt : bir konuk sürecinin kullanıcı VA uzayını sayfa tabloları
//                 üzerinden gezip deseni arar (boş VA boşluklarını atlar)
//    VgScanPhys : konuk fiziksel RAM'inde doğrudan arar
// ============================================================================
#include "vg_internal.hpp"
#include <string.h>

// basit memmem (MSVC/mingw taşınabilirliği için)
static const uint8_t* findBytes(const uint8_t* hay, size_t hayLen,
                                const uint8_t* needle, size_t needleLen)
{
    if (needleLen == 0 || hayLen < needleLen) return NULL;
    for (size_t i = 0; i + needleLen <= hayLen; i++)
        if (hay[i] == needle[0] && memcmp(hay + i, needle, needleLen) == 0)
            return hay + i;
    return NULL;
}

// ---------------------------------------------------------------------------
// Sanal uzay taraması — VgWalkUserPages ile gezilen her yaprak sayfada ara
// ---------------------------------------------------------------------------
struct ScanCtx {
    const uint8_t* pattern;
    uint32_t  patternLen;
    uint64_t* results;
    uint32_t  maxResults;
    uint32_t  found;
    uint64_t  bytesScanned;
    uint8_t*  buf;                 // 256 KB geçici tampon
};

static bool scanPageCb(uint64_t /*dtb*/, uint64_t va, uint64_t gpa, uint64_t size, void* user)
{
    ScanCtx* c = (ScanCtx*)user;
    const uint32_t CHUNK = 256 * 1024;

    // 1 GB / 2 MB yapraklar parça parça okunur
    for (uint64_t off = 0; off < size; off += CHUNK) {
        uint64_t n = size - off < CHUNK ? size - off : CHUNK;
        if (VgReadPhys(gpa + off, c->buf, (uint32_t)n) != VG_OK) continue;
        c->bytesScanned += n;

        const uint8_t* p = c->buf;
        while ((size_t)(p - c->buf) + c->patternLen <= (size_t)n) {
            const uint8_t* hit = findBytes(p, (size_t)(c->buf + n - p),
                                           c->pattern, c->patternLen);
            if (!hit) break;
            if (c->found < c->maxResults)
                c->results[c->found] = va + off + (uint64_t)(hit - c->buf);
            c->found++;
            p = hit + 1;
            if (c->found >= c->maxResults) {
                VGDBG("SCAN", "Sonuc sinirina ulasildi (%u)", c->maxResults);
                return false;                       // yürüyüşü durdur
            }
        }
        if ((c->bytesScanned & 0xFFFFFFFFFF000000ull) != ((c->bytesScanned - n) & 0xFFFFFFFFFF000000ull))
            VGDBG("SCAN", "  ilerleme: %llu MB tarandi, %u eslesme",
                  (unsigned long long)(c->bytesScanned >> 20), c->found);
    }
    return true;
}

int VgScanVirt(uint64_t dtb, const void* pattern, uint32_t patternLen,
               uint32_t maxResults, uint64_t* results, uint32_t* found)
{
    *found = 0;
    if (!pattern || patternLen == 0 || !results || maxResults == 0)
        return g_vg.lastError = VG_ERR_INVALID_PARAM;

    ScanCtx c;
    ZeroMemory(&c, sizeof(c));
    c.pattern = (const uint8_t*)pattern;
    c.patternLen = patternLen;
    c.results = results;
    c.maxResults = maxResults;
    c.buf = (uint8_t*)HeapAlloc(GetProcessHeap(), 0, 256 * 1024);
    if (!c.buf) return g_vg.lastError = VG_ERR_INTERNAL;

    VGINF("SCAN", "Surec VA uzayi taraniyor (DTB=0x%llX, desen=%u bayt)...", dtb, patternLen);
    VgWalkUserPages(dtb, scanPageCb, &c);

    HeapFree(GetProcessHeap(), 0, c.buf);
    *found = c.found;
    VGINF("SCAN", "Tarama bitti: %llu MB, %u eslesme", (unsigned long long)(c.bytesScanned >> 20), c.found);
    return VG_OK;
}

// ---------------------------------------------------------------------------
// Fiziksel RAM taraması
// ---------------------------------------------------------------------------
int VgScanPhys(const void* pattern, uint32_t patternLen,
               uint32_t maxResults, uint64_t* results, uint32_t* found)
{
    *found = 0;
    if (!pattern || patternLen == 0 || !results || maxResults == 0)
        return g_vg.lastError = VG_ERR_INVALID_PARAM;

    const uint32_t CHUNK = 1u << 20;               // 1 MB
    uint8_t* buf = (uint8_t*)HeapAlloc(GetProcessHeap(), 0, CHUNK + 16);
    if (!buf) return g_vg.lastError = VG_ERR_INTERNAL;

    VGINF("SCAN", "Konuk fiziksel RAM'i taraniyor (desen=%u bayt)...", patternLen);
    uint32_t hits = 0;
    uint64_t total = 0;

    for (uint32_t r = 0; r < g_vg.rangeCount; r++) {
        const VgGpaRange& rg = g_vg.ranges[r];
        uint64_t size = rg.gpaEnd - rg.gpaStart;
        for (uint64_t off = 0; off < size; off += CHUNK) {
            uint64_t n = size - off < CHUNK ? size - off : CHUNK;
            if (VgReadPhys(rg.gpaStart + off, buf, (uint32_t)n) != VG_OK) continue;
            total += n;

            const uint8_t* p = buf;
            while ((size_t)(p - buf) + patternLen <= (size_t)n && hits < maxResults) {
                const uint8_t* hit = findBytes(p, (size_t)(buf + n - p),
                                               (const uint8_t*)pattern, patternLen);
                if (!hit) break;
                results[hits++] = rg.gpaStart + off + (uint64_t)(hit - buf);
                p = hit + 1;
            }
            if (hits >= maxResults) break;
        }
        if (hits >= maxResults) break;
    }

    HeapFree(GetProcessHeap(), 0, buf);
    *found = hits;
    VGINF("SCAN", "Fiziksel tarama bitti: %llu MB, %u eslesme", (unsigned long long)(total >> 20), hits);
    return VG_OK;
}

// ---------------------------------------------------------------------------
// v1.5 — maskeli desen arama: mask[i]==0 ise o bayt joker (??).
// (transition/standby sayfalar walker sayesinde dahil)
// ---------------------------------------------------------------------------
struct MaskScanCtx {
    const uint8_t* pat;
    const uint8_t* mask;
    uint32_t  patLen;
    uint64_t* results;
    uint32_t  maxResults;
    uint32_t  found;
    uint64_t  bytesScanned;
    uint8_t*  buf;
};

static bool maskMatch(const uint8_t* hay, const uint8_t* pat, const uint8_t* mask, uint32_t len)
{
    for (uint32_t i = 0; i < len; i++)
        if (mask[i] && hay[i] != pat[i]) return false;
    return true;
}

static bool maskScanPageCb(uint64_t /*dtb*/, uint64_t va, uint64_t gpa, uint64_t size, void* user)
{
    MaskScanCtx* c = (MaskScanCtx*)user;
    const uint32_t CHUNK = 256 * 1024;
    for (uint64_t off = 0; off < size; off += CHUNK) {
        uint64_t n = size - off < CHUNK ? size - off : CHUNK;
        if (VgReadPhys(gpa + off, c->buf, (uint32_t)n) != VG_OK) continue;
        c->bytesScanned += n;
        for (uint64_t i = 0; i + c->patLen <= n; i++) {
            if (!maskMatch(c->buf + i, c->pat, c->mask, c->patLen)) continue;
            if (c->found < c->maxResults)
                c->results[c->found] = va + off + i;
            c->found++;
            if (c->found >= c->maxResults) return false;
        }
    }
    return true;
}

int VgSearchVirtEx(uint64_t dtb, const uint8_t* pat, const uint8_t* mask,
                   uint32_t patLen, uint32_t maxResults, uint64_t* results,
                   uint32_t* found, uint32_t includeTransition)
{
    (void)includeTransition;   // v1.5 walker zaten transition sayfalari gezer
    *found = 0;
    if (!pat || !mask || patLen == 0 || !results || maxResults == 0)
        return g_vg.lastError = VG_ERR_INVALID_PARAM;

    MaskScanCtx c;
    ZeroMemory(&c, sizeof(c));
    c.pat = pat; c.mask = mask; c.patLen = patLen;
    c.results = results; c.maxResults = maxResults;
    c.buf = (uint8_t*)HeapAlloc(GetProcessHeap(), 0, 256 * 1024);
    if (!c.buf) return g_vg.lastError = VG_ERR_INTERNAL;

    uint32_t wild = 0;
    for (uint32_t i = 0; i < patLen; i++) wild += mask[i] ? 0 : 1;
    VGINF("SCAN", "Maskeli desen araniyor (DTB=0x%llX, %u bayt, joker=%u)...",
          dtb, patLen, wild);

    VgWalkUserPages(dtb, maskScanPageCb, &c);

    HeapFree(GetProcessHeap(), 0, c.buf);
    *found = c.found;
    VGINF("SCAN", "Arama bitti: %llu MB, %u eslesme",
          (unsigned long long)(c.bytesScanned >> 20), c.found);
    return VG_OK;
}
