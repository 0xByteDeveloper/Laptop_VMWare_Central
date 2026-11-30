
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <cstdlib>
#include <string>
#include <vector>
#include <map>
#include <set>
#include <algorithm>
struct Block {                 // "Proc" etiketinden itibaren 0x800 baytlik pencere
    uint64_t fileOff;          // etiketin dosya icindeki mutlak ofseti
    std::vector<uint8_t> data; // [etiket, etiket+0x800)
};

static bool isKernelPtr(uint64_t v) {           // Win10 x64 cekirdek isaretcisi
    return (v >> 48) == 0xFFFF && (v & 0xFFFF) != 0;
}
static bool isPlausiblePid(uint64_t v) {
    return v <= 0x40000;                        // PID'ler kucuk; 0 = Idle
}
static size_t nameLenAt(const uint8_t* p) {     // gecerli ImageFileName ise uzunluk
    size_t n = 0;
    while (n < 15) {
        uint8_t c = p[n];
        if (c == 0) break;
        if (c < 0x20 || c > 0x7E) return 0;     // yazdirilabilir degil
        n++;
    }
    if (n == 0) return 0;
    if (n == 15) return 15;                     // tam dolu olabilir
    return n;                                   // n<15 ve p[n]==0
}

struct ScanResult {
    bool ok = false;
    std::string why;
    long long pidOffFromTag = -1, nameOffFromTag = -1;   // kesfedilen ofsetler
    std::vector<std::pair<uint32_t, std::string>> procs; // (pid, isim)
    size_t tagHits = 0, blocksUsed = 0;
};

// Oylama: D = etikete gore UniqueProcessId ofseti
// Kosul: u64@D makul PID && u64@D+8 && u64@D+16 cekirdek isaretcisi
static ScanResult analyze(std::vector<Block>& blocks) {
    ScanResult R; R.tagHits = blocks.size();
    if (blocks.size() < 16) { R.why = "yetersiz 'Proc' etiketi (" +
                             std::to_string(blocks.size()) + ") — vmem konuk RAM'i mi?";
                             return R; }
    const uint64_t DMAX = 0x600, FMIN = 0x100, FMAX = 0x780;

    // --- 1. asama: PID ofseti (D) adaylari + uyumlu blok listeleri ---
    // NOT: adaylarin buyuk cogunlugu metin gurultusudur ("Process" vb.); bu
    // yuzden esikler TOPLAM blok sayisina gore degil mutlak oya ve capraz
    // dogrulamalara gore kurulur.
    std::vector<std::pair<int, uint64_t>> byVotes;     // (oy, D)
    std::vector<std::vector<size_t>> byVotesIdx;       // uyumlu blok indeksleri
    // NOT2: D taramasi 4 bayt adimli — gercek dizilimde PID etikete gore
    // 4 (mod 8) ofsetinde duser (havuz basligi 16 hizali, govde +0x34, PID
    // govde+0x2E0). Adim 8 olsa bu sinifi tamamen kacirirdik.
    for (uint64_t d = 0x7C; d + 24 <= DMAX; d += 4) {
        std::vector<size_t> idx;
        for (size_t bi = 0; bi < blocks.size(); bi++) {
            uint64_t pid, l1, l2;
            memcpy(&pid, blocks[bi].data.data() + d, 8);
            memcpy(&l1,  blocks[bi].data.data() + d + 8, 8);
            memcpy(&l2,  blocks[bi].data.data() + d + 16, 8);
            if (isPlausiblePid(pid) && isKernelPtr(l1) && isKernelPtr(l2)) idx.push_back(bi);
        }
        if (idx.size() >= 10) { byVotes.push_back({ (int)idx.size(), d });
                                byVotesIdx.push_back(std::move(idx)); }
    }
    std::vector<size_t> order(byVotes.size());
    for (size_t i = 0; i < order.size(); i++) order[i] = i;
    std::sort(order.begin(), order.end(), [&](size_t a, size_t b){
        return byVotes[a].first > byVotes[b].first; });

    long long bestD = -1, bestF = -1;

    // --- 0. asama (ANA YOL): System cangasi — (D,F) ciftini dogrudan bul ---
    // Gercek System EPROCESS: isim "System" ve oncesinde ~0x168 bayt once
    // PID=4 + cift cekirdek isaretcisi (ActiveProcessLinks). Bu komsuluk
    // metin gurultusunda olusmaz; (D,F) ciftini tartismasiz verir.
    {
        std::map<std::pair<uint64_t,uint64_t>, int> pairs;
        for (auto& b : blocks) {
            for (uint64_t f = 0x100; f + 16 < 0x760; f++) {
                if (nameLenAt(b.data.data() + f) != 6
                    || memcmp(b.data.data() + f, "System", 6) != 0) continue;
                uint64_t q0 = f >= 0x250 ? f - 0x250 : 0;
                for (uint64_t q = q0; q + 24 <= f - 0x60; q += 4) {
                    uint64_t v, l1, l2;
                    memcpy(&v,  b.data.data() + q, 8);
                    memcpy(&l1, b.data.data() + q + 8, 8);
                    memcpy(&l2, b.data.data() + q + 16, 8);
                    if (v == 4 && isKernelPtr(l1) && isKernelPtr(l2)) {
                        pairs[{ q, f }]++;
                        break;   // blok basina ilk gecerli q yeter
                    }
                }
            }
        }
        // Havuz hizalama siniflari (8/16 bayt) tum govdeyi +/-8 kaydirir.
        // Her blok uc kaydirma ile denenir, ilk tutan kabul edilir — boylece
        // iki hizalama sinifindan gelen EPROCESS'ler tek listede birlesir.
        auto extract = [&](const Block& b, uint64_t d, uint64_t f,
                           uint32_t& pid, std::string& nm) -> bool {
            const int SH[3] = { 0, -8, 8 };               // once ayni hizalama
            for (int si = 0; si < 3; si++) {
                int sh = SH[si];
                if (sh < 0 && (d < 8 || f < 8)) continue;
                uint64_t dd = (uint64_t)((int64_t)d + sh);
                uint64_t ff = (uint64_t)((int64_t)f + sh);
                if (dd < 0x40 || ff + 16 > 0x7F0) continue;
                uint64_t p, l1, l2;
                memcpy(&p,  b.data.data() + dd, 8);
                memcpy(&l1, b.data.data() + dd + 8, 8);
                memcpy(&l2, b.data.data() + dd + 16, 8);
                if (!isPlausiblePid(p) || !isKernelPtr(l1) || !isKernelPtr(l2)) continue;
                size_t L = nameLenAt(b.data.data() + ff);
                if (L == 0) continue;
                pid = (uint32_t)p;
                nm.assign((char*)b.data.data() + ff, L);
                return true;
            }
            return false;
        };
        for (auto& kv : pairs) {
            if (kv.second < 1) continue;
            uint64_t d = kv.first.first, f = kv.first.second;
            std::map<uint32_t, std::string> uni;
            for (auto& b : blocks) {
                uint32_t p; std::string nm;
                if (!extract(b, d, f, p, nm)) continue;
                auto it = uni.find(p);
                if (it == uni.end()) uni[p] = nm;
                else if (it->second.empty()) it->second = nm;
            }
            bool hasSys = false;
            for (auto& kv2 : uni)
                if (kv2.first == 4 && strcasecmp(kv2.second.c_str(), "System") == 0)
                    { hasSys = true; break; }
            if (hasSys && uni.size() >= 8) {
                for (auto& kv2 : uni) R.procs.push_back({ kv2.first, kv2.second });
                std::sort(R.procs.begin(), R.procs.end());
                R.pidOffFromTag = (long long)d; R.nameOffFromTag = (long long)f;
                R.blocksUsed = uni.size(); R.ok = true;
                return R;      // System-cantalı kesin sonuc
            }
        }
    }

    // --- 1. asama (YEDEK): klasik D-oylamasi ---
    for (size_t k = 0; k < order.size() && k < 40 && bestD < 0; k++) {
        uint64_t d = byVotes[order[k]].second;
        auto& dIdx = byVotesIdx[order[k]];
        // --- 2. asama: isim ofseti (F) — SADECE D kosulunu gecen bloklarda ---
        std::vector<std::pair<int, uint64_t>> fVotes;
        for (uint64_t f = FMIN; f + 16 <= FMAX; f++) {
            int nv = 0;
            for (size_t bi : dIdx)
                if (nameLenAt(blocks[bi].data.data() + f) >= 4) nv++;
            if (nv >= 10) fVotes.push_back({ nv, f });
        }
        std::sort(fVotes.begin(), fVotes.end(),
                  [](auto& a, auto& b){ return a.first > b.first; });
        for (size_t fc = 0; fc < fVotes.size() && fc < 12 && bestD < 0; fc++) {
            uint64_t f = fVotes[fc].second;
            // (a) System dogrulamasi: PID=4 blokta isim "System" olmali
            bool sysOk = false;
            for (size_t bi : dIdx) {
                uint64_t pid; memcpy(&pid, blocks[bi].data.data() + d, 8);
                size_t L = nameLenAt(blocks[bi].data.data() + f);
                if (pid == 4 && L > 0) {
                    std::string nm((char*)blocks[bi].data.data() + f, L);
                    if (strcasecmp(nm.c_str(), "System") == 0) { sysOk = true; break; }
                }
            }
            if (!sysOk) continue;
            // (b) liste tutarliligi: D+F ile dogrulanan blok sayisi ve .exe orani
            int valid = 0, exeCnt = 0;
            std::map<uint32_t, std::string> uni;
            for (size_t bi : dIdx) {
                size_t L = nameLenAt(blocks[bi].data.data() + f);
                if (L == 0) continue;
                uint64_t pid; memcpy(&pid, blocks[bi].data.data() + d, 8);
                std::string nm((char*)blocks[bi].data.data() + f, L);
                valid++;
                if (nm.size() >= 4 && nm.find(".exe") != std::string::npos) exeCnt++;
                uint32_t p = (uint32_t)pid;
                auto it = uni.find(p);
                if (it == uni.end()) uni[p] = nm;
                else if (it->second.empty()) it->second = nm;
            }
            bool listOk = valid >= 20 && valid * 2 >= (int)dIdx.size()
                       && (exeCnt * 2 >= valid || valid >= 100);
            if (!listOk) continue;
            bestD = (long long)d; bestF = (long long)f;
            for (auto& kv : uni) R.procs.push_back({ kv.first, kv.second });
        }
    }
    if (bestD < 0) {
        char db[512]; int off = snprintf(db, sizeof db,
            "EPROCESS ofsetleri dogrulanamadi (adaylar: ");
        for (size_t k = 0; k < order.size() && k < 5 && off < 400; k++)
            off += snprintf(db + off, sizeof db - off, "D+0x%llX:%d ",
                (unsigned long long)byVotes[order[k]].second,
                byVotes[order[k]].first);
        snprintf(db + off, sizeof db - off, ")");
        R.why = db;
        return R;
    }
    std::sort(R.procs.begin(), R.procs.end());
    R.pidOffFromTag = bestD; R.nameOffFromTag = bestF;
    R.blocksUsed = R.procs.size();
    R.ok = true;
    return R;
}


// KARISIK hizalama: k%2==0 -> 16-hizali havuz (PID@tag+0x324, isim@+0x48C)
//                   k%2==1 -> 8-hizali havuz  (PID@tag+0x31C, isim@+0x484)
// System (k=0) 16-hizali. Gürültü + sahte System metinleri yine var.
int main() {
    const size_t SZ = 64ull*1024*1024;
    std::vector<uint8_t> mem(SZ, 0);
    srand(31337);
    struct Ref { uint32_t pid; std::string name; };
    std::vector<Ref> refs;
    const char* names[] = {"System","Registry","smss.exe","csrss.exe","wininit.exe",
        "services.exe","lsass.exe","svchost.exe","dwm.exe","explorer.exe",
        "chrome.exe","notepad.exe","cmd.exe","conhost.exe","SearchIndexer.exe"};
    std::vector<uint64_t> realTags;
    for (uint64_t k = 0; k < 140; k++) {
        uint64_t pool = 0x4000 + k * 0x12000;
        uint64_t tag;
        if (k % 2 == 0) { pool &= ~15ull; tag = pool + 0x04; }   // 16-hizali
        else            { pool &= ~7ull;  tag = pool + 0x04; }   // 8-hizali
        if (tag + 0x800 >= SZ) break;
        memcpy(&mem[tag], "Proc", 4);
        uint32_t pid = (k == 0) ? 4 : (uint32_t)(40 + k * 3);
        const char* nm = names[k % 15];
        uint64_t D = (k % 2 == 0) ? tag + 0x324 : tag + 0x31C;
        uint64_t F = (k % 2 == 0) ? tag + 0x48C : tag + 0x484;
        memcpy(&mem[D], &pid, 4);
        uint64_t fl = 0xFFFF85021A2B3000ull + k * 0x30, bl = fl + 8;
        memcpy(&mem[D+8],  &fl, 8); memcpy(&mem[D+16], &bl, 8);
        strcpy((char*)&mem[F], nm);
        std::string nm15(nm, strlen(nm) > 15 ? 15 : strlen(nm));
        refs.push_back({pid, nm15});
        realTags.push_back(tag);
    }
    auto overlapsReal = [&](uint64_t tag) {
        for (auto rt : realTags)
            if (tag + 0x800 > rt && rt + 0x800 > tag) return true;
        return false;
    };
    int noise = 0;
    for (uint64_t k = 0; k < 5000; k++) {
        uint64_t tag = ((uint64_t)rand() << 20 ^ (uint64_t)rand()) % (SZ - 0x900);
        tag = (k & 1) ? ((tag & ~15ull) + 4) : ((tag & ~15ull) + 12);
        if (tag + 0x800 >= SZ || overlapsReal(tag)) continue;
        memcpy(&mem[tag], "Proc", 4);
        noise++;
        for (int j = 0x10; j < 0x700; j += 1 + rand() % 9)
            mem[tag + j] = (rand() % 4) ? ('a' + rand() % 26) : (rand() & 0xFF);
        if (k % 3 == 0) {
            uint64_t p1 = 0xFFFF850200000000ull + k;
            memcpy(&mem[tag + 0x40 + (k % 0x500)], &p1, 8);
        }
        if (k % 7 == 0) strcpy((char*)&mem[tag + 0x120 + (k % 0x500) + 0x20], "System");
    }
    printf("gurultu=%d gercek=%zu (70 adet 16-hizali + 70 adet 8-hizali)\n", noise, refs.size());
    std::vector<Block> blocks;
    for (uint64_t i = 0; i + 12 < SZ; i++)
        if (memcmp(&mem[i], "Proc", 4) == 0 && ((i - 0x0C) & 7) == 0 && i + 0x800 < SZ) {
            Block b; b.fileOff = i;
            b.data.assign(mem.begin() + i, mem.begin() + i + 0x800);
            blocks.push_back(std::move(b));
        }
    printf("aday=%zu\n", blocks.size());
    ScanResult R = analyze(blocks);
    if (!R.ok) { printf("FAIL: %s\n", R.why.c_str()); return 1; }
    printf("pid=+0x%llX isim=+0x%llX (anchor sinifi)\n",
           (unsigned long long)R.pidOffFromTag, (unsigned long long)R.nameOffFromTag);
    size_t match = 0;
    for (auto& r : refs)
        for (auto& p : R.procs)
            if (p.first == r.pid && p.second == r.name) { match++; break; }
    bool pass = match == refs.size();
    printf("eslesen=%zu/%zu -> %s\n", match, refs.size(), pass ? "PASS" : "FAIL");
    return pass ? 0 : 1;
}
