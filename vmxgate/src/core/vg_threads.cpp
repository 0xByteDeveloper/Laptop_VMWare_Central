// ============================================================================
//  vmxgate — core/vg_threads.cpp   (v1.5)
//  Konuk thread keşimi: konuğa HİÇBİR şey kurmadan, ETHREAD yapılarını
//  konuk fiziksel RAM'inde imza + doğrulamayla bulur.
//
//  Yöntem ("yapı arkeolojisi" — ofset tablosu YOK, hepsi canlı veriden
//  oylanarak keşfedilir; proje genelinde kullanılan kalibrasyon üslubu):
//    1) KTHREAD imzası: DISPATCHER_HEADER.Type == 6 (Thread), Size ~0x30
//    2) Doğrulayıcı (asıl güç): adayın [+0x60..+0x200] aralığındaki bir
//       qword, BİLİNEN EPROCESS VA'lerinden birine işaret etmeli
//       (süreç listesi bize 75+ gerçek EPROCESS VA'sı verir — yanlış
//       adayın buna denk gelme olasılığı ihmal edilebilir).
//       Kazanan ofset = KTHREAD->Process.
//    3) Diğer alanlar aynı oylamayla: Cid (TID), State/WaitReason, Teb,
//       StartAddress, Win32StartAddress, CreateTime.
// ============================================================================
#include "vg_internal.hpp"
#include <string.h>

#define KHDR_TYPE_THREAD 0x06u

// ---- küçük yardımcılar -----------------------------------------------------
static bool isKernPtr(uint64_t v)
{ return v >= 0xFFFF800000000000ull && v < 0xFFFFFFFFFFFFFFF0ull; }

struct ThrScan {
    // bilinen EPROCESS VA seti (doğrulama çapası)
    uint64_t* eprocVas; uint32_t nEproc;
    // ham adaylar
    struct Cand { uint64_t phys; };
    Cand* cands; uint32_t n;
    uint32_t cap;
};

static bool knownEproc(const ThrScan* s, uint64_t va)
{
    for (uint32_t i = 0; i < s->nEproc; i++)
        if (s->eprocVas[i] == va) return true;
    return false;
}

// ---------------------------------------------------------------------------
// 1. geçiş: KTHREAD adaylarını topla (imza), 2. geçişte Proc ofsetini oyla
// ---------------------------------------------------------------------------
int VgScanThreads(const VgProcess* procs, uint32_t nProcs,
                  VgThreadInfo* out, uint32_t max, uint32_t* actual)
{
    *actual = 0;
    if (!g_vg.initialized) return g_vg.lastError = VG_ERR_NOT_INIT;
    if (!procs || !nProcs) {
        // süreç listesi gerekli (çağıran sağlamadıysa kendimiz tarayalım)
        static VgProcess tmp[VG_MAX_PROCESSES]; uint32_t n = 0;
        if (VgScanProcesses(tmp, VG_MAX_PROCESSES, &n) != VG_OK || !n)
            return g_vg.lastError = VG_ERR_NO_PROCESSES;
        procs = tmp; nProcs = n;
    }

    // EPROCESS VA seti: linksVa - offsLinks
    uint64_t* eprocVas = (uint64_t*)HeapAlloc(GetProcessHeap(), 0,
                                              sizeof(uint64_t) * (nProcs + 4));
    if (!eprocVas) return g_vg.lastError = VG_ERR_INTERNAL;
    // pid çözümü için eprocVa -> pid haritası da tutalım
    uint32_t nEproc = 0;
    for (uint32_t i = 0; i < nProcs; i++) {
        if (procs[i].linksVa > g_vg.offsLinks) {
            eprocVas[nEproc++] = procs[i].linksVa - g_vg.offsLinks;
        }
    }
    VGINF("THR", "Dogrulama capasi: %u bilinen EPROCESS VA'si", nEproc);

    const uint32_t CHUNK = 1u << 20;
    const uint32_t OVER  = 0x700;                 // alan taraması taşması
    uint8_t* buf = (uint8_t*)HeapAlloc(GetProcessHeap(), 0, CHUNK + OVER + 64);
    if (!buf) { HeapFree(GetProcessHeap(), 0, eprocVas); return g_vg.lastError = VG_ERR_INTERNAL; }

    // aday kuyruğu
    uint32_t cap = 4096, nCand = 0;
    uint64_t* candPhys = (uint64_t*)HeapAlloc(GetProcessHeap(), 0, sizeof(uint64_t) * cap);
    if (!candPhys) {
        HeapFree(GetProcessHeap(), 0, buf); HeapFree(GetProcessHeap(), 0, eprocVas);
        return g_vg.lastError = VG_ERR_INTERNAL;
    }

    ThrScan S; S.eprocVas = eprocVas; S.nEproc = nEproc; S.n = 0; S.cap = 0;
    (void)S;

    VGINF("THR", "Konuk RAM'i KTHREAD imzasiyla taraniyor (Type=6 + Process capasi)...");

    for (uint32_t r = 0; r < g_vg.rangeCount; r++) {
        const VgGpaRange& rg = g_vg.ranges[r];
        uint64_t total = rg.gpaEnd - rg.gpaStart;
        uint64_t offset = 0, reported = 0;

        while (offset < total) {
            uint64_t left = total - offset;
            uint32_t n = (uint32_t)(CHUNK < left ? CHUNK : left);
            uint32_t want = n + OVER;
            if (total - offset < want) want = (uint32_t)(total - offset);
            if (VgReadPhys(rg.gpaStart + offset, buf, want) != VG_OK) { offset += n; continue; }

            for (uint32_t p = 0; (uint64_t)p + 0x700 <= want; p += 16) {
                // DISPATCHER_HEADER: Type=6 (Thread; bazı derlemelerde 5) —
                // asıl doğrulamayı EPROCESS çapası yapar, tip filtresi gevşek
                if ((buf[p] != 6 && buf[p] != 5) || buf[p + 1] != 0x00) continue;
                uint32_t sz = buf[p + 2];
                if (sz < 0x20 || sz > 0x48) continue;      // HeaderSize makul

                uint64_t physCand = rg.gpaStart + offset + p;

                // hızlı ön doğrulama: [+0x60..+0x200) aralığında bilinen
                // EPROCESS VA'sı var mı? (pencere tampon içinde ise)
                bool anchored = false;
                for (uint32_t q = 0x60; q + 8 <= 0x300; q += 8) {
                    if ((uint64_t)p + q + 8 > want) break;
                    uint64_t v;
                    memcpy(&v, buf + p + q, 8);
                    if (knownEproc(&S, v)) { anchored = true; break; }
                }
                if (!anchored) continue;

                if (nCand == cap) {
                    cap *= 2;
                    uint64_t* nb = (uint64_t*)HeapAlloc(GetProcessHeap(), 0, sizeof(uint64_t) * cap);
                    if (!nb) break;
                    memcpy(nb, candPhys, sizeof(uint64_t) * nCand);
                    HeapFree(GetProcessHeap(), 0, candPhys); candPhys = nb;
                }
                candPhys[nCand++] = physCand;
            }

            offset += n;
            if ((offset >> 20) >= reported + 256) {
                reported = offset >> 20;
                VGDBG("THR", "  tarama: %llu MB, aday: %u", (unsigned long long)reported, nCand);
            }
        }
    }
    HeapFree(GetProcessHeap(), 0, buf);
    VGINF("THR", "%u dogrulanmis KTHREAD adayi (Process capasiyla)", nCand);

    if (!nCand) {
        HeapFree(GetProcessHeap(), 0, candPhys);
        HeapFree(GetProcessHeap(), 0, eprocVas);
        VGERR("THR", "Hic KTHREAD adayi bulunamadi");
        return g_vg.lastError = VG_ERR_NO_PROCESSES;
    }

    // -------------------------------------------------------------------
    // 2. geçiş: KTHREAD->Process ofsetini oyla
    // -------------------------------------------------------------------
    uint32_t bestProcOff = 0, bestProcVotes = 0;
    for (uint32_t off = 0x60; off <= 0x300; off += 8) {
        uint32_t votes = 0;
        for (uint32_t i = 0; i < nCand; i++) {
            uint64_t v = 0;
            if (VgReadPhys64(candPhys[i] + off, &v) && knownEproc(&S, v)) votes++;
        }
        if (votes > bestProcVotes) { bestProcVotes = votes; bestProcOff = off; }
    }
    if (!bestProcOff || bestProcVotes < nCand / 4) {
        HeapFree(GetProcessHeap(), 0, candPhys);
        HeapFree(GetProcessHeap(), 0, eprocVas);
        VGERR("THR", "KTHREAD->Process ofseti oylamasi basarisiz (en iyi %u/%u)",
              bestProcVotes, nCand);
        return g_vg.lastError = VG_ERR_NO_PROCESSES;
    }
    VGINF("THR", "KTHREAD->Process ofseti: +0x%X (%u/%u aday)",
          bestProcOff, bestProcVotes, nCand);

    // adayları Process-ofsetine göre yeniden doğrula + sahip PID'sini çöz
    // (eprocVa -> pid)
    uint32_t nThread = 0;
    for (uint32_t i = 0; i < nCand && nThread < max; i++) {
        uint64_t owner = 0;
        if (!VgReadPhys64(candPhys[i] + bestProcOff, &owner)) continue;
        if (!knownEproc(&S, owner)) continue;

        VgThreadInfo t; ZeroMemory(&t, sizeof(t));
        t.kthreadPhys  = candPhys[i];
        t.ownerEprocVa = owner;

        // sahip PID'si
        for (uint32_t j = 0; j < nProcs; j++) {
            if (procs[j].linksVa > g_vg.offsLinks &&
                procs[j].linksVa - g_vg.offsLinks == owner) {
                t.pid = procs[j].pid;
                break;
            }
        }
        out[nThread++] = t;
    }
    HeapFree(GetProcessHeap(), 0, candPhys);

    // -------------------------------------------------------------------
    // 3. geçiş: kalan alanları GÜÇLÜ doğrulayıcılarla oyla
    // -------------------------------------------------------------------
    // sahip DTB çözümü (TEB self-pointer doğrulaması için)
    auto ownerDtb = [&](uint64_t eprocVa) -> uint64_t {
        for (uint32_t j = 0; j < nProcs; j++)
            if (procs[j].linksVa > g_vg.offsLinks &&
                procs[j].linksVa - g_vg.offsLinks == eprocVa)
                return procs[j].dtb;
        return 0;
    };

    // Cid: [off]=sahip PID, [off+8]=TID (geniş aralık — 18363'te ~0x400+)
    uint32_t bestCidOff = 0, bestCidVotes = 0;
    for (uint32_t off = 0x30; off <= 0x800; off += 8) {
        uint32_t votes = 0;
        for (uint32_t i = 0; i < nThread; i++) {
            uint64_t pv = 0, tv = 0;
            if (!VgReadPhys64(out[i].kthreadPhys + off, &pv)) continue;
            if (!VgReadPhys64(out[i].kthreadPhys + off + 8, &tv)) continue;
            if ((int32_t)pv == out[i].pid && tv > 0 && tv < 0x100000ull) votes++;
        }
        if (votes > bestCidVotes) { bestCidVotes = votes; bestCidOff = off; }
    }
    if (bestCidVotes < nThread / 2) bestCidOff = 0;
    VGINF("THR", "Cid ofseti: +0x%X (%u/%u)", bestCidOff, bestCidVotes, nThread);

    // State: en çok 5 (Waiting) taşıyan byte — ölü kalıntılar 4, hazır 1-3.
    // (Tamamı sıfır olan alanlar yanıltmasın diye yalnız 5 sayacı oy verir.)
    uint32_t bestStateOff = 0, bestW5 = 0;
    for (uint32_t off = 0x40; off <= 0x200; off += 1) {
        uint32_t w5 = 0;
        for (uint32_t i = 0; i < nThread; i++) {
            uint8_t st = 0;
            if (VgReadPhys(out[i].kthreadPhys + off, &st, 1) == VG_OK && st == 5) w5++;
        }
        if (w5 > bestW5) { bestW5 = w5; bestStateOff = off; }
    }
    if (bestW5 < nThread / 4) bestStateOff = 0x184;   // 18363 bilinen değer (yedek)
    VGINF("THR", "State ofseti: +0x%X (bekleyen: %u/%u)", bestStateOff, bestW5, nThread);

    // Teb: kullanıcı işaretçisi + TEB self-pointer doğrulaması
    // (TEB.NtTib.Self @+0x30 == TEB adresi — güçlü kanıt)
    uint32_t bestTebOff = 0, bestTebVotes = 0;
    for (uint32_t off = 0x60; off <= 0x300; off += 8) {
        if (off == bestProcOff) continue;
        uint32_t votes = 0;
        for (uint32_t i = 0; i < nThread; i++) {
            uint64_t v = 0;
            if (!VgReadPhys64(out[i].kthreadPhys + off, &v)) continue;
            if (v < 0x10000 || v >= 0x7FFFFFFFFFFFull || (v & 0xFFF)) continue;
            uint64_t dtb = ownerDtb(out[i].ownerEprocVa);
            if (!dtb) continue;
            uint64_t self = 0;
            if (VgReadVirt(dtb, v + 0x30, &self, 8) == VG_OK && self == v) votes++;
        }
        if (votes > bestTebVotes) { bestTebVotes = votes; bestTebOff = off; }
    }
    if (bestTebVotes < 3) bestTebOff = 0;
    VGINF("THR", "Teb ofseti: +0x%X (self-pointer dogrulanmis: %u/%u)",
          bestTebOff, bestTebVotes, nThread);

    // StartAddress: kullanıcı thread'lerinin çoğu nt!RtlUserThreadStart'tan
    // başlar -> aynı ofsette EN SIK değer yoğunlaşır (kümeleme kanıtı)
    uint32_t bestStartOff = 0, bestStartVotes = 0;
    for (uint32_t off = 0x200; off <= 0x800; off += 8) {
        // frekans sayımı (basit: en çok tekrar eden değeri say)
        static uint64_t vals[512]; uint32_t nv = 0;
        static uint32_t cnts[512];
        memset(cnts, 0, sizeof(cnts));
        for (uint32_t i = 0; i < nThread && nv < 500; i++) {
            uint64_t v = 0;
            if (!VgReadPhys64(out[i].kthreadPhys + off, &v)) continue;
            if (!isKernPtr(v) || v == out[i].ownerEprocVa) continue;
            uint32_t k;
            for (k = 0; k < nv; k++) if (vals[k] == v) break;
            if (k < nv) { cnts[k]++; continue; }
            vals[nv] = v; cnts[nv] = 1; nv++;
        }
        uint32_t best = 0;
        for (uint32_t k = 0; k < nv; k++) if (cnts[k] > best) best = cnts[k];
        if (best > bestStartVotes) { bestStartVotes = best; bestStartOff = off; }
    }
    if (bestStartVotes < nThread / 4) bestStartOff = 0;
    VGINF("THR", "StartAddress ofseti: +0x%X (kume: %u/%u)", bestStartOff, bestStartVotes, nThread);

    // Win32StartAddress: StartAddress sonrası; kullanıcı VA ya da 0
    uint32_t bestW32Off = 0, bestW32Votes = 0;
    if (bestStartOff) {
        for (uint32_t off = bestStartOff + 8; off <= bestStartOff + 0x100; off += 8) {
            uint32_t votes = 0;
            for (uint32_t i = 0; i < nThread; i++) {
                uint64_t v = 0;
                if (!VgReadPhys64(out[i].kthreadPhys + off, &v)) continue;
                if (v == 0 || (v >= 0x10000 && v < 0x7FFFFFFFFFFFull)) votes++;
            }
            if (votes > bestW32Votes) { bestW32Votes = votes; bestW32Off = off; }
        }
        if (bestW32Votes < nThread / 4) bestW32Off = 0;
    }
    VGINF("THR", "Win32StartAddress ofseti: +0x%X (%u/%u)", bestW32Off, bestW32Votes, nThread);

    // CreateTime: makul FILETIME (boot sonrası)
    uint32_t bestCtOff = 0, bestCtVotes = 0;
    for (uint32_t off = 0x200; off <= 0x800; off += 8) {
        if (off == bestStartOff || off == bestW32Off) continue;
        uint32_t votes = 0;
        for (uint32_t i = 0; i < nThread; i++) {
            uint64_t v = 0;
            if (!VgReadPhys64(out[i].kthreadPhys + off, &v)) continue;
            if (v > 0x01D0000000000000ull && v < 0x01F0000000000000ull) votes++;
        }
        if (votes > bestCtVotes) { bestCtVotes = votes; bestCtOff = off; }
    }
    if (bestCtVotes < nThread / 4) bestCtOff = 0;
    VGINF("THR", "CreateTime ofseti: +0x%X (%u/%u)", bestCtOff, bestCtVotes, nThread);

    // Priority: State yakınında 0..31 arası küçük byte
    uint32_t bestPriOff = 0;
    if (bestStateOff) {
        for (uint32_t off = bestStateOff; off < bestStateOff + 0x20; off += 1) {
            if (off == bestStateOff) continue;
            uint32_t votes = 0;
            for (uint32_t i = 0; i < nThread; i++) {
                uint8_t v = 0;
                if (VgReadPhys(out[i].kthreadPhys + off, &v, 1) == VG_OK && v <= 31) votes++;
            }
            if (votes == nThread) { bestPriOff = off; break; }
        }
    }

    // -------------------------------------------------------------------
    // 4. geçiş: alanları doldur
    // -------------------------------------------------------------------
    for (uint32_t i = 0; i < nThread; i++) {
        VgThreadInfo& t = out[i];
        if (bestCidOff) {
            uint64_t tid = 0;
            if (VgReadPhys64(t.kthreadPhys + bestCidOff + 8, &tid))
                t.tid = (int32_t)tid;
        }
        if (bestStateOff) {
            uint8_t st = 0, wr = 0;
            VgReadPhys(t.kthreadPhys + bestStateOff, &st, 1);
            t.state = st;
            if (VgReadPhys(t.kthreadPhys + bestStateOff + 1, &wr, 1) == VG_OK && wr < 64)
                t.waitReason = wr;
        }
        if (bestTebOff) VgReadPhys64(t.kthreadPhys + bestTebOff, &t.teb);
        if (bestStartOff) VgReadPhys64(t.kthreadPhys + bestStartOff, &t.startAddress);
        if (bestW32Off)  VgReadPhys64(t.kthreadPhys + bestW32Off, &t.win32StartAddress);
        if (bestCtOff)   VgReadPhys64(t.kthreadPhys + bestCtOff, &t.createTime);
        if (bestPriOff) {
            uint8_t pr = 0;
            if (VgReadPhys(t.kthreadPhys + bestPriOff, &pr, 1) == VG_OK)
                t.priority = pr;
        }
    }

    // KTHREAD->Process ofsetini kernel bilgisine de yaz (guard stub kullanır)
    g_vg.kernel.kthreadProcOff = bestProcOff;
    g_vg.kernel.eprocNameOff   = g_vg.offsName;

    *actual = nThread;
    VGINF("THR", "Toplam %u konuk thread'i cozumlendi", nThread);
    HeapFree(GetProcessHeap(), 0, eprocVas);
    return VG_OK;
}
