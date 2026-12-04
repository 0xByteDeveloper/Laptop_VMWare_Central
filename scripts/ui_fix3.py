#!/usr/bin/env python3
# ui_fix3.py — uiScanFirst'i bolge-tabanli okumaya cevir:
# vgEnumRegions ile COMMIT/STANDBY bolgeler secilen modul araliklariyla kesistir,
# her bolgeyi 64KB parcalarla oku (delikli 1MB blok okumalari tamamen basarisiz oluyordu).
P = '/home/z/my-project/work/repo_latest/ControlManager/ControlManagerUI.cpp'
src = open(P, encoding='utf-8').read()

old_start = 'static int uiScanFirst(VgProcess* p, ScanType t, const char* val, const char* regFilter)'
i0 = src.find(old_start)
assert i0 > 0, 'uiScanFirst bulunamadi'
# fonksiyon sonunu bul: bir sonraki 'static int uiScanNext' e kadar
i1 = src.find('static int uiScanNext', i0)
assert i1 > i0, 'uiScanNext bulunamadi'
old_fn = src[i0:i1]

new_fn = '''static int uiScanFirst(VgProcess* p, ScanType t, const char* val, const char* regFilter)
{
    // 1) secim filtresi: modul araliklari / heap / all
    ScanRegion regions[120];
    int nR = uiScanRegions(p, regFilter, regions, 120);
    if (nR <= 0) return -1;
    int width = scanWidth(t, val);
    uint8_t pat[64]; uint8_t mask[64]; int patLen = 0;
    if (t == SC_AOB) {
        patLen = scanAobParse(val, pat, mask, 64);
        if (patLen <= 0) return -2;
        width = patLen;
    }
    if (width <= 0) return -2;
    g_nHits = 0; g_scanPid = (uint32_t)p->pid;
    // 2) sayfa tablosundan GERCEK bolgeler (COMMIT/STANDBY/LARGE) — delikleri atla
    VgRegionInfoUI rg[1024]; uint32_t nr = 0;
    EnterCriticalSection(&g_apiLock);
    int rcR = vgEnumRegions ? vgEnumRegions(p->dtb, rg, 1024, &nr) : -99;
    LeaveCriticalSection(&g_apiLock);
    if (rcR != 0) return -4;
    // 3) bolgeleri secilen araliklarla kesistir (mod: secili modul; heap: modul disi)
    uint8_t* buf = (uint8_t*)HeapAlloc(GetProcessHeap(), 0, 0x10000 + 64);
    if (!buf) return -3;
    uint64_t total = 0;
    for (uint32_t r = 0; r < nr && g_nHits < 4096; r++) {
        if (rg[r].kind == VG_REGION_FREE) continue;
        if (rg[r].vaStart < 0x10000 || rg[r].vaStart >= 0x7FFFFFFFFFFFull) continue;
        // bu bolge hangi secim araligina duser?
        bool inSel = false; bool inModule = false;
        for (int s = 0; s < nR; s++) {
            if (rg[r].vaStart < regions[s].end && rg[r].vaEnd > regions[s].base) {
                inSel = true;
                if (strncmp(regions[s].label, "serbest/heap", 12) != 0) inModule = true;
            }
        }
        if (!inSel) continue;
        const char* wantHeap = (regFilter && !strcmp(regFilter, "heap"));
        if (wantHeap && inModule) continue;         // heap modunda yalniz modul-disi
        // bolgeyi 64KB parcalarla oku ve tara
        uint64_t sz = rg[r].vaEnd - rg[r].vaStart;
        for (uint64_t off = 0; off < sz && g_nHits < 4096; off += 0x10000) {
            uint32_t chunk = (uint32_t)((sz - off) < 0x10000 ? (sz - off) : 0x10000);
            if (!rdV(p->dtb, rg[r].vaStart + off, buf, chunk)) continue;
            total += chunk;
            for (uint32_t i = 0; i + (uint32_t)width <= chunk && g_nHits < 4096; i++) {
                bool match = false; char vout[64] = "";
                if (t == SC_AOB) {
                    match = true;
                    for (int k = 0; k < patLen; k++) {
                        if (mask[k] && buf[i + k] != pat[k]) { match = false; break; }
                    }
                    if (match) {
                        for (int k = 0; k < patLen && k < 60; k++) _snprintf(vout + k * 3, 4, "%02X ", buf[i + k]);
                    }
                } else match = scanValMatch(t, buf + i, chunk - i, val, vout, sizeof(vout));
                if (match) {
                    ScanHit& h = g_hits[g_nHits++];
                    h.addr = rg[r].vaStart + off + i;
                    strncpy(h.val, vout, 63); h.val[63] = 0;
                }
            }
        }
    }
    HeapFree(GetProcessHeap(), 0, buf);
    uiLog("FIRST SCAN: %d eslesme (%llu MB tarandi, %u bolge icinde)", g_nHits,
          (unsigned long long)(total >> 20), nr);
    return g_nHits;
}
'''

src = src[:i0] + new_fn + src[i1:]
open(P, 'w', encoding='utf-8').write(src)
print('OK — uiScanFirst bolge-tabanli okumaya gecti')
