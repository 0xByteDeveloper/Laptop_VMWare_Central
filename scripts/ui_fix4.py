#!/usr/bin/env python3
# ui_fix4.py — vgEnumRegions 1024 cap'i yuksek adreslere (ntdll 0x7FFEx) ulasamadan kesiyordu.
# Heap dizisiyle 8192'ye cikar (scan + regions endpoint).
P = '/home/z/my-project/work/repo_latest/ControlManager/ControlManagerUI.cpp'
src = open(P, encoding='utf-8').read()

# ---- 1) uiScanFirst: heap bolge dizisi 8192 ----
old = '''    // 2) sayfa tablosundan GERCEK bolgeler (COMMIT/STANDBY/LARGE) — delikleri atla
    VgRegionInfoUI rg[1024]; uint32_t nr = 0;
    EnterCriticalSection(&g_apiLock);
    int rcR = vgEnumRegions ? vgEnumRegions(p->dtb, rg, 1024, &nr) : -99;
    LeaveCriticalSection(&g_apiLock);
    if (rcR != 0) return -4;'''
new = '''    // 2) sayfa tablosundan GERCEK bolgeler (COMMIT/STANDBY/LARGE) — delikleri atla.
    //    8192'lik HEAP dizisi: 1024 cap yuksek adresleri (ntdll 0x7FFEx) kesebiliyordu!
    VgRegionInfoUI* rg = (VgRegionInfoUI*)HeapAlloc(GetProcessHeap(), 0, 8192 * sizeof(VgRegionInfoUI));
    if (!rg) return -3;
    uint32_t nr = 0;
    EnterCriticalSection(&g_apiLock);
    int rcR = vgEnumRegions ? vgEnumRegions(p->dtb, rg, 8192, &nr) : -99;
    LeaveCriticalSection(&g_apiLock);
    if (rcR != 0) { HeapFree(GetProcessHeap(), 0, rg); return -4; }'''
assert old in src, 'S1 yok'
src = src.replace(old, new, 1)

# uiScanFirst sonunda HeapFree ekle (HeapFree(GetProcessHeap(), 0, buf) satirindan once rg icin)
old = '''    HeapFree(GetProcessHeap(), 0, buf);
    uiLog("FIRST SCAN: %d eslesme (%llu MB tarandi, %u bolge icinde)", g_nHits,
          (unsigned long long)(total >> 20), nr);
    return g_nHits;'''
new = '''    HeapFree(GetProcessHeap(), 0, buf);
    HeapFree(GetProcessHeap(), 0, rg);
    uiLog("FIRST SCAN: %d eslesme (%llu MB tarandi, %u bolge icinde)", g_nHits,
          (unsigned long long)(total >> 20), nr);
    return g_nHits;'''
assert old in src, 'S2 yok'
src = src.replace(old, new, 1)

# ---- 2) /api/g/regions: ayni sekilde 8192 heap ----
old = '''        VgRegionInfoUI rg[1024]; uint32_t nr = 0;
        int rcR = vgEnumRegions ? vgEnumRegions(p->dtb, rg, 1024, &nr) : -99;
        if (rcR == 0) {'''
new = '''        VgRegionInfoUI* rg = (VgRegionInfoUI*)HeapAlloc(GetProcessHeap(), 0, 8192 * sizeof(VgRegionInfoUI));
        uint32_t nr = 0;
        int rcR = vgEnumRegions ? vgEnumRegions(p->dtb, rg, 8192, &nr) : -99;
        if (rg && rcR == 0) {'''
assert old in src, 'S3 yok'
src = src.replace(old, new, 1)

# regions endpoint sonunda serbest birak
old = '''        jsPut(j, "]");
        jsNum(j, "rc", rcR);
        apiDone(j);
        LeaveCriticalSection(&g_apiLock);
        return;
    }
    if (!strcmp(path, "/api/g/threads")) {'''
new = '''        jsPut(j, "]");
        jsNum(j, "rc", rcR);
        jsNum(j, "total", nr);
        apiDone(j);
        if (rg) HeapFree(GetProcessHeap(), 0, rg);
        LeaveCriticalSection(&g_apiLock);
        return;
    }
    if (!strcmp(path, "/api/g/threads")) {'''
assert old in src, 'S4 yok'
src = src.replace(old, new, 1)
# hata dalinda da serbest birak: "if (!p)" dalindan sonraki apiResp(j,1) oncesi tamam;
# rg NULL ise dizi dongusu atlanir — guvenli.

open(P, 'w', encoding='utf-8').write(src)
print('OK')
