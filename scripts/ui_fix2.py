#!/usr/bin/env python3
# ui_fix2.py — arka plan tarama thread'leri de g_apiLock alsin (DLL tek baglanti)
P = '/home/z/my-project/work/repo_latest/ControlManager/ControlManagerUI.cpp'
src = open(P, encoding='utf-8').read()

# 1) g_apiLock tanimini bolum 14 basina tasi (ileri kullanım)
old = """static int      g_port = UI_PORT_DEFAULT;"""
new = """static int      g_port = UI_PORT_DEFAULT;
static CRITICAL_SECTION g_apiLock;             // DLL tek-bağlantı kilidi (bölüm 15'te Initialize)"""
assert old in src, 'A1 yok'
src = src.replace(old, new, 1)

# bolum 15'teki eski tanimi kaldir
old = """static CRITICAL_SECTION g_apiLock;

static void apiResp"""
new = """static void apiResp"""
assert old in src, 'A2 yok'
src = src.replace(old, new, 1)

# 2) ps tarama thread'i kilitle
old = """    uint64_t t0 = GetTickCount64();
    VgProcess tmp[CM_MAX_PROCS]; uint32_t n = 0;
    int rc = vgScanProcs ? vgScanProcs(tmp, CM_MAX_PROCS, &n) : -1;"""
new = """    uint64_t t0 = GetTickCount64();
    VgProcess tmp[CM_MAX_PROCS]; uint32_t n = 0;
    EnterCriticalSection(&g_apiLock);          // DLL tek baglanti — serilestir
    int rc = vgScanProcs ? vgScanProcs(tmp, CM_MAX_PROCS, &n) : -1;
    LeaveCriticalSection(&g_apiLock);"""
assert old in src, 'A3 yok'
src = src.replace(old, new, 1)

# 3) thread tarama thread'i kilitle
old = """    VgThreadInfoUI tmp[2048]; uint32_t n = 0;
    int rc = vgScanThreads ? vgScanThreads(tmp, 2048, &n) : -1;"""
new = """    VgThreadInfoUI tmp[2048]; uint32_t n = 0;
    EnterCriticalSection(&g_apiLock);          // DLL tek baglanti — serilestir
    int rc = vgScanThreads ? vgScanThreads(tmp, 2048, &n) : -1;
    LeaveCriticalSection(&g_apiLock);"""
assert old in src, 'A4 yok'
src = src.replace(old, new, 1)

# 4) donor fallback'te donor'un KENDI exe modulunu hedefin exe moduluyle degistir
old = """    *nMods = 0;
    if (!cuGetModules(g_procs, g_nProcs, p, mods, 96, nMods, from, &peb)) return;
    uint64_t secBase = 0;
    if (rdP(p->eprocessPhys + 0x3C8, &secBase, 8) && isUserPtr(secBase)) {
        for (int i = 0; i < *nMods; i++)
            if (!_stricmp(mods[i].name, p->name)) return;
        int32_t e = 0;
        uint32_t size = 0;
        if (cuReadNtHeaders(p->dtb, secBase, &e))
            rdV(p->dtb, secBase + e + 0x18 + 0x50, &size, 4);
        if (*nMods < 96) {
            CuModule& m = mods[(*nMods)++];
            memset(&m, 0, sizeof(m));
            strncpy(m.name, p->name, 39);
            m.base = secBase;
            m.size = size;
        }
    }
}"""
new = """    *nMods = 0;
    if (!cuGetModules(g_procs, g_nProcs, p, mods, 96, nMods, from, &peb)) return;
    // donor'un KENDI exe modulu [0]'da — hedefin exe moduluyle degistir
    // (base = EPROCESS SectionBaseAddress +0x3C8; boyut = PE SizeOfImage)
    uint64_t secBase = 0;
    if (rdP(p->eprocessPhys + 0x3C8, &secBase, 8) && isUserPtr(secBase) && *nMods > 0) {
        int32_t e = 0;
        uint32_t size = 0;
        if (cuReadNtHeaders(p->dtb, secBase, &e))
            rdV(p->dtb, secBase + e + 0x18 + 0x50, &size, 4);
        CuModule& m = mods[0];
        memset(&m, 0, sizeof(m));
        strncpy(m.name, p->name, 39);
        m.base = secBase;
        m.size = size;
    }
}"""
assert old in src, 'A5 yok'
src = src.replace(old, new, 1)

open(P, 'w', encoding='utf-8').write(src)
print('OK')
