#!/usr/bin/env python3
# ui_fix1.py — ControlManagerUI.cpp: cift virgul + donor fallback + regions rc
import re

P = '/home/z/my-project/work/repo_latest/ControlManager/ControlManagerUI.cpp'
src = open(P, encoding='utf-8').read()

# 1) manuel cift virguller:  jsPut(j, ",\"xxx\"...  ->  jsSep(j); jsPut(j, "\"xxx\"...
src, n = re.subn(r'jsPut\(j, ",\\"', 'jsSep(j); jsPut(j, "\\"', src)
print('virgul duzeltmesi:', n)

# 2) uiModsFor: donor fallback + EPROCESS SectionBase
old = '''static void uiModsFor(VgProcess* p, CuModule* mods, int* nMods)
{
    uint64_t peb = 0; uint32_t off = 0; char from[40] = {0};
    if (!cuFindPebAndModules(p->eprocessPhys, p->dtb, mods, 96, nMods, &peb, &off))
        *nMods = 0;
    (void)from;
}'''
new = '''static void uiModsFor(VgProcess* p, CuModule* mods, int* nMods)
{
    uint64_t peb = 0; uint32_t off = 0; char from[40] = {0};
    if (cuFindPebAndModules(p->eprocessPhys, p->dtb, mods, 96, nMods, &peb, &off))
        return;
    // PEB pagefile'da: donor surecten sistem DLL'leri (ayni VA) + hedefin KENDI
    // exe modulu EPROCESS SectionBaseAddress(+0x3C8)'ten
    *nMods = 0;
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
}'''
assert old in src, 'M1 yok'
src = src.replace(old, new, 1)

# 3) regions: rc bildirimi
old4 = '''        VgRegionInfoUI rg[1024]; uint32_t nr = 0;
        if (vgEnumRegions && vgEnumRegions(p->dtb, rg, 1024, &nr) == 0) {'''
new4 = '''        VgRegionInfoUI rg[1024]; uint32_t nr = 0;
        int rcR = vgEnumRegions ? vgEnumRegions(p->dtb, rg, 1024, &nr) : -99;
        if (rcR == 0) {'''
assert old4 in src, 'R2 yok'
src = src.replace(old4, new4, 1)

# regions kapanisina rc ekle
marker = None
for probe in [
    'jsPut(j, "]");\n        apiDone(j);\n        LeaveCriticalSection(&g_apiLock);\n        return;\n    }\n    if (!strcmp(path, "/api/g/threads")) {',
]:
    if probe in src:
        marker = probe
        break
assert marker, 'R3 bulunamadi'
repl = 'jsPut(j, "]");\n        jsNum(j, "rc", rcR);\n        apiDone(j);\n        LeaveCriticalSection(&g_apiLock);\n        return;\n    }\n    if (!strcmp(path, "/api/g/threads")) {'
src = src.replace(marker, repl, 1)

open(P, 'w', encoding='utf-8').write(src)
print('OK')
