#!/usr/bin/env python3
# patch_v2963.py — turF'i SYSTEM yardimciya (services.exe) tasima
# 04:4x saha kaniti: kullanici yardimcilari (sihost/explorer) SeDebug
# alamiyor (filtreli token) + NtSIP gercekten ayriyeten onu istiyor.
# services.exe = SYSTEM + SeDebug varsayilan tutar → OPT/Adjust GEREKMEZ.
import sys

P = "/home/z/my-project/work/laptop_vmware_central/ControlManager/ControlManagerPRO.cpp"
lines = open(P, encoding="utf-8").read().split("\n")

# sinirlar (dogrulandi): 953..1039 (1-indexed) = turF blogu
assert "// ---- turF: NtSetInformationProcess" in lines[952], lines[952]
assert lines[1038].strip() == "}", lines[1038]
assert "durum + CANLI KANIT" in lines[1041], lines[1041]

NEW = '''    // ---- turF: NtSIP — SYSTEM YARDIMCIDA (services.exe) (v2.9.63) ----
    // 04:4x saha KANITI (kesin): kullanici yardimcilarinin (sihost/explorer)
    // FILTRELI token'i SeDebug ALAMIYOR (AdjustTokenPrivileges BOOL=0 — LUID
    // 20 token'da yok) + NtSIP(0x28) baska surece GERCEKTEN ayriyeten onu
    // istiyor (writeIdx 10x2sn=0 — kurulamadigini poll kanitladi).
    // services.exe = SYSTEM hesabi: SeDebugPrivilege TOKEN'DA VAR +
    // varsayilan ETKIN → OPT/Adjust GEREKMEZ; dogrudan OpenProcess+NtSIP
    // yeter. Modul tabanlari ayni boot'ta surecler arasi ortak.
    // pro2Round closure'i helper/hmods/hnMods/cave'i REFERANSLA yakalar →
    // gecici takasla AYNI makine services'te koşar; blok sonunda geri
    // koyulur (writeIdx poll blogu hedef dtb kullanir — bagimsiz).
    {
        VgProcess* svcP = NULL;
        for (uint32_t i = 0; i < (uint32_t)g_nProcs; i++)
            if (!_stricmp(g_procs[i].name, "services.exe")) { svcP = &g_procs[i]; break; }
        if (!svcP) {
            printf("[HATA] services.exe bulunamadi (SYSTEM yardimci) — NtSIP kurulamaz\\n");
            awResumeCycle("pro2", 2000); uiReinitMode(false); return 1;
        }
        printf("[pro2] turF-SVC: services.exe pid=%d dtb=0x%llX (SYSTEM — SeDebug varsayilan tutar)\\n",
               svcP->pid, (unsigned long long)svcP->dtb);
        // --- yardimci takasi → services ---
        VgProcess oldHelper = helper; uint64_t oldCave = cave;
        CuModule oldMods[96]; int oldNMods = hnMods;
        memcpy(oldMods, hmods, sizeof(CuModule) * (hnMods < 96 ? hnMods : 96));
        helper = *svcP; hnMods = 0;
        char svcFrom[40] = ""; uint64_t svcPeb = 0;
        bool modsOkS = cuGetModules(g_procs, g_nProcs, svcP, hmods, 96, &hnMods, svcFrom, &svcPeb);
        if (!modsOkS) printf("[pro2] not: services modul listesi okunamadi (devam — export dene)\\n");
        if (modsOkS && (!g_awNSsn || g_awSsnDtb != svcP->dtb)) {
            int nSsn = awBuildSsnMap(svcP->dtb, hmods, hnMods);
            printf("[pro2] SVC SSN haritasi: %d stub\\n", nSsn);
        }
        // exportlar: OpenProcess (kernel32) + NtSIP (ntdll) — soguk EAT icin
        // 3-deneme isinma deseni (ana blok ile ayni).
        uint64_t fnOprS = 0, fnNsipS = 0;
        bool okExpS = modsOkS;
        for (int attempt = 0; attempt < 3 && okExpS && (!fnOprS || !fnNsipS); attempt++) {
            if (attempt) {
                printf("[pro2] not: SVC export denemesi %d — konuk 5 sn kosturuluyor (EAT isinsin)...\\n", attempt + 1);
                awResumeCycle("pro2", 5000);
                if (!awSuspendCycle("pro2")) { okExpS = false; break; }
                if (!uiReinitMode(true)) { okExpS = false; break; }
                VgProcess* s2 = proFindPid((int)helper.pid);
                if (s2) helper = *s2;
            }
            okExpS = proFindExportAny(&helper, "kernel32.dll", "OpenProcess", &fnOprS, &rr) &&
                     proFindExportAny(&helper, "ntdll.dll", "NtSetInformationProcess", &fnNsipS, &rr);
        }
        bool svcOk = okExpS;
        if (!svcOk) printf("[HATA] services exportlari cozulemedi (3 deneme)\\n");
        else {
            // tur0-SVC: probe + TAZE data magarasi (services yigidi)
            HjArgs H0; ZeroMemory(&H0, sizeof(H0));
            H0.fnVa = fnSleep; H0.callFull = true; H0.yes = true; H0.rcxV = 30;
            cave = 0;
            if (!pro2Round(&H0, 0x380, &cave, -1) || !cave || !isUserPtr(cave)) {
                printf("[HATA] SVC data magarasi yok\\n");
                svcOk = false;
            } else {
                printf("[pro2] SVC tur0 OK: data magarasi 0x%llX\\n", (unsigned long long)cave);
                // staging: info16 {ver=0, rez=0, cb=stubVa} @+0x300 (cb @+8)
                uint8_t info16[16]; ZeroMemory(info16, sizeof(info16));
                memcpy(info16 + 8, &stubVa, 8);
                bool wS = wrV(helper.dtb, cave + 0x300, info16, 16);
                printf("[pro2] SVC magara info16=%s (cb=0x%llX)\\n", wS ? "OK" : "HATA",
                       (unsigned long long)stubVa);
                if (!wS) svcOk = false;
                else {
                    // 2-cagiri shellcode (v2.9.63):
                    //   OpenProcess(0x638, 0, hedef_pid) → handle @cave+0x50
                    //   NtSIP([+0x50], 0x28, cave+0x300, 16) → NTSTATUS @cave+0x60
                    uint8_t sc[192]; uint32_t n = 0;
                    #define P8(b)  do { sc[n++] = (uint8_t)(b); } while (0)
                    #define P64(v) do { uint64_t _v = (uint64_t)(v); for (int _i = 0; _i < 8; _i++) sc[n++] = (uint8_t)(_v >> (8 * _i)); } while (0)
                    P8(0x48); P8(0xC7); P8(0xC1); P8(0x38); P8(0x06); P8(0x00); P8(0x00);   // mov rcx, 0x638
                    P8(0x48); P8(0x31); P8(0xD2);                                          // xor rdx, rdx
                    P8(0x41); P8(0xB8); P8((uint32_t)target.pid & 0xFF);
                    P8(((uint32_t)target.pid >> 8) & 0xFF); P8(((uint32_t)target.pid >> 16) & 0xFF);
                    P8(((uint32_t)target.pid >> 24) & 0xFF);                              // mov r8d, pid
                    P8(0x48); P8(0x83); P8(0xEC); P8(0x28);                               // sub rsp, 0x28
                    P8(0x48); P8(0xB8); P64(fnOprS); P8(0xFF); P8(0xD0);                 // mov rax,OPR; call rax
                    P8(0x48); P8(0xB9); P64(cave + 0x50); P8(0x48); P8(0x89); P8(0x01);  // mov rcx,+0x50; mov [rcx],rax
                    P8(0x48); P8(0x89); P8(0xC1);                                         // mov rcx, rax (handle)
                    P8(0x48); P8(0xC7); P8(0xC2); P8(0x28); P8(0x00); P8(0x00); P8(0x00);// mov rdx, 0x28
                    P8(0x49); P8(0xB8); P64(cave + 0x300);                                // mov r8, info16
                    P8(0x49); P8(0xC7); P8(0xC1); P8(0x10); P8(0x00); P8(0x00); P8(0x00);// mov r9, 16
                    P8(0x48); P8(0xB8); P64(fnNsipS); P8(0xFF); P8(0xD0);                // mov rax,NtSIP; call rax
                    P8(0x48); P8(0xB9); P64(cave + 0x60); P8(0x48); P8(0x89); P8(0x01);  // mov rcx,+0x60; mov [rcx],rax
                    P8(0x48); P8(0x83); P8(0xC4); P8(0x28); P8(0xC3);                     // add rsp,0x28; ret
                    #undef P8
                    #undef P64
                    printf("[pro2] SVC turF: 2-cagiri shellcode (%u B): OpenProcess(0x638) -> NtSIP(0x28,16B)\\n", n);
                    HjArgs H; ZeroMemory(&H, sizeof(H));
                    H.custom = sc; H.customLen = n; H.yes = true;
                    if (!pro2Round(&H, 0, NULL, 0x60)) svcOk = false;
                    else {
                        uint64_t stS = 1, hS = 0;
                        rdV(helper.dtb, cave + 0x60, &stS, 8);
                        rdV(helper.dtb, cave + 0x50, &hS, 8);
                        printf("[pro2] SVC turF: handle=0x%llX, NtSIP NTSTATUS=0x%llX\\n",
                               (unsigned long long)hS, (unsigned long long)stS);
                        if (stS != 0)
                            printf("[pro2] not: NTSTATUS slotu 0x%llX (coplanmis olabilir) — GERCEK kanit writeIdx poll'unda\\n",
                                   (unsigned long long)stS);
                    }
                }
            }
        }
        // --- yardimci geri koy (writeIdx poll blogu hedef dtb kullanir) ---
        helper = oldHelper; cave = oldCave;
        memcpy(hmods, oldMods, sizeof(CuModule) * (oldNMods < 96 ? oldNMods : 96)); hnMods = oldNMods;
        if (!svcOk) { printf("[HATA] SVC NtSIP turu basarisiz\\n"); awResumeCycle("pro2", 2000); uiReinitMode(false); return 1; }
    }'''

out = lines[:952] + NEW.split("\n") + lines[1039:]
open(P, "w", encoding="utf-8").write("\n".join(out))
print("OK — v2.9.63 turF-SVC blogu yazildi")
