#!/usr/bin/env python3
# ui_fix5.py — threads + caves dongulerinde nesne ayirici virgul eksikti
P = '/home/z/my-project/work/repo_latest/ControlManager/ControlManagerUI.cpp'
src = open(P, encoding='utf-8').read()

# threads dongusu: ayirici ekle
old = '''        for (uint32_t i = 0; i < g_nThreads; i++) {
            if (g_threads[i].pid != (int32_t)pid) continue;
            uint64_t sa = g_threads[i].win32StartAddress ? g_threads[i].win32StartAddress : g_threads[i].startAddress;'''
new = '''        bool firstThr = true;
        for (uint32_t i = 0; i < g_nThreads; i++) {
            if (g_threads[i].pid != (int32_t)pid) continue;
            if (!firstThr) jsPut(j, ",");
            firstThr = false;
            uint64_t sa = g_threads[i].win32StartAddress ? g_threads[i].win32StartAddress : g_threads[i].startAddress;'''
assert old in src, 'T1 yok'
src = src.replace(old, new, 1)

# caves dongusu: ayirici ekle
old = '''                uint32_t slack = (0x1000 - (vsize & 0xFFF)) & 0xFFF;
                if (slack < 0x60) continue;
                jsPut(j, "{");'''
new = '''                uint32_t slack = (0x1000 - (vsize & 0xFFF)) & 0xFFF;
                if (slack < 0x60) continue;
                if (j->b[j->n-1] != '[') jsPut(j, ",");
                jsPut(j, "{");'''
assert old in src, 'C1 yok'
src = src.replace(old, new, 1)

open(P, 'w', encoding='utf-8').write(src)
print('OK')
