#!/usr/bin/env python3
# pro_fix.py — PRO hata yollarina "VM devam ettir" ekle (21:12 saha: hata yolu
# VM'i askida birakti — "Total running VMs: 0"; temiz cikis sarti: hata olsa da
# VM calisir durumda kalsin)
import re, sys

P = "/home/z/my-project/work/laptop_vmware_central/ControlManager/ControlManagerPRO.cpp"
src = open(P, encoding="utf-8").read()

# proInstall govdesi: butun "[HATA] ... return 1;" bloklarina resume ekle.
# (suspend'in kendi basarisizliklari haric — orada VM zaten calisiyor; resume
#  cagrisi yine zararsizdir: awResumeCycle "zaten calisiyor" notu duser.)
START = src.index("static int proInstall(int pid)")
END = src.index("// ---- arka planda API çağır")
body = src[START:END]

pat = re.compile(r'\{ printf\("\[HATA\][^"]*"(?:, [^)]*)?\);(?: proLogTail\(\);)? return 1; \}')
def repl(m):
    s = m.group(0)
    s = s.replace(" return 1; }", " awResumeCycle(\"pro\", 2000); uiReinitMode(false); return 1; }")
    return s
nbody, nsub = pat.subn(repl, body)
print("hata yolu duzeltmesi:", nsub, "blok")

src = src[:START] + nbody + src[END:]
open(P, "w", encoding="utf-8").write(src)
print("OK")
