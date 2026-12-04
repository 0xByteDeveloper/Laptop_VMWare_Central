#!/usr/bin/env python3
# concat_v27.py — parcalari birlestir + MD5 (ic ice cift tirnak YOK)
import sys, os, json
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import zbxctl4 as Z

DIR  = r"C:\ZaiBridgeFolder\ControlManager"
NEW  = DIR + r"\ControlManagerUI.exe.new"
EXPECT_MD5 = "88568e9b3fa7320c8bebadb12f8ddeed"
EXPECT_LEN = 848083

ps = (
  "$parts = Get-ChildItem -LiteralPath '" + DIR + "' | Where-Object Name -like 'ControlManagerUI.exe.new.part*';"
  "$buf = New-Object System.IO.MemoryStream;"
  "foreach ($p in ($parts | Sort-Object Name)) { $b = [IO.File]::ReadAllBytes($p.FullName); $buf.Write($b, 0, $b.Length) };"
  "[IO.File]::WriteAllBytes('" + NEW + "', $buf.ToArray());"
  "(Get-FileHash -Algorithm MD5 '" + NEW + "').Hash;"
  "(Get-Item -LiteralPath '" + NEW + "').Length"
)
r = Z.call("sh", {"cmd": "powershell -NoProfile -Command \"" + ps + "\"", "timeout_ms": 120000}, timeout=180)
out = ((r.get("ret") or {}).get("out") or "").replace("\r", "").strip()
print("PC cikti:", out[:150])
rmd5, rlen = "", -1
for L in out.splitlines():
    L = L.strip()
    if len(L) == 32 and all(c in "0123456789ABCDEFabcdef" for c in L):
        rmd5 = L.upper()
    elif L.isdigit():
        rlen = int(L)
ok = rmd5 == EXPECT_MD5 and rlen == EXPECT_LEN
print("PC md5:", rmd5, "boyut:", rlen, "| beklenen:", EXPECT_MD5, EXPECT_LEN)
print("DOGRULAMA:", "OK" if ok else "HATA")
sys.exit(0 if ok else 1)
