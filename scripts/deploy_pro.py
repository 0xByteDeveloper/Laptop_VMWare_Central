#!/usr/bin/env python3
# deploy_pro.py — ControlManagerPRO.exe yukle (YENI DOSYA: takas YOK, UI restart YOK)
import sys, os, json, time, base64, hashlib
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import zbxctl4 as Z

DIR = r"C:\ZaiBridgeFolder\ControlManager"
EXE = DIR + r"\ControlManagerPRO.exe"
EXE_LOCAL = "/home/z/my-project/work/laptop_vmware_central/ControlManager/bin/ControlManagerPRO.exe"
CHUNK = 96 * 1024

data = open(EXE_LOCAL, "rb").read()
md5 = hashlib.md5(data).hexdigest().upper()
n = (len(data) + CHUNK - 1) // CHUNK
print("yerel:", len(data), "md5:", md5, "parca:", n)

r = Z.call("sh", {"cmd": "powershell -NoProfile -Command \"Remove-Item -LiteralPath '" + EXE + "' -Force -ErrorAction SilentlyContinue; Remove-Item -Path '" + EXE + ".part*' -Force -ErrorAction SilentlyContinue; 'temizlendi'\"", "timeout_ms": 60000}, timeout=120)
print("temizlik:", ((r.get("ret") or {}).get("out") or "").strip()[:30])

r = Z.call("fs.ls", {"path": DIR}, timeout=90)
have = set()
for e in (r.get("ret") or {}).get("entries", []):
    nm = e.get("name", "")
    if nm.startswith("ControlManagerPRO.exe.part"):
        try:
            i = int(nm[-3:])
        except ValueError:
            continue
        exp = len(data[i*CHUNK:(i+1)*CHUNK])
        if e.get("size") == exp:
            have.add(i)
print("hazir parcalar:", sorted(have))

for i in range(n):
    if i in have:
        continue
    b64 = base64.b64encode(data[i*CHUNK:(i+1)*CHUNK]).decode("ascii")
    r = Z.call("fs.write", {"path": EXE + ".part%03d" % i, "b64": b64}, timeout=150)
    if r.get("err") or int((r.get("ret") or {}).get("bytes", -1)) != len(data[i*CHUNK:(i+1)*CHUNK]):
        print("ERR part", i, r.get("err")); sys.exit(1)
    print("part %03d OK" % i)

ps = ("$parts = Get-ChildItem -LiteralPath '" + DIR + "' | Where-Object Name -like 'ControlManagerPRO.exe.part*';"
      "$buf = New-Object System.IO.MemoryStream;"
      "foreach ($p in ($parts | Sort-Object Name)) { $b = [IO.File]::ReadAllBytes($p.FullName); $buf.Write($b, 0, $b.Length) };"
      "[IO.File]::WriteAllBytes('" + EXE + "', $buf.ToArray());"
      "Remove-Item -Path '" + EXE + ".part*' -Force;"
      "(Get-FileHash -Algorithm MD5 '" + EXE + "').Hash")
r = Z.call("sh", {"cmd": "powershell -NoProfile -Command \"" + ps + "\"", "timeout_ms": 120000}, timeout=200)
out = ((r.get("ret") or {}).get("out") or "").replace("\r", "").strip()
rmd5 = out.splitlines()[0].strip().upper() if out else "?"
print("PC md5:", rmd5)
if rmd5 != md5:
    print("MD5 UYUSMADI — IPTAL"); sys.exit(1)
print("PRO YUKLENDI (UI dokunulmadi, restart YOK):", EXE)
