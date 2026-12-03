#!/usr/bin/env python3
# deploy_v292.py — devam ettirilebilir: eksik parcalari yukle + birlestir + MD5 + takas + baslat
import sys, os, json, time, base64, hashlib
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import zbxctl4 as Z

DIR = r"C:\ZaiBridgeFolder\ControlManager"
EXE = DIR + r"\ControlManagerUI.exe"
NEW = EXE + ".new"
EXE_LOCAL = "/home/z/my-project/work/laptop_vmware_central/ControlManager/bin/ControlManagerUI.exe"
CHUNK = 96 * 1024

data = open(EXE_LOCAL, "rb").read()
md5 = hashlib.md5(data).hexdigest().upper()
n = (len(data) + CHUNK - 1) // CHUNK
print("yerel:", len(data), "md5:", md5, "parca:", n)

# temiz baslangic: eski parcalar + .new tamamen sil (-Path ile joker acilir; -LiteralPath acMAZ)
r = Z.call("sh", {"cmd": "powershell -NoProfile -Command \"Remove-Item -LiteralPath '" + NEW + "' -Force -ErrorAction SilentlyContinue; Remove-Item -Path '" + NEW + ".part*' -Force -ErrorAction SilentlyContinue; 'temizlendi'\"", "timeout_ms": 60000}, timeout=120)
print("temizlik:", ((r.get("ret") or {}).get("out") or "").strip()[:30])

# mevcut parcalar (BOYUT dogrulamali — 64.433!=65.514 gibi yarim yazimlar temizlenir)
r = Z.call("fs.ls", {"path": DIR}, timeout=90)
have = set()
for e in (r.get("ret") or {}).get("entries", []):
    nm = e.get("name", "")
    if nm.startswith("ControlManagerUI.exe.new.part"):
        try:
            i = int(nm[-3:])
        except ValueError:
            continue
        exp = len(data[i*CHUNK:(i+1)*CHUNK])
        if e.get("size") == exp:
            have.add(i)
        else:
            print("part%03d boyut bozuk (%s != %d) — yeniden yuklenecek" % (i, e.get("size"), exp))
print("hazir parcalar:", sorted(have))

for i in range(n):
    if i in have:
        continue
    b64 = base64.b64encode(data[i*CHUNK:(i+1)*CHUNK]).decode("ascii")
    r = Z.call("fs.write", {"path": NEW + ".part%03d" % i, "b64": b64}, timeout=150)
    if r.get("err") or int((r.get("ret") or {}).get("bytes", -1)) != len(data[i*CHUNK:(i+1)*CHUNK]):
        print("ERR part", i, r.get("err")); sys.exit(1)
    print("part %03d OK" % i)

ps = ("$parts = Get-ChildItem -LiteralPath '" + DIR + "' | Where-Object Name -like 'ControlManagerUI.exe.new.part*';"
      "$buf = New-Object System.IO.MemoryStream;"
      "foreach ($p in ($parts | Sort-Object Name)) { $b = [IO.File]::ReadAllBytes($p.FullName); $buf.Write($b, 0, $b.Length) };"
      "[IO.File]::WriteAllBytes('" + NEW + "', $buf.ToArray());"
      "(Get-FileHash -Algorithm MD5 '" + NEW + "').Hash")
r = Z.call("sh", {"cmd": "powershell -NoProfile -Command \"" + ps + "\"", "timeout_ms": 120000}, timeout=200)
out = ((r.get("ret") or {}).get("out") or "").replace("\r", "").strip()
rmd5 = out.splitlines()[0].strip().upper() if out else "?"
print("PC md5:", rmd5)
if rmd5 != md5:
    print("MD5 UYUSMADI — IPTAL"); sys.exit(1)

swap = ("Stop-Process -Name ControlManagerUI -Force -ErrorAction SilentlyContinue;"
        "Start-Sleep 2;"
        "Move-Item -LiteralPath '" + EXE + "' -Destination '" + EXE + ".v29yedek' -Force;"
        "Move-Item -LiteralPath '" + NEW + "' -Destination '" + EXE + "' -Force;"
        "Remove-Item -LiteralPath '" + NEW + ".part*' -Force -ErrorAction SilentlyContinue;"
        "Start-Process -FilePath '" + EXE + "' -WorkingDirectory '" + DIR + "'")
r = Z.call("sh", {"cmd": "powershell -NoProfile -Command \"" + swap + "\"", "timeout_ms": 90000}, timeout=150)
print("takas+baslat:", (r.get("ret") or {}).get("exit"))
