#!/usr/bin/env python3
# deploy_v28.py — v2.8 uzaktan dagitim: exe parca-push + birlestir + MD5 + ui.html + takas + yeniden baslat + dogrula
import sys, os, json, time, base64, hashlib
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import zbxctl4 as Z

DIR = r"C:\ZaiBridgeFolder\ControlManager"
EXE = DIR + r"\ControlManagerUI.exe"
NEW = EXE + ".new"
HTML_LOCAL = "/home/z/my-project/work/laptop_vmware_central/ControlManager/ui.html"
EXE_LOCAL = "/home/z/my-project/work/laptop_vmware_central/ControlManager/bin/ControlManagerUI.exe"
CHUNK = 96 * 1024

data = open(EXE_LOCAL, "rb").read()
md5 = hashlib.md5(data).hexdigest().upper()
print("yerel exe:", len(data), "md5:", md5)

# 1) parca parca yukle
n = (len(data) + CHUNK - 1) // CHUNK
for i in range(n):
    b64 = base64.b64encode(data[i*CHUNK:(i+1)*CHUNK]).decode("ascii")
    r = Z.call("fs.write", {"path": NEW + ".part%03d" % i, "b64": b64}, timeout=120)
    if r.get("err") or int((r.get("ret") or {}).get("bytes", -1)) != len(data[i*CHUNK:(i+1)*CHUNK]):
        print("ERR part", i, r.get("err")); sys.exit(1)
print("parcalar OK:", n)

# 2) birlestir + MD5 (tek tirnak icerigi — cift tirnak YOK)
ps = ("$parts = Get-ChildItem -LiteralPath '" + DIR + "' | Where-Object Name -like 'ControlManagerUI.exe.new.part*';"
      "$buf = New-Object System.IO.MemoryStream;"
      "foreach ($p in ($parts | Sort-Object Name)) { $b = [IO.File]::ReadAllBytes($p.FullName); $buf.Write($b, 0, $b.Length) };"
      "[IO.File]::WriteAllBytes('" + NEW + "', $buf.ToArray());"
      "(Get-FileHash -Algorithm MD5 '" + NEW + "').Hash")
r = Z.call("sh", {"cmd": "powershell -NoProfile -Command \"" + ps + "\"", "timeout_ms": 120000}, timeout=180)
out = ((r.get("ret") or {}).get("out") or "").replace("\r", "").strip()
rmd5 = out.splitlines()[0].strip().upper() if out else "?"
print("PC md5:", rmd5)
if rmd5 != md5:
    print("MD5 UYUSMADI — IPTAL"); sys.exit(1)
print("MD5 DOGRULANDI")

# 3) ui.html yukle
hdata = open(HTML_LOCAL, "rb").read()
hb64 = base64.b64encode(hdata).decode("ascii")
r = Z.call("fs.write", {"path": DIR + r"\ui.html", "b64": hb64}, timeout=120)
ret = r.get("ret") or {}
print("ui.html:", ret.get("bytes"), "/", len(hdata))

# 4) UI durdur + takas + temizle + baslat
swap = ("Stop-Process -Name ControlManagerUI -Force -ErrorAction SilentlyContinue;"
        "Start-Sleep 2;"
        "Move-Item -LiteralPath '" + EXE + "' -Destination '" + EXE + ".v27yedek' -Force;"
        "Move-Item -LiteralPath '" + NEW + "' -Destination '" + EXE + "' -Force;"
        "Remove-Item -LiteralPath '" + NEW + ".part*' -Force -ErrorAction SilentlyContinue;"
        "Start-Process -FilePath '" + EXE + "' -WorkingDirectory '" + DIR + "'")
r = Z.call("sh", {"cmd": "powershell -NoProfile -Command \"" + swap + "\"", "timeout_ms": 60000}, timeout=120)
print("takas+baslatma cikisi:", (r.get("ret") or {}).get("exit"))

time.sleep(12)
# 5) banner + baglanti dogrula
r = Z.call("sh", {"cmd": "powershell -NoProfile -Command \"Get-Content '" + DIR + r"\ControlManagerUI.log' | Select-String 'v2.9.1 basladi','baglanti' | Select-Object -Last 2\"", "timeout_ms": 30000}, timeout=90)
print("=== LOG ===")
print(((r.get("ret") or {}).get("out") or "")[:400])
