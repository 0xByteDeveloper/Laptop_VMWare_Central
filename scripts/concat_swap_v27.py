#!/usr/bin/env python3
# concat_swap_v27.py — parcalari PC'de birlestir, MD5 dogrula, UI'yi durdurup exe'yi degistir, yeniden baslat
import sys, os, json
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import zbxctl4 as Z

DIR = r"C:\ZaiBridgeFolder\ControlManager"
NEW = DIR + r"\ControlManagerUI.exe.new"
EXE = DIR + r"\ControlManagerUI.exe"
LOCAL_MD5 = "88568e9b3fa7320c8bebadb12f8ddeed"
LOCAL_LEN = 848083

# 1) birlestir (PowerShell, binary-safe)
concat = (
  "$parts = Get-ChildItem -Path '" + NEW + ".part*' | Sort-Object Name;"
  "$buf = New-Object System.IO.MemoryStream;"
  "foreach ($p in $parts) { $b = [IO.File]::ReadAllBytes($p.FullName); $buf.Write($b, 0, $b.Length) };"
  "[IO.File]::WriteAllBytes('" + NEW + "', $buf.ToArray());"
  "(Get-FileHash -Algorithm MD5 '" + NEW + "').Hash;"
  "(Get-Item '" + NEW + "').Length"
)
r = Z.call("sh", {"cmd": "powershell -NoProfile -Command \"" + concat + "\"", "timeout_ms": 120000}, timeout=180)
out = ((r.get("ret") or {}).get("out") or "").replace("\r", "").strip()
print("PC cikti:", out[:100])
lines = [x.strip() for x in out.splitlines() if x.strip()]
rmd5 = lines[0].upper() if lines else "?"
try:
    rlen = int(lines[1])
except Exception:
    rlen = -1
print("PC md5:", rmd5, "boyut:", rlen, "| beklenen:", LOCAL_MD5, LOCAL_LEN)
if rmd5 != LOCAL_MD5 or rlen != LOCAL_LEN:
    print("DOGRULAMA HATASI — degis tokus IPTAL")
    sys.exit(1)
print("MD5+boyut DOGRULANDI")

# 2) UI durdur + swap + temizle
swap = (
  "Stop-Process -Name ControlManagerUI -Force -ErrorAction SilentlyContinue;"
  "Start-Sleep 2;"
  "Move-Item '" + EXE + "' '" + EXE + ".v26yedek' -Force;"
  "Move-Item '" + NEW + "' '" + EXE + "' -Force;"
  "Remove-Item '" + NEW + ".part*' -Force -ErrorAction SilentlyContinue;"
  "'UI kapandi, degisti'"
)
r = Z.call("sh", {"cmd": "powershell -NoProfile -Command \"" + swap + "\"", "timeout_ms": 60000}, timeout=120)
print("degis tokus:", ((r.get("ret") or {}).get("out") or "").strip()[:80])

# 3) UI yeniden baslat + banner dogrula
start = "Start-Process -FilePath '" + EXE + "' -WorkingDirectory '" + DIR + "'"
r = Z.call("sh", {"cmd": "powershell -NoProfile -Command \"" + start + "\"", "timeout_ms": 30000}, timeout=90)
print("baslatma:", json.dumps((r.get("ret") or {}).get("exit", "?")))

import time
time.sleep(10)
tail = "Get-Content '" + DIR + r"\ControlManagerUI.log' -Tail 8"
r = Z.call("sh", {"cmd": "powershell -NoProfile -Command \"" + tail + "\"", "timeout_ms": 30000}, timeout=90)
print("=== UI LOG SON 8 ===")
print(((r.get("ret") or {}).get("out") or "")[:1200])
