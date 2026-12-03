#!/usr/bin/env python3
# swap_start_v27.py — UI durdur, exe degistir (yedekle), parcalari temizle, UI baslat, log dogrula
import sys, os, json, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import zbxctl4 as Z

DIR = r"C:\ZaiBridgeFolder\ControlManager"
EXE = DIR + r"\ControlManagerUI.exe"
NEW = DIR + r"\ControlManagerUI.exe.new"

swap = (
  "Stop-Process -Name ControlManagerUI -Force -ErrorAction SilentlyContinue;"
  "Start-Sleep 2;"
  "Move-Item -LiteralPath '" + EXE + "' -Destination '" + EXE + ".v26yedek' -Force;"
  "Move-Item -LiteralPath '" + NEW + "' -Destination '" + EXE + "' -Force;"
  "Remove-Item -LiteralPath '" + DIR + r"\ControlManagerUI.exe.new.part*' -Force -ErrorAction SilentlyContinue;"
  "(Get-Item -LiteralPath '" + EXE + "').Length"
)
r = Z.call("sh", {"cmd": "powershell -NoProfile -Command \"" + swap + "\"", "timeout_ms": 60000}, timeout=120)
print("degis tokus sonrasi exe boyutu:", ((r.get("ret") or {}).get("out") or "").strip()[:40])

r = Z.call("sh", {"cmd": "powershell -NoProfile -Command \"Start-Process -FilePath '" + EXE + "' -WorkingDirectory '" + DIR + "'\"", "timeout_ms": 30000}, timeout=90)
print("baslatildi:", (r.get("ret") or {}).get("exit"))

time.sleep(12)
r = Z.call("sh", {"cmd": "powershell -NoProfile -Command \"Get-Content '" + DIR + r"\ControlManagerUI.log' -Tail 10\"", "timeout_ms": 30000}, timeout=90)
print("=== UI LOG SON 10 ===")
print(((r.get("ret") or {}).get("out") or "")[:1400])
