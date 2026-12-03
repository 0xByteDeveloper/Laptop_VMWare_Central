#!/usr/bin/env python3
# readring.py — UI /api/log halkasini tmp dosyadan cozumle ve son op satirlarini goster
import sys, os, json, base64
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import zbxctl4 as Z

r = Z.call("fs.read", {"path": r"C:\ZaiBridgeFolder\tmp_log.json", "max": 280000}, timeout=120)
if r.get("err"):
    print("ERR:", r["err"]); sys.exit(1)
ret = r.get("ret") or {}
data = base64.b64decode(ret.get("b64", "")) if ret.get("b64") else b""
j = json.loads(data.decode("utf-8", "replace"))
text = j.get("text", "")
print("seq:", j.get("seq"), "metin:", len(text), "karakter")
# son op + x6 + Yol2 satirlarini ve son 12 satiri goster
lines = [l for l in text.splitlines() if l.strip()]
print("=== SON 26 SATIR (FILTRESIZ) ===")
for l in lines[-26:]:
    print(l[:200])
