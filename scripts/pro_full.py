#!/usr/bin/env python3
# pro_full.py — pro_out.txt'in TAMAMINI oku, istatistik + son N satir
import sys, os, json, base64
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import zbxctl4 as Z

tailn = int(sys.argv[1]) if len(sys.argv) > 1 else 30
r = Z.call("fs.read", {"path": r"C:\ZaiBridgeFolder\ControlManager\pro_out.txt",
                       "max": int(os.environ.get("PRO_OUT_MAX", "2000000"))}, timeout=120)
if r.get("err"):
    print("ERR:", r["err"]); sys.exit(1)
ret = r.get("ret") or {}
data = base64.b64decode(ret.get("b64", "")) if ret.get("b64") else b""
txt = data.decode("utf-8", "replace")
lines = [l for l in txt.replace("\r", "").splitlines() if l.strip()]
print(f"### boyut={len(data)} satir={len(lines)} ilk='{lines[0][:60] if lines else ''}'")
for l in lines[-tailn:]:
    print(l[:150])
