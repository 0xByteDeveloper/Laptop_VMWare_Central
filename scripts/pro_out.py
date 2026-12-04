#!/usr/bin/env python3
# pro_out.py — PC'deki pro_out.txt / pro_err.txt dosyasini ham fs.read ile oku
import sys, os, json, base64
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import zbxctl4 as Z

which = sys.argv[1] if len(sys.argv) > 1 else "out"
tail = int(sys.argv[2]) if len(sys.argv) > 2 else 26
p = r"C:\ZaiBridgeFolder\ControlManager\pro_%s.txt" % which
r = Z.call("fs.read", {"path": p, "max": int(__import__("os").environ.get("PRO_OUT_MAX", "2000000"))}, timeout=120)
if r.get("err"):
    print("ERR:", r["err"]); sys.exit(1)
ret = r.get("ret") or {}
data = base64.b64decode(ret.get("b64", "")) if ret.get("b64") else b""
txt = data.decode("utf-8", "replace")
lines = [l for l in txt.replace("\r", "").splitlines() if l.strip()]
for l in lines[-tail:]:
    print(l[:150])
