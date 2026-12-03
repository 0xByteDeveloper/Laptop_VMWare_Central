#!/usr/bin/env python3
# push_zbx4.py — zbx4 fs.write ile PC'ye dosya it (b64, tek parça) + boyut doğrula
import sys, os, base64, json
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import zbxctl4 as Z

local, remote = sys.argv[1], sys.argv[2]
data = open(local, "rb").read()
b64 = base64.b64encode(data).decode("ascii")
print("yerel boyut:", len(data), "b64:", len(b64))
r = Z.call("fs.write", {"path": remote, "b64": b64}, timeout=240)
if r.get("err"):
    print("ERR:", r["err"]); sys.exit(1)
ret = r.get("ret") or {}
print("PC yanıtı:", json.dumps(ret, ensure_ascii=False))
ok = int(ret.get("bytes", -1)) == len(data)
print("BOYUT DOGRULAMA:", "OK" if ok else "HATA")
sys.exit(0 if ok else 1)
