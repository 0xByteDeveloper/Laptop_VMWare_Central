#!/usr/bin/env python3
# readvmwlog.py — konuk VM'in vmware.log kuyrugunu fs.read ile oku
import sys, os, json, base64
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import zbxctl4 as Z

r = Z.call("fs.read", {"path": r"C:\Users\Admin\Documents\Virtual Machines\Clone of Admib\vmware.log", "max": 1900000}, timeout=120)
ret = r.get("ret") or {}
data = base64.b64decode(ret.get("b64", "")) if ret.get("b64") else b""
txt = data.decode("utf-8", "replace")
print("toplam:", ret.get("size"), "okundu:", len(data))
print("=== SON 30 SATIR ===")
for line in txt.splitlines()[-30:]:
    print(line[:150])
