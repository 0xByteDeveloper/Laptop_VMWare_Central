#!/usr/bin/env python3
# readlog.py — UI logunu fs.read ile oku (PowerShell'siz), kuyrugunu yazdir
import sys, os, json, base64
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import zbxctl4 as Z

r = Z.call("fs.read", {"path": r"C:\ZaiBridgeFolder\ControlManager\ControlManagerUI.log", "max": 1900000}, timeout=120)
if r.get("err"):
    print("ERR:", r["err"]); sys.exit(1)
ret = r.get("ret") or {}
data = base64.b64decode(ret.get("b64", "")) if ret.get("b64") else b""
txt = data.decode("utf-8", "replace")
print("toplam:", ret.get("size"), "bayt, okundu:", len(data), "truncated:", ret.get("truncated"))
tail = txt[-2600:]
print("=== SON KISIM ===")
print(tail)
