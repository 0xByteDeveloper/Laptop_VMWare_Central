#!/usr/bin/env python3
# vmxgate3.exe + vmxgate3.dll (v1.3) dagitimi: 90KB chunk'lar + copy /b + MD5
import base64, subprocess, json, sys, hashlib

Z = "/home/z/my-project/scripts/zb.sh"
CWD = None
CH = 92160
FILES = [
    ("/home/z/my-project/vmxgate/bin/vmxgate3.exe", "C:\\ZaiBridgeFolder\\vmxgate3.exe"),
    ("/home/z/my-project/vmxgate/bin/vmxgate3.dll", "C:\\ZaiBridgeFolder\\vmxgate3.dll"),
]

def zbx(*args, timeout=180):
    r = subprocess.run([Z] + list(args), capture_output=True, text=True, timeout=timeout)
    return r.returncode, r.stdout.strip(), r.stderr.strip()

partIdx = 0
usedParts = []
for src, dst in FILES:
    data = open(src, "rb").read()
    md5 = hashlib.md5(data).hexdigest()
    parts = [data[i:i+CH] for i in range(0, len(data), CH)]
    base = partIdx
    for i, p in enumerate(parts):
        b64 = base64.b64encode(p).decode()
        args = json.dumps({"path": f"C:\\ZaiBridgeFolder\\.zv{base+i}", "b64": b64})
        rc, out, err = zbx("call", "fs.write", args)
        print(f"  {dst} parca {i}: rc={rc} {out[:60]}")
        if rc != 0: print("HATA:", err[:200]); sys.exit(1)
        usedParts.append(f"C:\\ZaiBridgeFolder\\.zv{base+i}")
    joined = "+".join(usedParts)
    usedParts = []
    rc, out, err = zbx("sh", f"C:\\Windows\\System32\\cmd.exe /c copy /b {joined} {dst}")
    if '"exit":0' not in out: print("birlestirme HATA:", out[:200]); sys.exit(1)
    rc, out, err = zbx("sh", f"C:\\Windows\\System32\\certutil.exe -hashfile {dst} MD5")
    ok = md5.lower() in out.lower()
    print(f"{dst}: MD5 {'DOGRU' if ok else 'HATALI!'} (beklenen {md5})")
    if not ok: sys.exit(1)
    partIdx = base + len(parts)

# parca artiklarini temizle
rc, out, err = zbx("sh", "C:\\Windows\\System32\\cmd.exe /c del C:\\ZaiBridgeFolder\\.zv*")
print("TAMAM: vmxgate3 dagitildi ve dogrulandi")
