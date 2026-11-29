#!/usr/bin/env python3
# ============================================================================
# deploy_vmxgate.py — vmxgate.exe + vmxgate.dll'i zbx köprüsü üzerinden
# PC'deki C:\ZaiBridgeFolder'a yükler (fs.write b64 + @dosya arg), boyut
# doğrular, uyumsuzsa tekrar dener.
# Kullanım: python3 deploy_vmxgate.py [--check-only]
# ============================================================================
import base64, json, subprocess, sys, os, tempfile

ZBX = "/home/z/my-project/zbx4_work/zbx4_kit/src/build/zbx"
CFG = "/home/z/my-project/zbx4_work/zbx4_kit/zbx_config.json"
BIN = "/home/z/my-project/vmxgate/bin"
DEST = "C:\\ZaiBridgeFolder"

def zbx_call(cmd, args, wait=90000):
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        json.dump(args, f)
        tmp = f.name
    try:
        r = subprocess.run([ZBX, "--config", CFG, "call", cmd, "@" + tmp],
                           capture_output=True, text=True, timeout=wait + 30)
    finally:
        os.unlink(tmp)
    return r.stdout.strip(), r.stderr.strip()

def remote_size(name):
    out, err = zbx_call("fs.ls", {"path": DEST})
    try:
        j = json.loads(out)
        for e in j["entries"]:
            if e["name"] == name:
                return e["size"]
    except Exception:
        pass
    return None

def deploy_file(name, tries=4):
    data = open(os.path.join(BIN, name), "rb").read()
    for t in range(tries):
        out, err = zbx_call("fs.write", {"path": DEST + "\\" + name, "b64": base64.b64encode(data).decode()})
        ok = ('"bytes":%d' % len(data)) in out.replace(" ", "")
        print(f"[deploy] {name}: {len(data)} bayt (deneme {t+1}) -> {'OK' if ok else 'HATA ' + (out or err)[:120]}")
        if ok:
            rs = remote_size(name)
            if rs == len(data):
                print(f"[dogrula] {name}: PC'de {rs} bayt == beklenen")
                return True
            print(f"[dogrula] {name}: PC'de {rs} != {len(data)} — tekrar")
    return False

def check():
    out, err = zbx_call("fs.ls", {"path": DEST})
    print("[check]", out or err)

if __name__ == "__main__":
    if "--check-only" not in sys.argv:
        ok1 = deploy_file("vmxgate.dll")
        ok2 = deploy_file("vmxgate.exe")
        if not (ok1 and ok2):
            sys.exit(1)
    check()
