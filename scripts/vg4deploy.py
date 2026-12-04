#!/usr/bin/env python3
"""vg4deploy.py — vmxgate4.exe'yi köprü üzerinden 4 parça halinde PC'ye kurar.
Her parça fs.write (b64) → cmd copy /b birleştir → MD5 doğrula → parçaları sil."""
import json, subprocess, sys, time

ZBX_DIR = "/home/z/my-project/work/bridge_test"
PARTS = ["/tmp/vg4partaa", "/tmp/vg4partab", "/tmp/vg4partac", "/tmp/vg4partad"]
MD5 = "561fbb75b7ed94f15949657bce8b655a"
PC_DIR = r"C:\\ZaiBridgeFolder"

def zbx_sh(command, timeout=200):
    cmd = f'cd {ZBX_DIR} && ./zbx sh "{command}" {timeout*1000}'
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout+20)
    return r.stdout

def parse_json_out(raw):
    i = raw.find('{"')
    if i < 0:
        i = raw.find('{"exit"')
    if i < 0:
        raise ValueError('JSON yok: ' + raw[-120:].replace('\n', ' '))
    return json.loads(raw[i:])

def zbx_call_file(payload, timeout=110):
    # zbx call fs.write @dosya — buyuk payload'lar argv'e sigmaz, dosyadan okunur
    import os
    pf = "/tmp/vg4_payload.json"
    with open(pf, "w") as f:
        json.dump(payload, f)
    cmd = f'cd {ZBX_DIR} && ./zbx call fs.write @{pf} {timeout*1000}'
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout+20)
    return r.stdout

# 1) parçaları yaz
for n, p in enumerate(PARTS, 1):
    b64 = open(p + ".b64").read().strip()
    print(f'[{n}/4] parca yaziliyor ({len(b64)} b64)...')
    for attempt in range(3):
        try:
            raw = zbx_call_file({"path": f"{PC_DIR}\\\\vmg4.p{n}", "b64": b64})
            d = parse_json_out(raw)
            if d.get("bytes") == len(open(p, "rb").read()):
                print(f'    OK: {d.get("bytes")} bayt')
                break
            print('    bayt uyusmazligi:', d)
        except Exception as e:
            print(f'    deneme {attempt+1} hata: {e}; tekrar...')
            time.sleep(3)
    else:
        sys.exit(f'PARCA {n} YAZILAMADI')

# 2) birleştir
print('[birlestir] copy /b ...')
raw = zbx_sh(f"C:\\Windows\\System32\\cmd.exe /c copy /b {PC_DIR}\\vmg4.p1+{PC_DIR}\\vmg4.p2+{PC_DIR}\\vmg4.p3+{PC_DIR}\\vmg4.p4 {PC_DIR}\\vmxgate4.exe")
print('  copy cikti:', raw[-160:].replace('\n', ' ')[:140])

# 3) MD5 doğrula
print('[md5] dogrulaniyor...')
raw = zbx_sh(f"C:\\Windows\\System32\\certutil.exe -hashfile {PC_DIR}\\vmxgate4.exe MD5")
print('  certutil:', raw[-200:].replace('\n', ' ')[:180])
ok = MD5.lower() in raw.lower()
print('MD5 ESLESIYOR' if ok else 'MD5 YANLIS!')

# 4) parçaları sil
zbx_sh(f"C:\\Windows\\System32\\cmd.exe /c del {PC_DIR}\\vmg4.p1 {PC_DIR}\\vmg4.p2 {PC_DIR}\\vmg4.p3 {PC_DIR}\\vmg4.p4")
print('[temiz] parcalar silindi')
sys.exit(0 if ok else 1)
