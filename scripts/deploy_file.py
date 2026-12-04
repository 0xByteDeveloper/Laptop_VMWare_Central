#!/usr/bin/env python3
"""deploy_file.py <lokal_dosya> <PC_yolu> — köprü üzerinden dosya dağıt.
Parçalar (110KB) fs.write ile yazılır → copy /b birleştir → MD5 doğrula → temizle."""
import json, subprocess, sys, time, hashlib, os

LOCAL = sys.argv[1]
PC = sys.argv[2]
ZBX_DIR = "/home/z/my-project/work/bridge_test"
CHUNK = 110000
md5 = hashlib.md5(open(LOCAL, "rb").read()).hexdigest()
size = os.path.getsize(LOCAL)
parts = []
data = open(LOCAL, "rb").read()
for i in range(0, size, CHUNK):
    parts.append(data[i:i+CHUNK])
print(f'{LOCAL} ({size} bayt, {len(parts)} parca, md5={md5}) -> {PC}')

def zbx_call_file(payload, timeout=110):
    pf = "/tmp/deploy_payload.json"
    with open(pf, "w") as f:
        json.dump(payload, f)
    cmd = f'cd {ZBX_DIR} && ./zbx call fs.write @{pf} {timeout*1000}'
    return subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout+20).stdout

def zbx_sh(command, timeout=200):
    cmd = f'cd {ZBX_DIR} && ./zbx sh "{command}" {timeout*1000}'
    return subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout+20).stdout

def parse(raw):
    i = raw.find('{"')
    if i < 0: i = raw.find('{"exit"')
    if i < 0: raise ValueError('JSON yok: ' + raw[-100:].replace('\n', ' '))
    return json.loads(raw[i:])

for n, p in enumerate(parts, 1):
    import base64
    b64 = base64.b64encode(p).decode()
    for attempt in range(3):
        try:
            d = parse(zbx_call_file({"path": f"{PC}.p{n}", "b64": b64}))
            if d.get("bytes") == len(p):
                print(f'  [{n}/{len(parts)}] {len(p)} bayt OK'); break
            raise ValueError(f'bayt uyusmazligi: {d}')
        except Exception as e:
            print(f'  [{n}/{len(parts)}] deneme {attempt+1} hata: {e}')
            time.sleep(3)
    else:
        sys.exit(f'PARCA {n} YAZILAMADI')

catlist = "+".join(f"{PC}.p{n}" for n in range(1, len(parts)+1))
zbx_sh(f"C:\\Windows\\System32\\cmd.exe /c copy /b {catlist} {PC}")
raw = zbx_sh(f"C:\\Windows\\System32\\certutil.exe -hashfile {PC} MD5")
ok = md5.lower() in raw.lower()
print('MD5 ESLESIYOR' if ok else f'MD5 YANLIS! (beklenen {md5})')
zbx_sh(" ".join([f"C:\\Windows\\System32\\cmd.exe /c del {PC}.p{n}" for n in range(1, len(parts)+1)]).replace("del C", "del C").replace(" C:\\", " C:\\"))
# del komutu: tum parcalari tek cmd'de sil
zbx_sh("C:\\Windows\\System32\\cmd.exe /c del " + " ".join(f"{PC}.p{n}" for n in range(1, len(parts)+1)))
sys.exit(0 if ok else 1)
