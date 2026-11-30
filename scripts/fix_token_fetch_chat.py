#!/usr/bin/env python3
"""chat.z.ai JWT'sini payload düzeltmesiyle yeniden oluştur ve sohbeti indir."""
import base64, json, sys, urllib.request, datetime

raw = open('/home/z/my-project/work/.zai_token').read().strip()
h, p, s = raw.split('.')

def dec(x: str) -> bytes:
    return base64.urlsafe_b64decode(x + '=' * (-len(x) % 4))

def enc(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip('=')

payload = json.loads(dec(p))

# Heredoc'ta yapılan yazım hatası: id '59b5c07...' olmus; gercek user id
# sunucunun 200 dondugu cevaptaki '5d9b5c07-2209-4b92-8f09-ec3c4897f3d3'.
print("[*] decoded payload:", json.dumps(payload, separators=(',', ':'), sort_keys=True))

# Round-trip kontrolu: ayni JSON tekrar encode edildiginde base64 birebir tutmali
rt = enc(json.dumps(payload, separators=(',', ':'), sort_keys=True).encode())
print("[*] round-trip payload == original payload:", rt == p)

if payload.get('id', '').count('-') != 4:
    fixed = dict(payload)
    fixed['id'] = '5d9b5c07-2209-4b92-8f09-ec3c4897f3d3'
    newp = enc(json.dumps(fixed, separators=(',', ':'), sort_keys=True).encode())
    token = h + '.' + newp + '.' + s
else:
    token = raw

open('/home/z/my-project/work/.zai_token_fixed', 'w').write(token)
print("[*] now:", datetime.datetime.utcnow().isoformat(), "UTC")
print("[*] iat :", datetime.datetime.utcfromtimestamp(payload['iat']).isoformat())
print("[*] exp :", datetime.datetime.utcfromtimestamp(payload['exp']).isoformat())

# Sohbeti indir
chat_id = '9534b460-6487-4c7f-b98d-553196ec5bb8'
req = urllib.request.Request(
    f'https://chat.z.ai/api/v1/chats/{chat_id}',
    headers={'Authorization': f'Bearer {token}', 'User-Agent': 'Mozilla/5.0'})
try:
    with urllib.request.urlopen(req, timeout=60) as r:
        data = r.read()
        print("[+] HTTP", r.status, "bytes:", len(data))
        open('/home/z/my-project/work/chat_raw.json', 'wb').write(data)
except urllib.error.HTTPError as e:
    print("[-] HTTP", e.code, e.read()[:300])
    sys.exit(1)
