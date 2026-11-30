#!/usr/bin/env python3
"""Tum mesaj iceriklerini messages/batch endpointinden cek."""
import json, urllib.request

data = json.load(open('/home/z/my-project/work/chat_raw.json'))
msgs = data['chat']['history']['messages']
ids = list(msgs.keys())
print("[*] fetching", len(ids), "message contents")

token = open('/home/z/my-project/work/.zai_token').read().strip()
req = urllib.request.Request(
    f"https://chat.z.ai/api/v1/chats/{data['id']}/messages/batch",
    data=json.dumps({'ids': ids}).encode(),
    headers={'Authorization': f'Bearer {token}',
             'Content-Type': 'application/json',
             'Accept': 'application/json'},
    method='POST')
with urllib.request.urlopen(req, timeout=60) as r:
    resp = json.load(r)
    print("[+] HTTP", r.status, "| keys in data:", len(resp.get('data', {})))

# icerikleri mesajlara geri yaz
for mid, blk in resp.get('data', {}).items():
    if mid in msgs:
        msgs[mid]['content_blocks'] = blk
json.dump(data, open('/home/z/my-project/work/chat_full.json', 'w'), ensure_ascii=False, indent=1)
print("[+] saved chat_full.json")
# ozet: hangisi kac blok dondu
for mid in ids:
    n = len(resp.get('data', {}).get(mid, []) or [])
    print(f"  {mid[:8]} {msgs[mid]['role']:<9} blocks: {n}")
