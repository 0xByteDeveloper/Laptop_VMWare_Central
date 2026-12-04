#!/usr/bin/env python3
"""Assistant content_blocks dahil tam transkript."""
import json, urllib.request

data = json.load(open('/home/z/my-project/work/chat_raw.json'))
msgs = data['chat']['history']['messages']
token = open('/home/z/my-project/work/.zai_token').read().strip()
chat_id = data['id']

def fetch_batch(ids):
    req = urllib.request.Request(
        f"https://chat.z.ai/api/v1/chats/{chat_id}/messages/batch",
        data=json.dumps({'ids': ids}).encode(),
        headers={'Authorization': f'Bearer {token}',
                 'Content-Type': 'application/json', 'Accept': 'application/json'},
        method='POST')
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r)['data']

# 10'arlik zincirler halinde hepsini cek
all_ids = list(msgs.keys())
records = {}
for i in range(0, len(all_ids), 10):
    batch = fetch_batch(all_ids[i:i+10])
    records.update(batch)

print("[*]", len(records), "kayit alindi")
with_content = sum(1 for r in records.values() if r.get('content') or r.get('content_blocks'))
print("[*] icerikli:", with_content)
json.dump(records, open('/home/z/my-project/work/records.json', 'w'), ensure_ascii=False, indent=1)

def blocks_to_text(cb):
    """content_blocks listesini okunabilir metne cevir."""
    if cb is None:
        return None
    if isinstance(cb, str):
        return cb
    parts = []
    for b in cb:
        if not isinstance(b, dict):
            parts.append(str(b)); continue
        t = b.get('type')
        if t == 'text':
            parts.append(b.get('text', ''))
        elif t == 'thinking':
            parts.append("[DUSUNME] " + b.get('thinking', '')[:400])
        elif t in ('tool', 'tool_call'):
            parts.append(f"[ARAC {b.get('name','?')}] input: {json.dumps(b.get('input', b.get('arguments', {})), ensure_ascii=False)[:600]}\n"
                         f"  output: {str(b.get('output', b.get('result', '')))[:800]}")
        elif t == 'image':
            parts.append(f"[RESIM {str(b.get('url',''))[:120]}]")
        else:
            parts.append(f"[{t}] {json.dumps(b, ensure_ascii=False)[:400]}")
    return "\n".join(parts)

out = [f"CHAT: {data.get('title')}  (id={chat_id})", "MODEL: " + str(data['chat'].get('models')), "=" * 100]
ids = sorted(records, key=lambda k: records[k].get('timestamp') or 0)
for mid in ids:
    r = records[mid]
    role = r.get('role', '?')
    out.append(f"\n{'=' * 100}")
    out.append(f"[{role.upper()}] ts={r.get('timestamp')} id={mid[:8]} model={r.get('model')}")
    out.append("-" * 100)
    txt = r.get('content') or blocks_to_text(r.get('content_blocks'))
    out.append(txt if txt else "(icerik yok)")
    if r.get('files'):
        out.append("FILES: " + json.dumps(r['files'], ensure_ascii=False)[:300])

text = "\n".join(out)
open('/home/z/my-project/work/chat_transcript.txt', 'w').write(text)
print("[+] transcript:", len(text), "chars")
