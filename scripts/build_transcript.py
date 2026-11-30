#!/usr/bin/env python3
"""chat_full.json'dan kronolojik okunabilir transkript uret."""
import json

data = json.load(open('/home/z/my-project/work/chat_full.json'))
msgs = data['chat']['history']['messages']

# mesaj nesneleri: content_blocks icinde asil kayit var
records = {}
for mid, m in msgs.items():
    cb = m.get('content_blocks')
    if isinstance(cb, dict):
        records[mid] = cb
    else:
        records[mid] = m

out = [f"CHAT: {data.get('title')}  (id={data['id']})",
       f"MODEL: {data['chat'].get('models')}", "=" * 100]

# kronolojik sira
ids = sorted(records, key=lambda k: records[k].get('timestamp') or records[k].get('created_at') or 0)
for mid in ids:
    r = records[mid]
    role = r.get('role', '?')
    ts = r.get('timestamp') or r.get('created_at')
    content = r.get('content')
    files = r.get('files')
    model = r.get('model') or r.get('model_name')
    out.append(f"\n{'=' * 100}")
    out.append(f"[{role.upper()}] ts={ts} id={mid[:8]} model={model}")
    out.append("-" * 100)
    if content:
        out.append(str(content))
    else:
        out.append("(content yok / null)")
        if files:
            out.append("FILES: " + json.dumps(files, ensure_ascii=False)[:500])

text = "\n".join(out)
open('/home/z/my-project/work/chat_transcript.txt', 'w').write(text)
print("[+] saved chat_transcript.txt, chars:", len(text))
print("[*] roles:", [(mid[:8], records[mid].get('role'), bool(records[mid].get('content'))) for mid in ids])
