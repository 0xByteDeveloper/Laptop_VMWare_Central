#!/usr/bin/env python3
"""ChatGPT export formatindaki forum tartismasini okunur hale getir."""
import json

d = json.load(open('/home/z/my-project/work/forum_tartisma_full.json'))
m = d.get('mapping') or {}
nodes = []
for k, v in m.items():
    if not isinstance(v, dict):
        continue
    msg = v.get('message') or {}
    if not msg:
        continue
    role = (msg.get('author') or {}).get('role')
    ct = msg.get('create_time') or 0
    parts = ((msg.get('content') or {}).get('parts') or [])
    text = "\n".join(str(p) for p in parts if isinstance(p, str))
    if not text:
        # tool_icerikli mesajlar da olabilir
        ct2 = (msg.get('content') or {}).get('content_type')
        if ct2 and ct2 != 'text':
            text = f"({ct2})"
    nodes.append((ct, role, text, msg.get('metadata', {})))

nodes.sort(key=lambda n: n[0])
out = [f"TITLE: {d.get('title')}", "=" * 100]
for ct, role, text, meta in nodes:
    if role in ('system', 'tool') and not text.strip():
        continue
    out.append(f"\n{'=' * 100}\n[{role}] t={ct}")
    out.append(text[:12000])

text = "\n".join(out)
open('/home/z/my-project/work/forum_transcript.txt', 'w').write(text)
print("[+] saved forum_transcript.txt chars:", len(text))
print("roles:", {})
for ct, role, text, meta in nodes[:40]:
    print(f"  t={ct} [{role}] {text[:80]!r}")
