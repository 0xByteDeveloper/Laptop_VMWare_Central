#!/usr/bin/env python3
"""chat.z.ai sohbetini parentId/childrenIds agacina gore siralayip okunabilir cikar."""
import json

data = json.load(open('/home/z/my-project/work/chat_raw.json'))
msgs = data['chat']['history']['messages']
other = {k: v for k, v in data['chat']['history'].items() if k != 'messages'}
print("HISTORY KEYS:", list(data['chat']['history'].keys()))
print("OTHER KEYS:", {k: type(v).__name__ for k, v in other.items()})
for k, v in other.items():
    s = json.dumps(v, ensure_ascii=False)
    print(f"--- {k} ---")
    print(s[:2000])

# kokleri bul
child_ids = set()
for m in msgs.values():
    for c in m.get('childrenIds', []):
        child_ids.add(c)
roots = [m for m in msgs.values() if m['id'] not in child_ids]
roots.sort(key=lambda m: m.get('timestamp', 0))
print("\nROOT COUNT:", len(roots))

out = []
def walk(mid, depth=0):
    m = msgs.get(mid)
    if not m:
        out.append(f"{'>'*(depth+1)} [MISSING {mid}]")
        return
    role = m.get('role', '?')
    ts = m.get('timestamp', 0)
    out.append(f"\n{'='*90}\n{'#'*2} [{role}] ts={ts} id={m['id'][:8]}")
    for key in m:
        if key in ('id', 'parentId', 'childrenIds', 'role', 'timestamp'):
            continue
        v = m[key]
        s = v if isinstance(v, str) else json.dumps(v, ensure_ascii=False)
        out.append(f"  --- {key} ({len(s)} chars) ---")
        out.append(s)
    for c in m.get('childrenIds', []):
        walk(c, depth + 1)

for r in roots:
    walk(r['id'])

text = "\n".join(out)
open('/home/z/my-project/work/chat_readable.txt', 'w').write(text)
print("[+] saved chat_readable.txt, chars:", len(text))
