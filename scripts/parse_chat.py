#!/usr/bin/env python3
"""chat.z.ai sohbetini okunabilir formatta cikar."""
import json

data = json.load(open('/home/z/my-project/work/chat_raw.json'))
msgs = data['chat']['history']['messages']

print("TITLE:", data.get('title'))
print("MODEL:", data['chat'].get('models'))
print("MSG COUNT:", len(msgs))
print("=" * 100)

def walk(node, depth=0):
    out = []
    mid = node.get('id', '?')
    role = node.get('role', '?')
    print(f"\n{'#' * (depth + 1)} [{role}] (id={mid[:8]})")
    for c in node.get('content', []):
        ctype = c.get('type', '?')
        if ctype == 'text':
            print(f"  --- text ({len(c.get('text',''))} chars) ---")
            print(c.get('text', ''))
        elif ctype == 'tool':
            inp = c.get('input', {})
            out = c.get('output', '')
            print(f"  --- TOOL {c.get('name','?')} ---")
            print("  INPUT:", json.dumps(inp, ensure_ascii=False)[:1500])
            o = out if isinstance(out, str) else json.dumps(out, ensure_ascii=False)
            print("  OUTPUT:", o[:2000])
        elif ctype == 'thinking':
            print(f"  --- thinking ({len(c.get('thinking',''))} chars) (suppressed) ---")
        elif ctype == 'image':
            print(f"  --- image {c.get('url','')[:100]} ---")
        else:
            print(f"  --- {ctype}: {json.dumps(c, ensure_ascii=False)[:300]} ---")
    for ch in node.get('children', []):
        walk(ch, depth + 1)

# messages dict: id -> msg; find roots (messages not in any children)
kids = set()
for m in msgs.values():
    for ch in m.get('children', []):
        kids.add(ch['id'] if isinstance(ch, dict) else ch)
roots = [m for m in msgs.values() if m['id'] not in kids]

json.dump(data, open('/home/z/my-project/work/chat_pretty.json', 'w'), ensure_ascii=False, indent=1)
for r in roots:
    walk(r)
