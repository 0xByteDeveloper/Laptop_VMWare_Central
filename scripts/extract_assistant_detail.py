#!/usr/bin/env python3
"""Assistant mesajlarindaki text bloklari + arac cagrilari ozetle."""
import json

records = json.load(open('/home/z/my-project/work/records.json'))
out = []

def emit_block(b, keep_text=200000):
    t = b.get('type')
    if t == 'text':
        out.append('\n[TEXT]\n' + str(b.get('text', ''))[:keep_text])
    elif t == 'thinking':
        th = str(b.get('thinking', ''))
        out.append(f'\n[THINKING {len(th)} chars, ilk 2500]\n' + th[:2500])
    elif t in ('tool', 'tool_call', 'function'):
        inp = b.get('input', b.get('arguments', {}))
        o = b.get('output', b.get('result', ''))
        os = o if isinstance(o, str) else json.dumps(o, ensure_ascii=False)
        out.append(f"\n[TOOL {b.get('name','?')}] INPUT: {json.dumps(inp, ensure_ascii=False)[:2500]}")
        out.append(f"OUTPUT({len(os)}): {os[:3500]}")
    else:
        out.append(f'\n[{t}] ' + json.dumps(b, ensure_ascii=False)[:600])

for mid, r in sorted(records.items(), key=lambda kv: kv[1].get('timestamp') or 0):
    if r.get('role') != 'assistant':
        continue
    out.append('\n' + '#' * 100)
    out.append(f"### ASSISTANT {mid[:8]} ts={r.get('timestamp')}")
    cb = r.get('content_blocks') or []
    for b in cb:
        emit_block(b)

text = '\n'.join(out)
open('/home/z/my-project/work/assistant_detail.txt', 'w').write(text)
print("[+] saved, chars:", len(text))
