#!/usr/bin/env python3
"""reasoning + tool_calls bloklarini duzgun ayristir."""
import json

records = json.load(open('/home/z/my-project/work/records.json'))
out = []

def emit(b):
    t = b.get('type')
    c = b.get('content')
    if t == 'text':
        out.append('\n[TEXT]\n' + str(c)[:300000]); return
    if t == 'reasoning':
        out.append(f'\n[REASONING]\n{str(c)[:12000]}'); return
    if t == 'tool_calls':
        for call in (c or []):
            fn = call.get('function', {})
            name = fn.get('name', '?')
            args = fn.get('arguments', '')
            out.append(f'\n[CALL {name}] {str(args)[:4000]}')
        return
    if t == 'response':
        rc = b.get('response', {})
        for ch in rc.get('content', []):
            emit(ch)
        return
    out.append(f'\n[{t}] ' + json.dumps(b, ensure_ascii=False)[:3000])

for mid, r in sorted(records.items(), key=lambda kv: kv[1].get('timestamp') or 0):
    out.append('\n' + '#' * 110)
    out.append(f"### MSG {mid[:8]} role={r.get('role')} ts={r.get('timestamp')}")
    if r.get('role') == 'user':
        out.append(str(r.get('content'))[:8000])
        continue
    for b in (r.get('content_blocks') or []):
        emit(b)

text = '\n'.join(out)
open('/home/z/my-project/work/assistant_full.txt', 'w').write(text)
print("[+] saved assistant_full.txt chars:", len(text))
