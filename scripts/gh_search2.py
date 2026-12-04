#!/usr/bin/env python3
"""GitHub tur 2: hedefli sorgular + bilinen projelerin dogrulamasi."""
import json, urllib.request, urllib.parse, time

GH = open('/home/z/my-project/work/.gh_token').read().strip()

def api(url):
    req = urllib.request.Request(url, headers={
        'Authorization': f'Bearer {GH}', 'Accept': 'application/vnd.github+json'})
    for attempt in range(3):
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return json.load(r)
        except Exception as e:
            if attempt == 2:
                return {'_err': str(e)}
            time.sleep(3)

def search(q, n=8):
    res = api(f"https://api.github.com/search/repositories?q={urllib.parse.quote(q)}&per_page={n}&sort=stars&order=desc")
    out = []
    for it in res.get('items', []):
        out.append({'full_name': it['full_name'], 'stars': it['stargazers_count'],
                    'lang': it.get('language'), 'desc': (it.get('description') or '')[:200],
                    'url': it['html_url'], 'updated': (it.get('pushed_at') or '')[:10]})
    return res.get('total_count'), out

queries = [
    'vmem',
    'vmware-vmx',
    'libvmi',
    'drakvuf',
    'MemProcFS',
    'leechcore',
    'hvpp hypervisor',
    'hyperdbg',
    'panda dynamic binary instrumentation',
    'pyvmidbg',
    'libmicrovmi',
    'volatility memory forensics windows',
    'vmw_backdoor',
    'vmware backdoor',
    'vmci vmware',
    'topic:virtual-machine-introspection',
    'topic:memory-forensics',
    '"trap frame" hijack windows',
    'apc injection kernel windows',
    '"user apc" queue injection',
    'vmi "call function" guest',
    'vmrun guest operations',
    'open-vm-tools',
    'vmware escape CVE',
    'anti-vm detection vmware',
    'qemu introspection hook',
    'hvmi',
    'vmprobe',
    'virtuoso introspection',
    'process memory read write windows driver',
]

all_results = {}
for q in queries:
    total, items = search(q)
    all_results[q] = {'total': total, 'items': items}
    print(f"\n### {q}  (total={total})")
    for i in items[:6]:
        print(f"  {i['stars']:>6}* {i['full_name']} [{i['lang']}] — {i['desc'][:100]}")
    time.sleep(1.5)

json.dump(all_results, open('/home/z/my-project/work/gh_research2.json', 'w'), ensure_ascii=False, indent=1)
print("\n[+] saved gh_research2.json")
