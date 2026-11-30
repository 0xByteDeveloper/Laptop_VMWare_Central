#!/usr/bin/env python3
"""GitHub search API ile VMware host->guest kontrol projelerini ara."""
import json, urllib.request, urllib.parse, time

GH = open('/home/z/my-project/work/.gh_token').read().strip()

def gh_search(kind, query, extra=""):
    url = (f"https://api.github.com/search/{kind}?q={urllib.parse.quote(query)}"
           f"&per_page=10&sort=stars&order=desc{extra}")
    req = urllib.request.Request(url, headers={
        'Authorization': f'Bearer {GH}', 'Accept': 'application/vnd.github+json'})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return json.load(r)
    except Exception as e:
        return {'error': str(e), 'items': []}

queries = [
    ('repositories', 'vmware-vmx memory'),
    ('repositories', '.vmem parser memory forensics'),
    ('repositories', 'virtual machine introspection windows'),
    ('repositories', 'libvmi drakvuf'),
    ('repositories', 'vmware backdoor hypervisor'),
    ('repositories', 'KTRAP_FRAME'),
    ('repositories', 'EPROCESS scan physical memory windows'),
    ('repositories', 'vmrun vmware automation'),
    ('repositories', 'VMware VIX guest control'),
    ('repositories', 'hypervisor introspection memory read write'),
    ('repositories', 'qemu guest memory introspection GDB'),
    ('repositories', 'windows kernel introspection process hidden'),
    ('repositories', 'vmx memory monitor vmware workstation'),
    ('repositories', 'MQTT remote control windows agent C++'),
]

out = {}
for kind, q in queries:
    res = gh_search(kind, q)
    items = []
    for it in res.get('items', []):
        items.append({
            'full_name': it['full_name'],
            'stars': it['stargazers_count'],
            'lang': it.get('language'),
            'desc': (it.get('description') or '')[:180],
            'url': it['html_url'],
            'updated': it.get('pushed_at', '')[:10],
        })
    out[q] = {'total': res.get('total_count'), 'items': items}
    print(f"\n### {q} (total={res.get('total_count')})")
    for i in items[:6]:
        print(f"  {i['stars']:>5}* {i['full_name']} [{i['lang']}] — {i['desc'][:110]}")
    time.sleep(2)

json.dump(out, open('/home/z/my-project/work/gh_research.json', 'w'), ensure_ascii=False, indent=1)
print("\n[+] saved gh_research.json")
