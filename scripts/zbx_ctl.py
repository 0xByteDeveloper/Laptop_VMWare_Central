#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ZBX-NTFY kontrolcu — ZCode (sandbox) tarafindan kullanilir.
Kullanim:
  python3 zbx_ctl.py                          # etkilesimli REPL (komut yaz, ciktiyi gor)
  python3 zbx_ctl.py ping                      # agent ayakta mi?
  python3 zbx_ctl.py shell "dir C:\\\\ZaiBridgeFolder"   # PC'de komut calistir
  python3 zbx_ctl.py pushfile /yol/dosya.zip "C:\\\\ZaiBridgeFolder\\\\incoming\\\\dosya.zip"
  python3 zbx_ctl.py log                       # ControlManagerUI.log son 80 satir
"""
import json, sys, time, subprocess, secrets
import urllib.request

HOST  = "https://ntfy.sh"
TOPIC = "94091d8efdd25bb9bc8082bba260b54b"
UP    = TOPIC + "-up"
UIDC  = [f"c{int(time.time()*1000)%100000:05d}"]

def _pub(topic, obj):
    data = json.dumps(obj, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(f"{HOST}/{topic}", data=data,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=15) as r:
        r.read()

def _next_id():
    UIDC[0] = f"{UIDC[0][0]}{int(UIDC[0][1:])+1:05d}"
    return UIDC[0]

def send(cmd, body="", url="", path="", timeout=120):
    rid = _next_id()
    msg = {"id": rid, "cmd": cmd}
    if body:  msg["body"] = body
    if url:   msg["url"] = url
    if path:  msg["path"] = path
    _pub(TOPIC, msg)
    t0 = time.time()
    since = int(time.time()) - 1
    while time.time() - t0 < timeout:
        try:
            req = urllib.request.Request(f"{HOST}/{UP}/json?since={since}&poll=1",
                                          headers={"User-Agent": "zbx-ctl/1"})
            with urllib.request.urlopen(req, timeout=10) as r:
                txt = r.read().decode("utf-8", "replace").strip()
            for line in (txt.splitlines() if txt else []):
                try:
                    m = json.loads(line)
                except Exception:
                    continue
                if m.get("event") != "message":
                    continue
                try:
                    d = json.loads(m.get("message", ""))
                except Exception:
                    continue
                if not isinstance(d, dict):
                    continue
                if d.get("hello"):
                    print(f"[hello] host={d.get('host')} py={d.get('py')}")
                    continue
                if d.get("id") == rid:
                    return d
                # eski/baska cevaplar — goster ama bekleme
                print(f"[diger cevap id={d.get('id')}] {str(d.get('out',''))[:120]}")
        except Exception:
            pass
        time.sleep(0.7)
    return {"id": rid, "ok": False, "rc": -1, "out": f"ZAMAN ASIMI ({timeout}s) — agent calisiyor mu?"}

def pushfile(local, remote):
    """zip'i ntfy attachment olarak yukle, agent'a URL ile indir komutu gonder"""
    import os
    name = os.path.basename(remote or local)
    r = subprocess.run(["curl", "-s", "--max-time", "120",
                        "-H", f"X-Filename: {name}", "-T", local, f"{HOST}/{TOPIC}"],
                       capture_output=True, text=True)
    try:
        m = json.loads(r.stdout)
        url = (m.get("attachment") or {}).get("url")
    except Exception:
        url = None
    if not url:
        print(f"HATA: yukleme basarisiz: {r.stdout[:200]} {r.stderr[:200]}")
        return None
    print(f"[yuklendi] {name} -> {url}")
    return send("fetch", url=url, path=remote, timeout=300)

def logtail():
    return send("shell", 'powershell -NoProfile -Command "Get-Content \'C:\\ZaiBridgeFolder\\Control\\ManagerUI.log\' -Tail 80 -ErrorAction SilentlyContinue; Get-Content \'C:\\ZaiBridgeFolder\\ControlManager\\ControlManagerUI.log\' -Tail 80"')

def repl():
    print("ZBX-NTFY REPL — komut yaz (PC'de cmd'de calisir). cikis: q | pushfile <local> [remote]")
    while True:
        try:
            line = input("pc> ").strip()
        except EOFError:
            break
        if not line:
            continue
        if line in ("q", "quit", "exit"):
            break
        if line.startswith("pushfile"):
            parts = line.split(maxsplit=2)
            d = pushfile(parts[1], parts[2] if len(parts) > 2 else "") if len(parts) > 1 else None
        else:
            d = send("shell", line, timeout=600)
        if d:
            print(f"rc={d.get('rc')} ok={d.get('ok')}\n{d.get('out','')}")

if __name__ == "__main__":
    if len(sys.argv) >= 2:
        a = sys.argv[1]
        if a == "ping":
            d = send("ping", timeout=20)
            print(d)
        elif a == "log":
            d = logtail()
            print(f"rc={d.get('rc')}\n{d.get('out','')}")
        elif a == "shell" and len(sys.argv) > 2:
            d = send("shell", " ".join(sys.argv[2:]), timeout=600)
            print(f"rc={d.get('rc')}\n{d.get('out','')}")
        elif a == "pushfile" and len(sys.argv) > 2:
            pushfile(sys.argv[2], sys.argv[3] if len(sys.argv) > 3 else "")
        else:
            print(__doc__)
    else:
        repl()
