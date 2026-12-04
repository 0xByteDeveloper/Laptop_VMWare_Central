# -*- coding: utf-8 -*-
# zbx_diag.py — ZCode uzak tanı yardımcısı (PC'yi ZBX-NTFY köprüsünden kullanır)
import sys, json, urllib.request
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

BASE = "http://127.0.0.1:8767"

def get(p, timeout=20):
    with urllib.request.urlopen(BASE + p, timeout=timeout) as r:
        return r.read().decode("utf-8", "replace")

def getraw(p, timeout=20):
    """okunmamış ikili: /api/g/read?pid=..&va=HEX&len=.. → ham baytlar (hex JSON'dan)"""
    d = json.loads(get(p))
    if not d.get("ok"):
        raise RuntimeError("read hatasi: " + str(d)[:200])
    return bytes.fromhex(d.get("hex", "").replace(" ", ""))

cmd = sys.argv[1] if len(sys.argv) > 1 else "log"
if cmd == "log":
    d = json.loads(get("/api/log?seq=0"))
    t = d.get("text", "")
    print("log seq:", d.get("seq"), "uzunluk:", len(t))
    if len(sys.argv) > 2:
        a = int(sys.argv[2]); print(t[a:a+3300])
    else:
        print(t[-3200:])
elif cmd == "vm":
    print(get("/api/vm"))
elif cmd == "guard":
    print(get("/api/guard?op=status"))
elif cmd == "events":
    d = json.loads(get("/api/events?seq=0"))
    evs = d.get("events", [])
    print("event sayisi:", len(evs))
    for e in evs[-25:]:
        print(e.get("time", "?"), e.get("text", ""))
elif cmd == "find":
    nm = (sys.argv[2] if len(sys.argv) > 2 else "explorer").lower()
    d = json.loads(get("/api/g/ps"))
    for p in d.get("procs", []):
        if nm in (p.get("name") or "").lower():
            print(p.get("pid"), p.get("name"), "eproc:", p.get("eproc"),
                  "dtb:", p.get("dtb"), "active:", p.get("active"))
elif cmd == "drain":
    # DLL log tamponu x4 motor cagrilariyle bosalir → sonra log kuyrugu
    pid = sys.argv[2] if len(sys.argv) > 2 else "3268"
    import time
    try:
        get("/api/g/threads?pid=" + pid)
    except Exception as e:
        print("threads hatasi:", e)
    time.sleep(2)
    d = json.loads(get("/api/log?seq=0"))
    t = d.get("text", "")
    print(t[-3000:])
elif cmd == "op":
    # kullanim: op msgbox <pid> <text> <caption> | op move <pid> <dir>
    kind = sys.argv[2]; pid = sys.argv[3]
    if kind == "msgbox":
        txt = sys.argv[4] if len(sys.argv) > 4 else "ZBX v2.4 kopruden test"
        cap = sys.argv[5] if len(sys.argv) > 5 else "ZCODE"
        import urllib.parse
        print(get("/api/op?kind=msgbox&pid=%s&text=%s&caption=%s" %
                  (pid, urllib.parse.quote(txt), urllib.parse.quote(cap))))
    else:
        d = int(sys.argv[4]) if len(sys.argv) > 4 else 2
        print(get("/api/op?kind=move&pid=%s&dir=%d" % (pid, d)))
elif cmd == "rescan":
    import time
    d = json.loads(get("/api/g/ps?refresh=1"))
    print("scanning:", d.get("scanning"), "fileMode:", d.get("fileMode"))
    for _ in range(60):
        time.sleep(2)
        d = json.loads(get("/api/g/ps"))
        if not d.get("scanning"):
            break
    procs = d.get("procs", [])
    print("tarama bitti, surec:", len(procs))
    for p in procs:
        if "test_64" in (p.get("name") or "").lower():
            print("TEST64 PID:", p.get("pid"), "eproc:", hex(p.get("eproc", 0)),
                  "dtb:", hex(p.get("dtb", 0)), "active:", p.get("active"))
elif cmd == "cavediag":
    pid = sys.argv[2] if len(sys.argv) > 2 else "4492"
    m = json.loads(get("/api/g/mods?pid=" + pid))
    print("ok:", m.get("ok"))
    for c in (m.get("caves") or []):
        print("CAVE:", json.dumps(c, ensure_ascii=False))
    mods = {x.get("name"): x for x in (m.get("mods") or [])}
    t = None
    for k in mods:
        if "test_64" in (k or "").lower():
            t = mods[k]
    if not t:
        print("Test_64 bulunamadi; moduller:", list(mods)[:8]); sys.exit(0)
    base = t.get("base")
    print("Test_64 base:", hex(base))
    # PE basliklari
    hdr = getraw("/api/g/read?pid=%s&va=%X&len=0x40" % (pid, base))
    e = int.from_bytes(hdr[0x3C:0x40], "little")
    nh = getraw("/api/g/read?pid=%s&va=%X&len=0x18" % (pid, base + e))
    nSec = int.from_bytes(nh[6:8], "little")
    szOpt = int.from_bytes(nh[0x14:0x16], "little")
    print("e_lfanew:", hex(e), "nSec:", nSec, "szOpt:", hex(szOpt))
    secTab = base + e + 0x18 + szOpt
    for s in range(min(nSec, 12)):
        sec = getraw("/api/g/read?pid=%s&va=%X&len=40" % (pid, secTab + 40 * s))
        nm = sec[:8].rstrip(b"\x00").decode("ascii", "replace")
        vsize = int.from_bytes(sec[8:12], "little")
        vaddr = int.from_bytes(sec[12:16], "little")
        chars = int.from_bytes(sec[36:40], "little")
        exec_ = bool(chars & 0x20000000)
        slack = (0x1000 - (vsize & 0xFFF)) & 0xFFF
        line = "SEC %-8s va=%06X vs=%06X chars=%08X exec=%d slack=%03X" % (nm, vaddr, vsize, chars, exec_, slack)
        if exec_ and slack >= 0x40:
            slackVa = base + vaddr + vsize
            chk = getraw("/api/g/read?pid=%s&va=%X&len=64" % (pid, slackVa))
            dead = all(b in (0, 0xCC) for b in chk)
            cave = (slackVa + 15) & ~15
            line += "  slackVa=%X dead64=%s cave=%X" % (slackVa, dead, cave)
            line += "\n     ilk64: " + chk.hex()
        print(line)
    # g_px/g_py (RVA 0x4008/0x400C)
    g = getraw("/api/g/read?pid=%s&va=%X&len=8" % (pid, base + 0x4008))
    import struct
    px, py = struct.unpack("<ii", g)
    print("g_px=%d g_py=%d (VA %X)" % (px, py, base + 0x4008))
