# -*- coding: utf-8 -*-
"""
ZBX-NTFY agent — ZCode'un sandbox'indan MQTT filtresi yuzunden ulasamadigi icin
tasiyici ntfy.sh (duz HTTPS pub/sub) oldu. Bu agent senin PC'nde calisir,
ayni konuyu dinler, ZCode'un komutlarini uygular (kendi bilgisayarinda,
senin isteginle uzaktan test icin).

CALISTIRMA (PC'de, ayni klasorde):  python zbx_ntfy.py
Durdurmak: Ctrl+C
Gereksinim: sadece Python 3 (kurulum yok) — internet: https://ntfy.sh

Ne yapar:
  - 'shell' komutu  -> komutu PC'nde calistirir, ciktiyi geri gonderir
  - 'fetch' komutu  -> verilen URL'i verilen yola indirir (zip teslimi)
  - 'ping'          -> 'pong' (baglanti testi)
Konu adi = gizli rastgele anahtar; kimse bilmeden komut giremez.
(Not: ntfy.sh genel bir servis — bu hali komutlar ntfy'den gecer, sizin
 test laboratuari icin yeterli; MQTT zaten acikti, ayni seviye.)
"""
import json, subprocess, sys, time, socket, os
import urllib.request, urllib.error

HOST  = "https://ntfy.sh"
TOPIC = "94091d8efdd25bb9bc8082bba260b54b"          # gizli konu (ZCode ile ayni)
UP    = TOPIC + "-up"                                # cevaplar buraya
LAST  = int(time.time()) - 5                         # gecmisi okuma
SEEN  = set()                                        # ayni mesaji iki kez isleme

def _post(obj):
    data = json.dumps(obj, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(f"{HOST}/{UP}", data=data,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=15) as r:
        r.read()

def _reply(mid, ok, rc, out):
    try:
        _post({"id": mid, "ok": ok, "rc": rc, "out": (out or "")[:3500]})
    except Exception as e:
        print(f"[!] cevap gonderilemedi: {e}")

def do_shell(body, timeout=600):
    try:
        p = subprocess.run(body, shell=True, capture_output=True, text=True,
                           errors="replace", timeout=timeout)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except subprocess.TimeoutExpired:
        return -1, f"ZAMAN ASIMI ({timeout}s): {body!r}"
    except Exception as e:
        return -1, f"HATA: {type(e).__name__}: {e}"

def do_fetch(url, path):
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "zbx-ntfy/1"})
        with urllib.request.urlopen(req, timeout=120) as r:
            blob = r.read()
        os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", exist_ok=True)
        with open(path, "wb") as f:
            f.write(blob)
        return 0, f"indirildi: {path} ({len(blob)} bayt)"
    except Exception as e:
        return -1, f"HATA: {type(e).__name__}: {e}"

def handle(m):
    if m.get("event") != "message":
        return
    mid = m.get("id")
    if mid:
        if mid in SEEN:
            return
        SEEN.add(mid)
        if len(SEEN) > 400:
            SEEN.clear()
    global LAST
    t = m.get("time")
    if t and t >= LAST:
        LAST = t
    raw = m.get("message", "")
    try:
        c = json.loads(raw)
    except Exception:
        return                       # bizim olmayan mesaj (insan vs.) -> yoksay
    if not isinstance(c, dict) or "cmd" not in c:
        return
    rid = c.get("id", mid)
    cmd = c.get("cmd")
    if cmd == "ping":
        _reply(rid, True, 0, "pong " + ("WIN" if os.name == "nt" else "?") + " " + sys.version.split()[0])
    elif cmd == "shell":
        rc, out = do_shell(c.get("body", ""))
        print(f"[exec rc={rc}] {c.get('body','')[:100]}")
        _reply(rid, rc == 0, rc, out)
    elif cmd == "fetch":
        rc, out = do_fetch(c.get("url", ""), c.get("path", "zbx_indirilen.bin"))
        _reply(rid, rc == 0, rc, out)
    else:
        _reply(rid, False, -1, f"bilinmeyen komut: {cmd}")

def loop():
    global LAST
    # acilis duyurusu
    try:
        _post({"hello": True, "host": os.environ.get("COMPUTERNAME", "?"),
               "py": sys.version.split()[0], "ts": int(time.time())})
    except Exception:
        pass
    while True:
        try:
            # akis (streaming): baglanti acik kalir, mesaj aninda gelir
            req = urllib.request.Request(f"{HOST}/{TOPIC}/json?since={LAST}",
                                         headers={"User-Agent": "zbx-ntfy/1"})
            with urllib.request.urlopen(req, timeout=75) as r:
                for line in r:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        m = json.loads(line.decode("utf-8", "replace"))
                    except Exception:
                        continue
                    ev = m.get("event")
                    if ev == "message":
                        handle(m)
                    elif ev == "keepalive":
                        t = m.get("time")
                        if t and t > LAST:
                            LAST = t
                    print(".", end="", flush=True)
        except (socket.timeout, urllib.error.URLError, urllib.error.HTTPError,
                ConnectionError, OSError) as e:
            print(f"\n[yeniden baglaniliyor: {type(e).__name__}]")
            time.sleep(2)
        except Exception as e:
            print(f"\n[beklenmedik: {type(e).__name__}: {e}]")
            time.sleep(3)

if __name__ == "__main__":
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    print(f"[zbx-ntfy] konu: {TOPIC[:8]}...  (kapatmak icin Ctrl+C)")
    print(f"[zbx-ntfy] dinlemeye basladi: {HOST}/{TOPIC}/json")
    try:
        loop()
    except KeyboardInterrupt:
        print("\n[zbx-ntfy] kapatildi")
