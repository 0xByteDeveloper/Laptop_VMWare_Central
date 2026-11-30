#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
vmctl.py — VMware konuk kontrolü için kalıcı yardımcı (zb.sh sarmalayıcı)
- sh(): host'ta komut çalıştır
- vmx_pid(): Clone VM'in vmware-vmx PID'si
- read_hex(): konuk sanal adresinden hexdump oku
- read_game(): oyun durumu (can, konum, skor, yem) -> dict
- screenshot(): host ekran görüntüsü al (download/'e kaydet)
"""
import subprocess, json, re, sys, time, os

ZB = "/home/z/my-project/scripts/zb.sh"
GAME_BASE = 0x7FF6073E0000          # Test_64.exe ImageBase (bu boot'ta sabit)
A_LIVES  = GAME_BASE + 0x4000       # g_lives
A_PX     = GAME_BASE + 0x4008       # g_px
A_PY     = GAME_BASE + 0x400C       # g_py
A_SCORE  = GAME_BASE + 0x4140       # g_score
A_DOTS   = GAME_BASE + 0x4144       # g_dots

def zb(*args, timeout=300):
    r = subprocess.run([ZB] + [str(a) for a in args],
                       capture_output=True, text=True, timeout=timeout)
    out = r.stdout
    js = None
    for line in out.splitlines():
        if line.startswith("{"):
            try: js = json.loads(line)
            except Exception: pass
    return js if js else {"raw": out}

def sh(cmd, timeout=300):
    r = zb("sh", cmd, timeout=timeout)
    return r.get("out", "")

def vmx_pid():
    out = sh("C:\\\\Windows\\\\System32\\\\wbem\\\\WMIC.exe process where \"name='vmware-vmx.exe'\" get ProcessId,CommandLine /format:list")
    for b in out.split("CommandLine="):
        if "Clone of Admib.vmx" in b:
            m = re.search(r"ProcessId=(\d+)", b)
            if m: return int(m.group(1))
    return None

def read_hex(proc_sel, va, length, vmid=None):
    """vmxgate3 read — hexdump çıktısını ham döndürür."""
    vmid = vmid or vmx_pid()
    if vmid is None: return None
    return sh(f"C:\\ZaiBridgeFolder\\vmxgate3.exe --vmid {vmid} read {proc_sel} {va:X} {length}")

def _u32(mem, addr):
    return mem.get(addr,0) | (mem.get(addr+1,0)<<8) | (mem.get(addr+2,0)<<16) | (mem.get(addr+3,0)<<24)

def parse_dump(out):
    """Tüm hexdump satırlarını {adres: bayt} sözlüğüne dönüştürür."""
    mem = {}
    for line in out.splitlines():
        if "INF" in line or "|" not in line:
            continue
        m = re.match(r"\s*([0-9A-Fa-f]{8,16})\s+((?:[0-9A-Fa-f]{2}[\s]+){4,16})", line + " ")
        if not m:
            continue
        try:
            base = int(m.group(1), 16)
        except ValueError:
            continue
        hexes = [h for h in line.split("|")[0].split() if len(h) == 2 and all(c in "0123456789ABCDEFabcdef" for c in h)]
        for i, h in enumerate(hexes):
            mem[base + i] = int(h, 16)
    return mem

def read_game(vmid=None, tries=2):
    """Oyun can/konum/skor/yem değerlerini oku. Başarısızsa None."""
    for _ in range(tries):
        out = read_hex("*Test_64.exe", A_LIVES, 0x150, vmid=vmid)
        if not out: continue
        mem = parse_dump(out)
        if A_LIVES in mem and A_SCORE in mem:
            return {
                "lives": _u32(mem, A_LIVES),
                "px":    _u32(mem, A_PX),
                "py":    _u32(mem, A_PY),
                "score": _u32(mem, A_SCORE),
                "dots":  _u32(mem, A_DOTS),
            }
        time.sleep(2)
    return None

def screenshot(name, vmid=None):
    """Host ekranını VLM ile çözümlenebilir PNG olarak kaydet."""
    import base64
    r = zb("call", "screen.shot")
    data = r.get("b64") or r.get("data") or ""
    if not data:
        # fallback: sh üzerinden yoksa boş dön
        return None
    path = f"/home/z/my-project/download/{name}.png"
    with open(path, "wb") as f:
        f.write(base64.b64decode(data))
    return path

def game_proc_line(vmid=None):
    vmid = vmid or vmx_pid()
    out = sh(f"C:\\ZaiBridgeFolder\\vmxgate3.exe --vmid {vmid} ps")
    hit = [l for l in out.splitlines() if "Test_64" in l]
    return hit[0].strip() if hit else None

if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "durum":
        vmid = vmx_pid()
        print("vmx PID:", vmid)
        print("surec  :", game_proc_line(vmid))
        g = read_game(vmid)
        print("oyun   :", json.dumps(g) if g else "OKUNAMADI")
