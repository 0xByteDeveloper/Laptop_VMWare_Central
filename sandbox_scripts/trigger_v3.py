#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
trigger_v3.py — bekleyen yamayı ATOMİK tetikle + sessizlik ölçümü
  1) puts'u canlı yaz (NOP) — oyun fgets'de parkta, canlı .text yazımı güvenli
  2) TEK PowerShell'de atomik: başlık tıkla -> GetForegroundWindow DOĞRULA ->
     Ctrl+G -> ENTER (agent RPC gecikmesi yok, odak yarışı yok)
  3) RAM doğrula, puts'u geri yaz, conhost 'Gecersiz' ölç
"""
import subprocess, json, time, sys, re, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import vmctl

PID = 3832
BASE = 0x7FF6073E0000
LIVES, PX, PY = BASE + 0x4000, BASE + 0x4008, BASE + 0x400C
SCORE, DOTS = BASE + 0x4140, BASE + 0x4144
INVALID_PUTS_VA = BASE + 0x1973
INVALID_PUTS_ORIG = "e8e80b0000"
NOP5 = "9090909090"
CONHOST_PID = 4936
GECERSIZ_HEX = "47006500630065007200730069007A00"

log_f = open("/home/z/my-project/download/move_v3_log.txt", "a", encoding="utf-8")
def log(m):
    print(m); log_f.write(m + "\n"); log_f.flush()

def sh(cmd, timeout=300):
    return vmctl.sh(cmd, timeout=timeout)

def vg_read(va, n):
    return sh(f"C:\\ZaiBridgeFolder\\vmxgate3.exe --vmid {vmctl.vmx_pid()} read {PID} {va:X} {n}", timeout=240)

def read_state():
    out = vg_read(LIVES, 336)
    mem = vmctl.parse_dump(out) if out else {}
    if LIVES in mem and SCORE in mem:
        return {"lives": vmctl._u32(mem, LIVES), "px": vmctl._u32(mem, PX), "py": vmctl._u32(mem, PY),
                "score": vmctl._u32(mem, SCORE), "dots": vmctl._u32(mem, DOTS)}
    return None

def peek5(va):
    out = sh(f"C:\\ZaiBridgeFolder\\vmxgate3.exe --vmid {vmctl.vmx_pid()} peek {PID} {va:X} 5", timeout=240)
    if not out: return None
    m = re.search(r"heks:\s*([0-9A-Fa-f]+)", out)
    return m.group(1).lower() if m else None

def write5(va, hexb):
    sh(f"C:\\ZaiBridgeFolder\\vmxgate3.exe --vmid {vmctl.vmx_pid()} --yes write {PID} {va:X} {hexb}", timeout=240)
    time.sleep(1)
    return peek5(va) == hexb.lower()

def gecersiz_count():
    out = sh(f"C:\\ZaiBridgeFolder\\vmxgate3.exe --vmid {vmctl.vmx_pid()} search {CONHOST_PID} {GECERSIZ_HEX} --max 20", timeout=240)
    m = re.search(r"(\d+)\s*eslesme", out)
    return int(m.group(1)) if m else -1

# ---- ATOMIK TETIK: tek PS sureci -------------------------------------------
PS_ATOMIC = r'''
Add-Type 'using System;using System.Runtime.InteropServices;using System.Text;
public class TRIG {
  [DllImport("user32.dll")] public static extern IntPtr FindWindow(string cls, string title);
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
  [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
  [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
  [DllImport("user32.dll")] public static extern void mouse_event(uint f, uint dx, uint dy, uint d, UIntPtr e);
  [DllImport("user32.dll")] public static extern void keybd_event(byte b, byte scan, uint f, UIntPtr e);
  [DllImport("user32.dll")] public static extern int GetWindowText(IntPtr h, StringBuilder s, int n);
  public struct RECT { public int l, t, r, b; }
  public static string Run() {
    var sb = new StringBuilder(256);
    IntPtr main = IntPtr.Zero;
    // VMUIFrame ana penceresini bul (baslik kismi eslesmesi)
    main = FindWindow("VMUIFrame", null);
    if (main == IntPtr.Zero) return "ERR|VMUIFrame yok";
    GetWindowText(main, sb, 256);
    string title = sb.ToString();
    if (!title.Contains("Clone of Admib")) return "ERR|yanlis VMUIFrame: " + title;
    RECT r; GetWindowRect(main, out r);
    int cx = (r.l + r.r) / 2, cy = r.t + 12;
    string log = "rect=" + r.l + "," + r.t + "," + r.r + "," + r.b;
    // 1) baslik cubuguna tikla (pencereyi one getir)
    for (int i = 1; i <= 3; i++) {
      SetCursorPos(cx, cy);
      mouse_event(0x0002, 0, 0, 0, UIntPtr.Zero);   // LEFTDOWN
      mouse_event(0x0004, 0, 0, 0, UIntPtr.Zero);   // LEFTUP
      System.Threading.Thread.Sleep(400);
      IntPtr fg = GetForegroundWindow();
      log += ";deneme" + i + ":fg=" + (fg == main ? "VMWARE" : fg.ToString());
      if (fg == main) break;
    }
    if (GetForegroundWindow() != main) return "ERR|odak alinamadi|" + log;
    // 2) Ctrl+G (girdiyi VM'e yakala)
    System.Threading.Thread.Sleep(200);
    keybd_event(0x11, 0x1D, 0, UIntPtr.Zero);        // CTRL down
    keybd_event(0x47, 0x22, 0, UIntPtr.Zero);        // G down
    keybd_event(0x47, 0x22, 2, UIntPtr.Zero);        // G up
    keybd_event(0x11, 0x1D, 2, UIntPtr.Zero);        // CTRL up
    System.Threading.Thread.Sleep(300);
    // 3) TEK ENTER
    keybd_event(0x0D, 0x1C, 0, UIntPtr.Zero);        // ENTER down
    keybd_event(0x0D, 0x1C, 2, UIntPtr.Zero);        // ENTER up
    return "OK|" + log + "|ctrl_g+enter gonderildi";
  }
}'
[TRIG]::Run()
'''

def atomic_trigger():
    import base64
    b64 = base64.b64encode(PS_ATOMIC.encode("utf-16-le")).decode()
    out = sh(f"C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe -NoProfile -EncodedCommand {b64}", timeout=120)
    line = [l for l in out.splitlines() if l.startswith(("OK|", "ERR|"))]
    res = line[0] if line else out.strip()[:160]
    log(f"    atomik tetik -> {res}")
    return res.startswith("OK|") and "odak" not in res

def main():
    log(f"\n===== trigger_v3: PID {PID} — atomik tetik + sessizlik =====")
    g0 = read_state()
    if not g0:
        log("HATA: oyun okunamadi"); return
    log(f"[0] ONCE: ({g0['px']},{g0['py']}) skor={g0['score']} yem={g0['dots']}")
    if (g0['px'], g0['py']) != (1, 1):
        log("    ! konum (1,1) degil — yama ateslenmis olabilir, iptal"); return

    c0 = gecersiz_count()
    log(f"[1] conhost baseline 'Gecersiz': {c0}")

    # 2) sessiz mod (canli yazma — oyun parkta)
    cur = peek5(INVALID_PUTS_VA)
    log(f"[2] puts baytlari: {cur}")
    silenced = False
    if cur == INVALID_PUTS_ORIG:
        silenced = write5(INVALID_PUTS_VA, NOP5)
        log(f"    NOP: {'OK' if silenced else 'BASARISIZ'}")
    elif cur == NOP5:
        silenced = True; log("    zaten NOP")
    else:
        log("    ! beklenmedik baytlar")

    # 3) atomik tetik
    log("[3] atomik tetik (tikla+dogrula+Ctrl+G+ENTER)...")
    ok = atomic_trigger()
    if not ok:
        log("    ! tetik basarisiz — ENTER gitmedi sayilir")
    fired = False; g = None
    t0 = time.time()
    while time.time() - t0 < 15:
        g = read_state()
        if g and (g['px'], g['py']) != (g0['px'], g0['py']):
            fired = True; break
        time.sleep(3)
    log(f"[4] sonuc: konum = {(g['px'],g['py']) if g else 'okunamadi'}  fired={fired}")

    # 4) puts geri yaz
    time.sleep(2)
    if silenced:
        okr = write5(INVALID_PUTS_VA, INVALID_PUTS_ORIG)
        log(f"[5] puts geri yazma: {'OK' if okr else 'BASARISIZ'}")

    # 5) sessizlik olcumu
    c1 = gecersiz_count()
    log(f"[6] conhost 'Gecersiz': {c0} -> {c1}")
    if fired:
        log(f"[F] BASARI: ({g0['px']},{g0['py']}) -> ({g['px']},{g['py']}) skor {g0['score']}->{g['score']} yem {g0['dots']}->{g['dots']}")
        if c0 == c1 == 0 and silenced:
            log("    *** KONSOL TAMAMEN SESSIZ — 'Gecersiz' YAZISI HIC YAZILMADI (RAM kanitli) ***")
    else:
        log("[F] hareket tetiklenemedi")

if __name__ == "__main__":
    main()
