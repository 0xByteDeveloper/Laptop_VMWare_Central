#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
finish_move_v3.py — kurulmuş BEKLEYEN yamayı doğru hedefe PostMessage ile tetikle
Durum: yama (MovePlayer(2)) kurulu, slot sağlam, puts geri yazılmış.
Bu betik: NOP -> PostMessage(doğru pencere) -> doğrula -> restore.
"""
import subprocess, json, time, sys, re, os, base64
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import vmctl

GAME_BASE = vmctl.GAME_BASE
INVALID_PUTS_VA = GAME_BASE + 0x1973
INVALID_PUTS_ORIG = "e8e80b0000"
NOP5 = "9090909090"
CAVE = 0x7FF6073E2690
RIP_SLOT_GPA = 0x60056C68
EXPECT_FROM = (1, 1)

log_f = open("/home/z/my-project/download/move_v3_log.txt", "a", encoding="utf-8")
def log(m):
    print(m); log_f.write(m + "\n"); log_f.flush()

def sh(cmd, timeout=300):
    return vmctl.sh(cmd, timeout=timeout)

def peek5(va):
    vmid = vmctl.vmx_pid()
    if not vmid: return None
    pk = sh(f"C:\\ZaiBridgeFolder\\vmxgate3.exe --vmid {vmid} peek *Test_64.exe {va:X} 5", timeout=240)
    if not pk: return None
    m = re.search(r"heks:\s*([0-9A-Fa-f]+)", pk)
    if m: return m.group(1).lower()
    m = re.search(r"[0-9A-Fa-f]{8,16}\s+((?:[0-9A-Fa-f]{2}[\s]+){4}[0-9A-Fa-f]{2})", pk)
    if m: return re.sub(r"\s", "", m.group(1)).lower()
    return None

def write5(va, hexb):
    vmid = vmctl.vmx_pid()
    if not vmid: return False
    sh(f"C:\\ZaiBridgeFolder\\vmxgate3.exe --vmid {vmid} --yes write *Test_64.exe {va:X} {hexb}", timeout=240)
    time.sleep(1)
    return peek5(va) == hexb.lower()

# --- DOGRU hedefli PostMessage: VMUIFrame ana + VMware.GuestWindow cocugu ----
PS = r'''
Add-Type 'using System;using System.Runtime.InteropServices;using System.Text;using System.Collections.Generic;
public class PE3 {
  delegate bool CB(IntPtr h, IntPtr p);
  [DllImport("user32.dll")] static extern bool EnumWindows(CB cb, IntPtr p);
  [DllImport("user32.dll")] static extern bool EnumChildWindows(IntPtr h, CB cb, IntPtr p);
  [DllImport("user32.dll")] static extern int GetClassName(IntPtr h, StringBuilder s, int n);
  [DllImport("user32.dll")] static extern int GetWindowText(IntPtr h, StringBuilder s, int n);
  [DllImport("user32.dll")] public static extern bool PostMessage(IntPtr h, uint msg, IntPtr w, IntPtr l);
  static IntPtr main = IntPtr.Zero;
  static List<string> kids = new List<string>();
  static bool OnW(IntPtr h, IntPtr p) {
    StringBuilder t = new StringBuilder(256); GetWindowText(h, t, 256);
    StringBuilder c = new StringBuilder(256); GetClassName(h, c, 256);
    if (c.ToString() == "VMUIFrame" && t.ToString().Contains("Clone of Admib")) { main = h; }
    return true;
  }
  static bool OnC(IntPtr h, IntPtr p) {
    StringBuilder c = new StringBuilder(256); GetClassName(h, c, 256);
    kids.Add(h.ToInt64() + "|" + c); return true;
  }
  static string Post(IntPtr target, string tag) {
    bool d = PostMessage(target, 0x100, (IntPtr)0x0D, (IntPtr)0x001C0001);
    bool u = PostMessage(target, 0x101, (IntPtr)0x0D, (IntPtr)0xC01C0001);
    return tag + "|hwnd=" + target + "|down=" + d + "|up=" + u;
  }
  public static string Run() {
    EnumWindows(OnW, IntPtr.Zero);
    if (main == IntPtr.Zero) return "ERR|VMUIFrame bulunamadi";
    EnumChildWindows(main, OnC, IntPtr.Zero);
    foreach (string k in kids) {
      string[] p = k.Split("|".ToCharArray());
      if (p[1] == "VMware.GuestWindow") return Post(new IntPtr(long.Parse(p[0])), "OK|VMware.GuestWindow");
    }
    foreach (string k in kids) {
      string[] p = k.Split("|".ToCharArray());
      if (p[1] == "MKSEmbedded") return Post(new IntPtr(long.Parse(p[0])), "OK|MKSEmbedded");
    }
    return Post(main, "OK|VMUIFrame");
  }
}'
[PE3]::Run()
'''

def post_enter():
    b64 = base64.b64encode(PS.encode("utf-16-le")).decode()
    out = sh(f"C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe -NoProfile -EncodedCommand {b64}", timeout=120)
    line = [l for l in out.splitlines() if l.startswith(("OK|", "ERR|"))]
    res = line[0] if line else out.strip()[:150]
    log(f"    PostMessage -> {res}")
    return res.startswith("OK|")

def main():
    g0 = vmctl.read_game()
    log(f"\n===== finish_move_v3: once konum={((g0['px'],g0['py']) if g0 else 'okunamadi')} =====")
    if not g0 or (g0['px'], g0['py']) != EXPECT_FROM:
        log(f"! konum ({g0['px']},{g0['py']}) beklenen {EXPECT_FROM} degil — yama zaten ateslenmis olabilir, iptal")
        return
    # 1) sessiz mod
    if peek5(INVALID_PUTS_VA) != NOP5:
        log("[1] puts NOP'laniyor (sessiz mod)...")
        if not write5(INVALID_PUTS_VA, NOP5):
            log("    ! NOP yazilamadi — devam (hata yazisi gorunebilir)")
        else:
            log("    -> NOP OK")
    # 2) dogru hedefe PostMessage
    log("[2] PostMessage ENTER (dogru hedef)...")
    for attempt in range(1, 4):
        post_enter()
        t0 = time.time(); g = None
        while time.time() - t0 < 12:
            g = vmctl.read_game()
            if g and (g['px'], g['py']) != EXPECT_FROM:
                break
            time.sleep(3)
        pos = (g['px'], g['py']) if g else None
        log(f"    deneme {attempt}: konum = {pos}")
        if pos and pos != EXPECT_FROM:
            log(f"[3] BASARI: {EXPECT_FROM} -> {pos}  (sessiz: konsolda 'Gecersiz' yazisi YOK)")
            break
    # 3) restore
    time.sleep(2)
    log("[4] puts geri yaziliyor...")
    ok = write5(INVALID_PUTS_VA, INVALID_PUTS_ORIG)
    log(f"    -> {'geri yazildi + dogrulandi' if ok else 'BASARISIZ!'}")
    g2 = vmctl.read_game()
    log(f"[F] SON KONUM: {((g2['px'],g2['py']) if g2 else 'okunamadi')}")

if __name__ == "__main__":
    main()
