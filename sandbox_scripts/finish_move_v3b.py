#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
finish_move_v3b.py — bekleyen yamayı tetikle: MKS post denemesi + v2 tetik yedeği
Akış: NOP -> (a) MKSEmbedded'e post -> (b) olmazsa v2 hattı: canlı rect başlık
çubuğu tıklaması + Ctrl+G + TEK ENTER -> doğrula -> restore -> conhost ölçümü.
"""
import subprocess, json, time, sys, re, os, base64
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import vmctl

GAME_BASE = vmctl.GAME_BASE
INVALID_PUTS_VA = GAME_BASE + 0x1973
INVALID_PUTS_ORIG = "e8e80b0000"
NOP5 = "9090909090"
EXPECT_FROM = (1, 1)
CONHOST_PID = 1476
GECERSIZ_HEX = "47006500630065007200730069007A00"

log_f = open("/home/z/my-project/download/move_v3_log.txt", "a", encoding="utf-8")
def log(m):
    print(m); log_f.write(m + "\n"); log_f.flush()

def call(method, args, timeout=200):
    r = subprocess.run(["/home/z/my-project/scripts/zb.sh", "call", method, json.dumps(args)],
                       capture_output=True, text=True, timeout=timeout)
    for line in r.stdout.splitlines():
        if line.startswith("{"):
            try: return json.loads(line)
            except Exception: pass
    return {"raw": r.stdout[-300:]}

def sh(cmd, timeout=300):
    return vmctl.sh(cmd, timeout=timeout)

def peek5(va):
    vmid = vmctl.vmx_pid()
    if not vmid: return None
    pk = sh(f"C:\\ZaiBridgeFolder\\vmxgate3.exe --vmid {vmid} peek *Test_64.exe {va:X} 5", timeout=240)
    if not pk: return None
    m = re.search(r"heks:\s*([0-9A-Fa-f]+)", pk)
    return m.group(1).lower() if m else None

def write5(va, hexb):
    vmid = vmctl.vmx_pid()
    if not vmid: return False
    sh(f"C:\\ZaiBridgeFolder\\vmxgate3.exe --vmid {vmid} --yes write *Test_64.exe {va:X} {hexb}", timeout=240)
    time.sleep(1)
    return peek5(va) == hexb.lower()

PS_MKS = r'''
Add-Type 'using System;using System.Runtime.InteropServices;using System.Text;using System.Collections.Generic;
public class PE4 {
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
  public static string Run() {
    EnumWindows(OnW, IntPtr.Zero);
    if (main == IntPtr.Zero) return "ERR|yok";
    EnumChildWindows(main, OnC, IntPtr.Zero);
    List<string> res = new List<string>();
    foreach (string k in kids) {
      string[] p = k.Split("|".ToCharArray());
      if (p[1] == "MKSEmbedded") {
        IntPtr t = new IntPtr(long.Parse(p[0]));
        bool d = PostMessage(t, 0x100, (IntPtr)0x0D, (IntPtr)0x001C0001);
        bool u = PostMessage(t, 0x101, (IntPtr)0x0D, (IntPtr)0xC01C0001);
        res.Add("MKSEmbedded hwnd=" + t + " d=" + d + " u=" + u);
      }
    }
    if (res.Count == 0) return "ERR|MKSEmbedded yok";
    return "OK|" + string.Join(";", res.ToArray());
  }
}'
[PE4]::Run()
'''

def post_mks():
    b64 = base64.b64encode(PS_MKS.encode("utf-16-le")).decode()
    out = sh(f"C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe -NoProfile -EncodedCommand {b64}", timeout=120)
    line = [l for l in out.splitlines() if l.startswith(("OK|", "ERR|"))]
    res = line[0] if line else out.strip()[:150]
    log(f"    MKS post -> {res}")
    return res.startswith("OK|")

def find_vmware_hwnd():
    out = sh("C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe -NoProfile -Command \"(Get-Process vmware -ErrorAction SilentlyContinue | Where-Object {$_.MainWindowTitle -like '*Clone of Admib*'} | Select-Object -First 1).MainWindowHandle\"")
    m = re.search(r"(\d+)", out)
    if not m or int(m.group(1)) == 0: return None
    return int(m.group(1))

def window_rect(hwnd):
    out = sh(f"C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe -NoProfile -Command \"Add-Type 'using System;using System.Runtime.InteropServices;public class W2{{[DllImport(\\\"user32.dll\\\")]public static extern bool GetWindowRect(IntPtr h,out R2 r);public struct R2{{public int l,t,rr,b;}}}}'; $r=New-Object W2+R2; [W2]::GetWindowRect([IntPtr]{hwnd},[ref]$r)|Out-Null; Write-Output (''+$r.l+' '+$r.t+' '+$r.rr+' '+$r.b)\"")
    m = re.search(r"(-?\d+)\s+(-?\d+)\s+(-?\d+)\s+(-?\d+)", out)
    if not m: return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)), int(m.group(4)))

def v2_trigger():
    """v2'nin KANITLANMIŞ hattı: canlı rect başlık çubuğu tıklaması + Ctrl+G + TEK ENTER."""
    hwnd = find_vmware_hwnd()
    if not hwnd:
        log("    ! HWND yok"); return False
    rect = window_rect(hwnd)
    if not rect:
        log("    ! rect yok"); return False
    l, t, rr, b = rect
    cx, cy = (l + rr) // 2, t + 12
    log(f"    * rect=({l},{t})-({rr},{b}) -> baslik cubugu tiklamasi ({cx},{cy})")
    call("input.click", {"x": cx, "y": cy})
    time.sleep(0.8)
    call("input.keys", {"keys": "{CTRL}g"})
    time.sleep(0.6)
    call("input.keys", {"keys": "{ENTER}"})
    log("    * tiklama + Ctrl+G + TEK ENTER gonderildi")
    return True

def wait_move(timeout=15):
    t0 = time.time()
    while time.time() - t0 < timeout:
        g = vmctl.read_game()
        if g and (g['px'], g['py']) != EXPECT_FROM:
            return g
        time.sleep(3)
    return None

def gecersiz_count():
    vmid = vmctl.vmx_pid()
    out = sh(f"C:\\ZaiBridgeFolder\\vmxgate3.exe --vmid {vmid} search {CONHOST_PID} {GECERSIZ_HEX} --max 20", timeout=240)
    m = re.search(r"(\d+)\s*eslesme", out)
    return int(m.group(1)) if m else -1

def main():
    g0 = vmctl.read_game()
    log(f"\n===== finish_move_v3b: once konum={((g0['px'],g0['py']) if g0 else '?')} =====")
    if not g0 or (g0['px'], g0['py']) != EXPECT_FROM:
        log("! yama zaten ateslenmis olabilir — iptal"); return

    # 0) conhost onceki 'Gecersiz' sayisi
    c0 = gecersiz_count()
    log(f"[0] conhost 'Gecersiz' eslesmesi (once): {c0}")

    # 1) sessiz mod
    if peek5(INVALID_PUTS_VA) != NOP5:
        log("[1] puts NOP'laniyor...")
        ok = write5(INVALID_PUTS_VA, NOP5)
        log(f"    -> {'NOP OK' if ok else 'yazilamadi (hata yazisi gorunebilir)'}")

    # 2a) MKS post denemesi
    log("[2a] MKSEmbedded PostMessage denemesi...")
    post_mks()
    g = wait_move(12)
    if g:
        log(f"    => MKS post CALISTI: {EXPECT_FROM} -> ({g['px']},{g['py']})")
    else:
        # 2b) v2 tetik hatti
        log("[2b] MKS post ulasmadi -> v2 hatti (tiklama+Ctrl+G+tek ENTER)")
        v2_trigger()
        g = wait_move(15)
        if g:
            log(f"    => v2 hatti CALISTI: {EXPECT_FROM} -> ({g['px']},{g['py']})")
        else:
            log("    ! hareket hala yok")

    # 3) restore
    time.sleep(2)
    ok = write5(INVALID_PUTS_VA, INVALID_PUTS_ORIG)
    log(f"[3] puts geri yazma: {'OK' if ok else 'BASARISIZ'}")

    # 4) conhost son olcum — sessizlik kaniti
    c1 = gecersiz_count()
    log(f"[4] conhost 'Gecersiz' eslesmesi (son): {c1}  (once: {c0})")
    if g:
        log(f"[F] SONUC: {EXPECT_FROM} -> ({g['px']},{g['py']}) skor={g['score']} yem={g['dots']}")
        if c0 == c1 == 0:
            log("    KONSOL TAMAMEN SESSIZ — 'Gecersiz' yazisi hic yazilmadi (RAM kanitli)")
    else:
        g2 = vmctl.read_game()
        log(f"[F] SONUC: konum {((g2['px'],g2['py']) if g2 else 'okunamadi')} — hareket tetiklenemedi")

if __name__ == "__main__":
    main()
