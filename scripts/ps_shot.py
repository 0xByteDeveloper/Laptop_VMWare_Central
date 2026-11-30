#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ps_shot.py — köprünün takılan 'shot' kapisina alternatif:
fs.write ile PS1 yazar -> sh ile calistirir -> fs.read ile b64 dosyayi getirir.
Kullanim: python3 ps_shot.py <cikti.jpg> [--hwnd 0x1E0C1A]
"""
import sys, json, base64, subprocess, time

ZB = "/home/z/my-project/scripts/zb.sh"
HOST_PS1 = "C:\\\\ZaiBridgeFolder\\\\shot2.ps1"
HOST_JPG = "C:\\\\ZaiBridgeFolder\\\\shot2.jpg"

def call(method, args, timeout=200):
    r = subprocess.run([ZB, "call", method, json.dumps(args)],
                       capture_output=True, text=True, timeout=timeout)
    for line in r.stdout.splitlines():
        if line.startswith("{"):
            try: return json.loads(line)
            except Exception: pass
    return {"raw": r.stdout, "err": r.stderr}

PS1 = r'''
param([string]$HwndHex = "")
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
$w = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
$x=0; $y=0; $cw=$w.Width; $ch=$w.Height
if ($HwndHex -ne "") {
  Add-Type @"
using System;
using System.Runtime.InteropServices;
public class SH9 {
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out R r);
  [DllImport("user32.dll")] public static extern bool IsIconic(IntPtr h);
  public struct R { public int l, t, rr, b; }
}
"@
  $hw = [IntPtr]::new([Convert]::ToInt64($HwndHex, 16))
  $r = New-Object SH9+R
  [SH9]::GetWindowRect($hw, [ref]$r) | Out-Null
  if ($r.rr - $r.l -lt 50 -or $r.b - $r.t -lt 50) { Write-Output "RECT_GECERSIZ"; exit 1 }
  $x = $r.l; $y = $r.t; $cw = $r.rr - $l2; $cw = $r.rr - $r.l; $ch = $r.b - $r.t
}
$bmp = New-Object System.Drawing.Bitmap($cw, $ch)
$g = [System.Drawing.Graphics]::FromImage($bmp)
$g.CopyFromScreen($x, $y, 0, 0, (New-Object System.Drawing.Size($cw, $ch)))
$codec = [System.Drawing.Imaging.ImageCodecInfo]::GetImageEncoders() | Where-Object { $_.MimeType -eq "image/jpeg" }
$ep = New-Object System.Drawing.Imaging.EncoderParameters(1)
$ep.Param[0] = New-Object System.Drawing.Imaging.EncoderParameter([System.Drawing.Imaging.Encoder]::Quality, [long]55)
$bmp.Save("C:\ZaiBridgeFolder\shot2.jpg", $codec, $ep)
$g.Dispose(); $bmp.Dispose()
Write-Output ("OK " + $cw + "x" + $ch)
'''

def main():
    out_path = sys.argv[1] if len(sys.argv) > 1 else "/home/z/my-project/download/host_ps.jpg"
    hwnd = None
    if "--hwnd" in sys.argv:
        hwnd = sys.argv[sys.argv.index("--hwnd") + 1]

    # 1) PS1'i host'a yaz
    r = call("fs.write", {"path": HOST_PS1, "text": PS1})
    if "err" in r and r.get("err"):
        print("fs.write PS1 hatasi:", r.get("err") or r.get("raw", "")[:200]); return None

    # 2) calistir
    cmd = f"C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe -NoProfile -ExecutionPolicy Bypass -File {HOST_PS1}"
    if hwnd:
        cmd += f" -HwndHex {hwnd}"
    rr = subprocess.run([ZB, "sh", cmd], capture_output=True, text=True, timeout=200)
    out = ""
    for line in rr.stdout.splitlines():
        if line.startswith("{"):
            try:
                out = json.loads(line).get("out", "")
            except Exception: pass
    if "OK" not in out:
        print("PS1 calisma hatasi:", out[-300:]); return None
    print("    PS:", out.strip().splitlines()[-1])

    # 3) dosyayi oku
    r = call("fs.read", {"path": HOST_JPG, "max": 3 * 1024 * 1024})
    b64 = r.get("b64", "")
    if not b64:
        print("fs.read hatasi:", r.get("err") or str(r)[:200]); return None
    data = base64.b64decode(b64)
    with open(out_path, "wb") as f:
        f.write(data)
    print(f"kaydedildi: {out_path} ({len(data)//1024} KB)")
    return out_path

if __name__ == "__main__":
    main()
