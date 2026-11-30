#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
move_v3_final.py — SESSİZ MovePlayer hattı (tam doğrulanmış, 30.11.2026)

Öğrenilen tüm dersler:
  A) Askıda vmx süreci ölür -> okuma/yazma --vmem modunda yapılmalı.
  B) Resume SADECE şu ikisiyle doğrulanır: vmrun list >= 1 VE SystemTime
     (sanal okuma) ilerliyor. Askılı RAM'den okumak "ayakta" kanıtı değildir.
  C) Tetik ATOMİK olmalı: tek PS süreci içinde tıkla -> GetForegroundWindow
     doğrula -> Ctrl+G -> TEK ENTER. (Ayrı RPC adımları odak yarışını kaybeder;
     PostMessage VMware tarafından yoksayılır; PS C# kodunda // yorum OLMAZ.)
  D) Sessizlik: geçersiz-giriş puts'u (RVA 0x1973) askıda NOP'lanır; uyanma
     satırı labirenti GÜNCEL konumla yeniden çizer, 'Gecersiz' yazısı olmaz.
"""
import subprocess, json, time, sys, re, os, base64
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import vmctl

PID = 3832
BASE = 0x7FF6073E0000
LIVES, PX, PY = BASE + 0x4000, BASE + 0x4008, BASE + 0x400C
SCORE, DOTS = BASE + 0x4140, BASE + 0x4144
MAZE = BASE + 0x4010
INVALID_PUTS_VA = BASE + 0x1973
INVALID_PUTS_ORIG = "e8e80b0000"
NOP5 = "9090909090"
CONHOST_PID = 4936
GECERSIZ_HEX = "47006500630065007200730069007A00"
DIRECTION = 2
VMX_PATH = r"C:\Users\Admin\Documents\Virtual Machines\Clone of Admib\Clone of Admib.vmx"
VMEM_DIR = r"C:\Users\Admin\Documents\Virtual Machines\Clone of Admib"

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

def find_vmem():
    out = sh(f"C:\\\\Windows\\\\System32\\\\cmd.exe /c dir /od \"{VMEM_DIR}\\*.vmem\"")
    m = re.findall(r"(\d{2}\.\d{2}\.\d{4}\s+\d{2}:\d{2})\s+[\d,\.]+\s+(Clone of Admib-\S+\.vmem)", out)
    for t, name in m:
        if "Snapshot" not in name:
            return f"{VMEM_DIR}\\{name}"
    return None

def vg_read(va, n, suspended=False):
    if suspended:
        vmem = find_vmem()
        return sh(f"C:\\ZaiBridgeFolder\\vmxgate3.exe --vmem \"{vmem}\" read {PID} {va:X} {n}", timeout=240)
    return sh(f"C:\\ZaiBridgeFolder\\vmxgate3.exe --vmid {vmctl.vmx_pid()} read {PID} {va:X} {n}", timeout=240)

def read_state(suspended=False, tries=2):
    for _ in range(tries):
        out = vg_read(LIVES, 336, suspended)
        mem = vmctl.parse_dump(out) if out else {}
        if LIVES in mem and SCORE in mem:
            return {"lives": vmctl._u32(mem, LIVES), "px": vmctl._u32(mem, PX), "py": vmctl._u32(mem, PY),
                    "score": vmctl._u32(mem, SCORE), "dots": vmctl._u32(mem, DOTS)}
        time.sleep(2)
    return None

def peek5(va, suspended=False):
    if suspended:
        vmem = find_vmem()
        out = sh(f"C:\\ZaiBridgeFolder\\vmxgate3.exe --vmem \"{vmem}\" peek {PID} {va:X} 5", timeout=240)
    else:
        out = sh(f"C:\\ZaiBridgeFolder\\vmxgate3.exe --vmid {vmctl.vmx_pid()} peek {PID} {va:X} 5", timeout=240)
    if not out: return None
    m = re.search(r"heks:\s*([0-9A-Fa-f]+)", out)
    return m.group(1).lower() if m else None

def write5(va, hexb, suspended=False):
    if suspended:
        vmem = find_vmem()
        sh(f"C:\\ZaiBridgeFolder\\vmxgate3.exe --vmem \"{vmem}\" --yes write {PID} {va:X} {hexb}", timeout=240)
    else:
        sh(f"C:\\ZaiBridgeFolder\\vmxgate3.exe --vmid {vmctl.vmx_pid()} --yes write {PID} {va:X} {hexb}", timeout=240)
    time.sleep(1)
    return peek5(va, suspended) == hexb.lower()

def systemtime():
    out = sh(f"C:\\ZaiBridgeFolder\\vmxgate3.exe --vmid {vmctl.vmx_pid()} read {PID} 7FFE0014 8", timeout=240)
    if not out: return None
    m = re.search(r"000000007FFE0014\s+((?:[0-9A-F]{2}\s+){3}[0-9A-F]{2})", out)
    return m.group(1).replace(" ", "") if m else None

def vm_running_verified():
    out = sh("\"C:\\Program Files (x86)\\VMware\\VMware Workstation\\vmrun.exe\" list")
    if not [l for l in out.splitlines() if ".vmx" in l]:
        return False, "vmrun list bos"
    t1 = systemtime(); time.sleep(3); t2 = systemtime()
    if not t1 or not t2: return False, "SystemTime okunamadi"
    if t1 == t2: return False, f"SystemTime donuk ({t1})"
    return True, "canli"

def gecersiz_count():
    out = sh(f"C:\\ZaiBridgeFolder\\vmxgate3.exe --vmid {vmctl.vmx_pid()} search {CONHOST_PID} {GECERSIZ_HEX} --max 20", timeout=240)
    m = re.search(r"(\d+)\s*eslesme", out)
    return int(m.group(1)) if m else -1

# ---- ATOMIK TETIK (yorum YOK — PS C# icinde // yorumlari parse hatasi verir!) --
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
    IntPtr main = FindWindow("VMUIFrame", null);
    if (main == IntPtr.Zero) return "ERR|VMUIFrame yok";
    GetWindowText(main, sb, 256);
    string title = sb.ToString();
    if (!title.Contains("Clone of Admib")) return "ERR|yanlis VMUIFrame: " + title;
    RECT r; GetWindowRect(main, out r);
    int cx = (r.l + r.r) / 2, cy = r.t + 12;
    string log = "rect=" + r.l + "," + r.t + "," + r.r + "," + r.b;
    for (int i = 1; i <= 3; i++) {
      SetCursorPos(cx, cy);
      mouse_event(0x0002, 0, 0, 0, UIntPtr.Zero);
      mouse_event(0x0004, 0, 0, 0, UIntPtr.Zero);
      System.Threading.Thread.Sleep(400);
      IntPtr fg = GetForegroundWindow();
      log += ";deneme" + i + ":fg=" + (fg == main ? "VMWARE" : fg.ToString());
      if (fg == main) break;
    }
    if (GetForegroundWindow() != main) return "ERR|odak alinamadi|" + log;
    System.Threading.Thread.Sleep(200);
    keybd_event(0x11, 0x1D, 0, UIntPtr.Zero);
    keybd_event(0x47, 0x22, 0, UIntPtr.Zero);
    keybd_event(0x47, 0x22, 2, UIntPtr.Zero);
    keybd_event(0x11, 0x1D, 2, UIntPtr.Zero);
    System.Threading.Thread.Sleep(300);
    keybd_event(0x0D, 0x1C, 0, UIntPtr.Zero);
    keybd_event(0x0D, 0x1C, 2, UIntPtr.Zero);
    return "OK|" + log + "|ctrl_g+enter gonderildi";
  }
}'
[TRIG]::Run()
'''

def atomic_trigger():
    b64 = base64.b64encode(PS_ATOMIC.encode("utf-16-le")).decode()
    out = sh(f"C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe -NoProfile -EncodedCommand {b64}", timeout=120)
    for l in out.splitlines():
        if l.startswith(("OK|", "ERR|")):
            log(f"    atomik tetik -> {l[:160]}")
            return l.startswith("OK|")
    log("    ! tetik ciktisi anlasilamadi: " + out.strip()[:120])
    return False

def suspend_vm():
    log("[*] VM askiya aliniyor...")
    r = call("vm.suspend", {"index": 0, "timeout_ms": 300000})
    log(f"    -> {json.dumps(r, ensure_ascii=False)[:140]}")
    time.sleep(5)
    out = sh("\"C:\\Program Files (x86)\\VMware\\VMware Workstation\\vmrun.exe\" list")
    if [l for l in out.splitlines() if ".vmx" in l]:
        log("    ! hala listede — tekrar")
        call("vm.suspend", {"index": 0, "timeout_ms": 300000})
        time.sleep(5)

def resume_vm_verified(max_try=3):
    for i in range(max_try):
        r = call("vm.start", {"index": 0, "timeout_ms": 300000})
        log(f"    vm.start -> {json.dumps(r, ensure_ascii=False)[:130]}")
        if r.get("already_running"):
            out = sh(f"\"C:\\Program Files (x86)\\VMware\\VMware Workstation\\vmrun.exe\" -T ws start \"{VMX_PATH}\"", timeout=300)
            log(f"    ham vmrun: {' '.join(out.split()[:10])[:120]}")
        time.sleep(8)
        ok, neden = vm_running_verified()
        log(f"    canlilik: {ok} ({neden})")
        if ok: return True
    return False

def main():
    log(f"\n{'='*64}\n===== move_v3_FINAL: PID {PID} MovePlayer({DIRECTION}) TAM SESSIZ =====\n{'='*64}")
    ok, neden = vm_running_verified()
    log(f"[0] VM canlilik: {ok} ({neden})")
    if not ok:
        log("    ! VM canli degil — once resume"); return
    g0 = read_state()
    if not g0:
        log("    HATA: oyun okunamadi"); return
    log(f"[0] ONCE: ({g0['px']},{g0['py']}) skor={g0['score']} yem={g0['dots']}")

    out = vg_read(MAZE, 176)
    mem = vmctl.parse_dump(out) if out else {}
    dxy = {1:(-1,0),2:(1,0),3:(0,-1),4:(0,1)}
    dx, dy = dxy[DIRECTION]
    nx, ny = g0['px']+dx, g0['py']+dy
    cell = chr(mem.get(MAZE + ny*16 + nx, 0x3F)) if 0 <= ny < 11 and 0 <= nx < 16 else '?'
    log(f"[.] hedef ({nx},{ny}) = '{cell}'")
    if cell == '#':
        log("    DUVAR — iptal"); return

    c0 = gecersiz_count()
    c0_g[0] = c0
    log(f"[1] conhost baseline 'Gecersiz': {c0}")

    suspend_vm()
    vmem = find_vmem()
    log(f"[2] askida — vmem: {vmem}")
    out = sh(f"C:\\ZaiBridgeFolder\\vmxgate3.exe --vmem \"{vmem}\" calluser {PID} --dll Test_64.exe --func MovePlayer --rcx {DIRECTION} --yes", timeout=400)
    m = re.search(r"ripSlot GPA 0x([0-9A-Fa-f]+)", out)
    m2 = re.search(r"RIP slot: 0x[0-9A-F]+ -> 0x([0-9A-Fa-f]+) OK", out)
    for l in out.splitlines():
        if any(k in l for k in ["SECILEN", "ripSlot", "RIP slot", "RSP slot", "HAZIR", "HATA", "VM CALISIYOR"]):
            log("    " + l.strip()[:140])
    if not (m and m2):
        log("[3] HATA: yama olusamadi — resume, ENTER YOK")
        resume_vm_verified(); return
    rip_slot, cave = int(m.group(1), 16), int(m2.group(1), 16)
    log(f"[3] yama HAZIR: ripSlot={hex(rip_slot)} cave={hex(cave)}")

    cur = peek5(INVALID_PUTS_VA, suspended=True)
    log(f"[4] puts baytlari (askida): {cur}")
    silenced = False
    if cur == INVALID_PUTS_ORIG:
        silenced = write5(INVALID_PUTS_VA, NOP5, suspended=True)
        log(f"    NOP (vmem modu): {'OK' if silenced else 'BASARISIZ'}")
    elif cur == NOP5:
        silenced = True; log("    zaten NOP")
    else:
        log("    ! beklenmedik baytlar — NOP atlandi")

    log("[5] resume (dogrulanmis)...")
    if not resume_vm_verified():
        log("    !! resume basarisiz — manuel mudahale gerekebilir"); return

    time.sleep(5)
    g = read_state()
    if g and (g['px'], g['py']) != (g0['px'], g0['py']):
        log(f"[6] yama KENDILIGINDEN ateslendi: ({g['px']},{g['py']}) — 0 tus")
        finalize(g0, g, silenced, 0); return

    log("[6] atomik tetik...")
    atomic_trigger()
    fired = False
    t0 = time.time()
    while time.time() - t0 < 15:
        g = read_state()
        if g and (g['px'], g['py']) != (g0['px'], g0['py']):
            fired = True; break
        time.sleep(3)
    log(f"    konum = {(g['px'],g['py']) if g else 'okunamadi'}  fired={fired}")
    finalize(g0, g, silenced, 1)

def finalize(g0, g_last, silenced, enters):
    time.sleep(2)
    if silenced:
        okr = write5(INVALID_PUTS_VA, INVALID_PUTS_ORIG)
        log(f"[7] puts geri yazma: {'OK' if okr else 'BASARISIZ'}")
    c1 = gecersiz_count()
    log(f"[8] conhost 'Gecersiz': {c0_g[0]} -> {c1}")
    if g_last and (g_last['px'], g_last['py']) != (g0['px'], g0['py']):
        log(f"[F] BASARI: ({g0['px']},{g0['py']}) -> ({g_last['px']},{g_last['py']}) skor {g0['score']}->{g_last['score']} yem {g0['dots']}->{g_last['dots']} | ENTER={enters}")
        if c0_g[0] == c1 == 0 and silenced:
            log("    *** TAM SESSIZ: 'Gecersiz' YAZISI YOK (conhost RAM taramasi kanitli) ***")
    else:
        log(f"[F] hareket tetiklenemedi | ENTER={enters}")

c0_g = [0]
if __name__ == "__main__":
    c0_g[0] = -1
    main()
