#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
move_v3_taze.py — SESSİZ MovePlayer hattının uçtan uca testi (PID belirli)

Bu oturumda öğrenilen dersler uygulandı:
  - resume DOĞRULAMASI: vmrun list >= 1 VE SystemTime (sanal okuma, herhangi bir
    süreç DTB'si) ilerliyor olmalı — askılı VM'den okuma "ayakta" kanıtı DEĞİL.
  - PID açık verilir (3832): konukta iki Test_64 var (1680=restore edilmiş eski
    oturum, eski yaması nötralize edildi; 3832=taze oyun).
  - Tetik: v2'nin kanıtlanmış yolu — canlı GetWindowRect başlık çubuğu tıklaması
    + Ctrl+G + TEK ENTER. (PostMessage deneysel olarak REDDEDİLDİ: VMware
    VMUIFrame/GuestWindow/MKSEmbedded'e postalanan WM_KEYDOWN'u yoksayar.)
  - SESSİZLİK: geçersiz-giriş puts'u (RVA 0x1973) askıda iken NOP'lanır;
    uyanma satırı labirenti GÜNCEL konumla yeniden çizer, hata yazısı YOK.
"""
import subprocess, json, time, sys, re, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import vmctl

PID   = 3832          # taze Test_64.exe
BASE  = 0x7FF6073E0000
LIVES = BASE + 0x4000
PX    = BASE + 0x4008
PY    = BASE + 0x400C
SCORE = BASE + 0x4140
DOTS  = BASE + 0x4144
MAZE  = BASE + 0x4010
INVALID_PUTS_VA = BASE + 0x1973
INVALID_PUTS_ORIG = "e8e80b0000"
NOP5 = "9090909090"
CONHOST_PID = 4936
GECERSIZ_HEX = "47006500630065007200730069007A00"
DIRECTION = 2        # SAGA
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

def vg(*args, timeout=300):
    """vmxgate3 --vmid <aktif vmx> ... (PID açık verilmiş komut parçaları)"""
    vmid = vmctl.vmx_pid()
    if not vmid: return ""
    return sh(f"C:\\ZaiBridgeFolder\\vmxgate3.exe --vmid {vmid} " + " ".join(str(a) for a in args), timeout=timeout)

def read_state(tries=3):
    for _ in range(tries):
        out = sh(f"C:\\ZaiBridgeFolder\\vmxgate3.exe --vmid {vmctl.vmx_pid()} read {PID} {LIVES:X} 336", timeout=240)
        mem = vmctl.parse_dump(out) if out else {}
        if LIVES in mem and SCORE in mem:
            return {"lives": vmctl._u32(mem, LIVES), "px": vmctl._u32(mem, PX),
                    "py": vmctl._u32(mem, PY), "score": vmctl._u32(mem, SCORE),
                    "dots": vmctl._u32(mem, DOTS)}
        time.sleep(3)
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

def systemtime():
    out = sh(f"C:\\ZaiBridgeFolder\\vmxgate3.exe --vmid {vmctl.vmx_pid()} read {PID} 7FFE0014 8", timeout=240)
    if not out: return None
    m = re.search(r"000000007FFE0014\s+((?:[0-9A-F]{2}\s+){3}[0-9A-F]{2})", out)
    return m.group(1).replace(" ", "") if m else None

def vm_running_verified():
    """vmrun list >=1 VE SystemTime ilerliyor."""
    out = sh("\"C:\\Program Files (x86)\\VMware\\VMware Workstation\\vmrun.exe\" list")
    running = [l for l in out.splitlines() if ".vmx" in l]
    if not running:
        return False, "vmrun list bos"
    t1 = systemtime(); time.sleep(3); t2 = systemtime()
    if not t1 or not t2:
        return False, "SystemTime okunamadi"
    if t1 == t2:
        return False, f"SystemTime donuk ({t1})"
    return True, "canli"

def suspend_vm():
    log("[*] VM askiya aliniyor...")
    r = call("vm.suspend", {"index": 0, "timeout_ms": 300000})
    log(f"    -> {json.dumps(r, ensure_ascii=False)[:160]}")
    time.sleep(4)
    out = sh("\"C:\\Program Files (x86)\\VMware\\VMware Workstation\\vmrun.exe\" list")
    running = [l for l in out.splitlines() if ".vmx" in l]
    if running:
        log("    ! hala listede — bir kez daha")
        call("vm.suspend", {"index": 0, "timeout_ms": 300000})
        time.sleep(4)
    return True

def resume_vm_verified(max_try=3):
    for i in range(max_try):
        r = call("vm.start", {"index": 0, "timeout_ms": 300000})
        log(f"    vm.start -> {json.dumps(r, ensure_ascii=False)[:140]}")
        if r.get("already_running"):
            log("    ham vmrun start (resume)...")
            out = sh(f"\"C:\\Program Files (x86)\\VMware\\VMware Workstation\\vmrun.exe\" -T ws start \"{VMX_PATH}\"", timeout=300)
            log(f"    vmrun cikti: {' '.join(out.split()[:12])[:140]}")
        time.sleep(8)
        ok, neden = vm_running_verified()
        log(f"    canlilik: {ok} ({neden})")
        if ok: return True
        log(f"    ! resume dogrulanamadi ({neden}) — deneme {i+1}/{max_try}")
    return False

def find_vmem():
    out = sh(f"C:\\\\Windows\\\\System32\\\\cmd.exe /c dir /od \"{VMEM_DIR}\\*.vmem\"")
    m = re.findall(r"(\d{2}\.\d{2}\.\d{4}\s+\d{2}:\d{2})\s+[\d,\.]+\s+(Clone of Admib-\S+\.vmem)", out)
    for t, name in m:
        if "Snapshot" not in name:
            return f"{VMEM_DIR}\\{name}"
    return None

def trigger_v2():
    """v2 kanıtlanmış tetik: canlı rect başlık çubuğu tıklaması + Ctrl+G + TEK ENTER."""
    out = sh("C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe -NoProfile -Command \"(Get-Process vmware -ErrorAction SilentlyContinue | Where-Object {$_.MainWindowTitle -like '*Clone of Admib*'} | Select-Object -First 1).MainWindowHandle\"")
    m = re.search(r"(\d+)", out)
    if not m or int(m.group(1)) == 0:
        log("    ! HWND yok"); return False
    hwnd = int(m.group(1))
    out2 = sh(f"C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe -NoProfile -Command \"Add-Type 'using System;using System.Runtime.InteropServices;public class W2{{[DllImport(\\\"user32.dll\\\")]public static extern bool GetWindowRect(IntPtr h,out R2 r);public struct R2{{public int l,t,rr,b;}}}}'; $r=New-Object W2+R2; [W2]::GetWindowRect([IntPtr]{hwnd},[ref]$r)|Out-Null; Write-Output (''+$r.l+' '+$r.t+' '+$r.rr+' '+$r.b)\"")
    mm = re.search(r"(-?\d+)\s+(-?\d+)\s+(-?\d+)\s+(-?\d+)", out2)
    if not mm:
        log("    ! rect yok"); return False
    l, t, rr, b = map(int, mm.groups())
    cx, cy = (l + rr) // 2, t + 12
    log(f"    * rect=({l},{t})-({rr},{b}) -> baslik tiklamasi ({cx},{cy})")
    call("input.click", {"x": cx, "y": cy})
    time.sleep(0.9)
    call("input.keys", {"keys": "{CTRL}g"})
    time.sleep(0.6)
    call("input.keys", {"keys": "{ENTER}"})
    log("    * tiklama + Ctrl+G + TEK ENTER")
    return True

def gecersiz_count():
    vmid = vmctl.vmx_pid()
    out = sh(f"C:\\ZaiBridgeFolder\\vmxgate3.exe --vmid {vmid} search {CONHOST_PID} {GECERSIZ_HEX} --max 20", timeout=240)
    m = re.search(r"(\d+)\s*eslesme", out)
    return int(m.group(1)) if m else -1

def main():
    log(f"\n{'='*64}\n===== move_v3_taze: PID {PID} MovePlayer({DIRECTION}) SESSIZ =====\n{'='*64}")
    g0 = read_state()
    if not g0:
        log("[0] HATA: oyun durumu okunamadi"); return
    log(f"[0] ONCE: konum=({g0['px']},{g0['py']}) skor={g0['score']} yem={g0['dots']} can={g0['lives']}")
    if (g0['px'], g0['py']) != (1, 1):
        log("    ! beklenmedik konum — yine de devam")

    # duvar kontrolu
    out = sh(f"C:\\ZaiBridgeFolder\\vmxgate3.exe --vmid {vmctl.vmx_pid()} read {PID} {MAZE:X} 176", timeout=240)
    mem = vmctl.parse_dump(out) if out else {}
    dxy = {1:(-1,0),2:(1,0),3:(0,-1),4:(0,1)}
    dx, dy = dxy[DIRECTION]
    nx, ny = g0['px']+dx, g0['py']+dy
    cell = chr(mem.get(MAZE + ny*16 + nx, 0x3F)) if 0 <= ny < 11 and 0 <= nx < 16 else '?'
    log(f"[.] hedef hucre ({nx},{ny}) = '{cell}'")
    if cell == '#':
        log("    DUVAR — iptal"); return

    # 1) canlilik on kosulu
    ok, neden = vm_running_verified()
    log(f"[1] VM canlilik: {ok} ({neden})")
    if not ok:
        log("    ! VM canli degil — once resume gerek"); return

    # 2) conhost baseline
    c0 = gecersiz_count()
    c0_d[0] = c0
    log(f"[2] conhost({CONHOST_PID}) 'Gecersiz' baseline: {c0}")

    # 3) suspend + calluser + NOP
    suspend_vm()
    vmid = vmctl.vmx_pid()
    if vmid:
        cmd = f"C:\\ZaiBridgeFolder\\vmxgate3.exe --vmid {vmid} calluser {PID} --dll Test_64.exe --func MovePlayer --rcx {DIRECTION} --yes"
    else:
        vmem = find_vmem()
        cmd = f"C:\\ZaiBridgeFolder\\vmxgate3.exe --vmem \"{vmem}\" calluser {PID} --dll Test_64.exe --func MovePlayer --rcx {DIRECTION} --yes"
    out = sh(cmd, timeout=400)
    m = re.search(r"ripSlot GPA 0x([0-9A-Fa-f]+)", out)
    m2 = re.search(r"RIP slot: 0x[0-9A-F]+ -> 0x([0-9A-Fa-f]+) OK", out)
    for l in out.splitlines():
        if any(k in l for k in ["SECILEN", "SHELLCODE", "ripSlot", "RIP slot", "RSP slot", "HAZIR", "HATA", "VM CALISIYOR"]):
            log("    " + l.strip()[:150])
    if not (m and m2):
        log("[3] HATA: yama olusamadi — resume ediliyor, ENTER YOK")
        resume_vm_verified()
        return
    rip_slot, cave = int(m.group(1), 16), int(m2.group(1), 16)
    log(f"[3] yama HAZIR: ripSlot={hex(rip_slot)} cave={hex(cave)}")

    # NOP
    cur = peek5(INVALID_PUTS_VA)
    log(f"[4] puts baytlari ({hex(INVALID_PUTS_VA)}): {cur}")
    silenced = False
    if cur == INVALID_PUTS_ORIG:
        silenced = write5(INVALID_PUTS_VA, NOP5)
        log(f"    NOP yazma: {'OK' if silenced else 'BASARISIZ'}")
    elif cur == NOP5:
        silenced = True; log("    zaten NOP")
    else:
        log("    ! beklenmedik baytlar — NOP atlandi")

    # 4) DOGRULANMIS resume
    log("[5] resume (dogrulanmis)...")
    if not resume_vm_verified():
        log("    !! resume basarisiz — VM askida kalabilir! Manuel mudahale gerekli")
        return

    # kendiliginden atesleme kontrolu
    time.sleep(5)
    g = read_state()
    if g and (g['px'], g['py']) != (g0['px'], g0['py']):
        log(f"[6] yama resume'da KENDILIGINDEN ateslendi: ({g['px']},{g['py']}) — 0 tus")
        finalize(g0, g, silenced, 0)
        return

    # 5) tetik: v2 hatti, TEK ENTER
    log("[6] tetik: baslik tiklamasi + Ctrl+G + TEK ENTER")
    trigger_v2()
    fired = False
    t0 = time.time()
    while time.time() - t0 < 15:
        g = read_state()
        if g and (g['px'], g['py']) != (g0['px'], g0['py']):
            fired = True; break
        time.sleep(3)
    log(f"    sonuc: konum = {(g['px'],g['py']) if g else 'okunamadi'}  fired={fired}")

    # (tek ENTER bitti — tekrar YOK. Gerekirse operator karari.)
    finalize(g0, g, silenced, 1)

def finalize(g0, g_last, silenced, enters):
    time.sleep(2)
    if silenced:
        ok = write5(INVALID_PUTS_VA, INVALID_PUTS_ORIG)
        log(f"[7] puts geri yazma: {'OK' if ok else 'BASARISIZ'}")
    c1 = gecersiz_count()
    log(f"[8] conhost 'Gecersiz' olcum: {c0_d[0]} -> {c1}")
    if g_last:
        log(f"[F] SONUC: ({g0['px']},{g0['py']}) -> ({g_last['px']},{g_last['py']}) skor {g0['score']}->{g_last['score']} yem {g0['dots']}->{g_last['dots']} | ENTER={enters}")
        if c0_d[0] == c1 == 0 and silenced:
            log("    *** KONSOL TAMAMEN SESSIZ — 'Gecersiz' hic yazilmadi (RAM kanitli) ***")
    else:
        log(f"[F] oyun okunamadi | ENTER={enters}")

c0_d = [0]
if __name__ == "__main__":
    # baseline'i global tut (finalize icin)
    g0x = None
    main()
