#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
move_v2.py — MovePlayer güvenilir çağrı hattı (v2)

Önceki move_cycle.py'nin kök nedenleri (29.11.2026 oturum analizi):
  1) KOORdinat kör tıklama: suspend/resume sonrası VMware penceresi/odak
     değişince (900,295) sabit tıklaması ya konsola ya da bambaşka yere
     gidiyordu; ENTER bazen VMware diyaloğuna düşüyordu ("vm kapandı" olayı).
  2) Kör ENTER tekrarı: konum değişmeyince 4 kez ENTER yollanıyordu; her
     ENTER oyunda "Geçersiz giriş" + tüm labirent yeniden çizimi -> konsol
     spam görüntüsü.
  3) Doğrulama yoktu: frame tüketildi mi / hareket gerçekleşti mi RAM'den
     kanıtlanmıyordu.

v2 iyileştirmeleri:
  + VMware penceresi HWND ile bulunur, GetWindowRect ile CANLI koordinat
    çözülür (screenshot tahmini yok), başlık çubuğu ortasına tıklanır.
  + Ctrl+G (girdiyi konuğa ver) + TEK ENTER.
  + Her ENTER'dan sonra RAM'den konum okunır; değiştiyse ENTER bitar.
  + Frame tüketilmediyse calluser --checkslot ile yama slotu okunur:
    slotta shellcode adresi duruyorsa thread hâlâ NtReadFile'da bekliyor
    (ENTER konsola gitmedi demektir), yoksa yama tüketilmiştir.
  + Toplam en fazla 3 ENTER; her biri doğrulanmış.

Kullanim: python3 move_v2.py <1|2|3|4>  (1=SOL 2=SAĞA 3=YUKARI 4=AŞAĞI)
"""
import subprocess, json, time, sys, re, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import vmctl

DIRNAME = {1: "SOL", 2: "SAGA(+x)", 3: "YUKARI(-y)", 4: "ASAGI(+y)"}
VMX_PATH = r"C:\Users\Admin\Documents\Virtual Machines\Clone of Admib\Clone of Admib.vmx"
VMEM_DIR = r"C:\Users\Admin\Documents\Virtual Machines\Clone of Admib"
ZB = "/home/z/my-project/scripts/zb.sh"
EVID = "/home/z/my-project/download/move_v2_log.txt"

log_f = open(EVID, "a", encoding="utf-8")
def log(msg):
    print(msg)
    log_f.write(msg + "\n"); log_f.flush()

# ---------------------------------------------------------------- bridge ---
def call(method, args, timeout=200):
    r = subprocess.run([ZB, "call", method, json.dumps(args)],
                       capture_output=True, text=True, timeout=timeout)
    for line in r.stdout.splitlines():
        if line.startswith("{"):
            try: return json.loads(line)
            except Exception: pass
    return {"raw": r.stdout[-400:]}

def sh(cmd, timeout=300):
    return vmctl.sh(cmd, timeout=timeout)

# ------------------------------------------------------------ vmware win ---
def find_vmware_hwnd():
    """Başlığı 'Clone of Admib - VMware Workstation' olan pencerenin HWND'si."""
    out = sh("C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe -NoProfile -Command \"(Get-Process vmware -ErrorAction SilentlyContinue | Where-Object {$_.MainWindowTitle -like '*Clone of Admib*'} | Select-Object -First 1).MainWindowHandle\"")
    m = re.search(r"(\d+)", out)
    if not m or int(m.group(1)) == 0:
        return None
    return int(m.group(1))

def window_state(hwnd):
    """(rect, is_iconic) döndürür."""
    out = sh(f"C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe -NoProfile -Command \"Add-Type 'using System;using System.Runtime.InteropServices;public class W2{{[DllImport(\\\"user32.dll\\\")]public static extern bool GetWindowRect(IntPtr h,out R2 r);[DllImport(\\\"user32.dll\\\")]public static extern bool IsIconic(IntPtr h);public struct R2{{public int l,t,rr,b;}}}}'; $r=New-Object W2+R2; [W2]::GetWindowRect([IntPtr]{hwnd},[ref]$r)|Out-Null; Write-Output (''+[W2]::IsIconic([IntPtr]{hwnd})+' '+$r.l+' '+$r.t+' '+$r.rr+' '+$r.b)\"")
    m = re.search(r"(True|False)\s+(-?\d+)\s+(-?\d+)\s+(-?\d+)\s+(-?\d+)", out)
    if not m: return None, True
    iconic = m.group(1) == "True"
    rect = (int(m.group(2)), int(m.group(3)), int(m.group(4)), int(m.group(5)))
    return rect, iconic

# ------------------------------------------------------------- vm akışı ----
def find_vmem():
    out = sh(f"C:\\\\Windows\\\\System32\\\\cmd.exe /c dir /od \"{VMEM_DIR}\\*.vmem\"")
    m = re.findall(r"(\d{2}\.\d{2}\.\d{4}\s+\d{2}:\d{2})\s+[\d,\.]+\s+(Clone of Admib-\S+\.vmem)", out)
    for t, name in m:
        if "Snapshot" not in name:
            return f"{VMEM_DIR}\\{name}"
    return None

def suspend_vm():
    log("[*] VM askiya aliniyor (vmrun suspend)...")
    r = call("vm.suspend", {"index": 0, "timeout_ms": 300000})
    log(f"    -> {json.dumps(r, ensure_ascii=False)[:200]}")
    time.sleep(3)
    # dondugunu dogrula: vmrun list cikisinda vmx satiri kaybolur
    out = sh("\"C:\\Program Files (x86)\\VMware\\VMware Workstation\\vmrun.exe\" list")
    running = [l for l in out.splitlines() if ".vmx" in l]
    log(f"    vmrun list: {len(running)} calisan vm -> {running[:2]}")
    return len(running) == 0

def resume_vm():
    """vm.start 'already_running' tuzağına düşmez: önce köprü, olmazsa ham vmrun."""
    r = call("vm.start", {"index": 0, "timeout_ms": 300000})
    if r.get("already_running"):
        log("[*] kopru 'already_running' dedi -> ham vmrun start (resume)...")
        out = sh(f"\"C:\\Program Files (x86)\\VMware\\VMware Workstation\\vmrun.exe\" -T ws start \"{VMX_PATH}\"", timeout=300)
        log("    vmrun: " + out.strip().splitlines()[-1][:120] if out.strip() else "    vmrun: (bos)")
    else:
        log(f"    -> {json.dumps(r, ensure_ascii=False)[:160]}")

def wait_guest_up(timeout=90):
    """Konuk ayakta mı: oyun durumunu okuyabilmek + SystemTime ilerliyor."""
    t0 = time.time()
    while time.time() - t0 < timeout:
        g = vmctl.read_game()
        if g:
            return g, time.time() - t0
        time.sleep(4)
    return None, timeout

# ------------------------------------------------------------ odak+ENTER ---
def focus_vmware_and_enter():
    """VMware penceresini canlı koordinatla odakla, Ctrl+G, tek ENTER."""
    hwnd = find_vmware_hwnd()
    if not hwnd:
        log("    ! VMware HWND bulunamadi")
        return False
    rect, iconic = window_state(hwnd)
    if iconic or not rect:
        log("    * pencere simge durumunda -> restore")
        call("win.restore", {"hwnd": str(hwnd)})
        time.sleep(1.5)
        rect, iconic = window_state(hwnd)
    if not rect:
        log("    ! rect alinamadi")
        return False
    l, t, rr, b = rect
    cx, cy = (l + rr) // 2, t + 12          # baslik cubugu ortasi
    log(f"    * VMware pencere rect=({l},{t})-({rr},{b}) -> baslik cubugu tiklamasi ({cx},{cy})")
    call("input.click", {"x": cx, "y": cy})
    time.sleep(0.8)
    call("input.keys", {"keys": "{CTRL}g"})   # girdiyi konuka yakala
    time.sleep(0.6)
    call("input.keys", {"keys": "{ENTER}"})
    log("    * Ctrl+G + ENTER gonderildi")
    return True

# ----------------------------------------------------------------- ana ----
def move(direction, max_enters=3):
    label = DIRNAME.get(direction, str(direction))
    log(f"\n{'='*62}\n===== MovePlayer({direction}) [{label}] =====\n{'='*62}")

    # 0) oncesi durumu
    g0 = vmctl.read_game()
    if not g0:
        log("[0] HATA: oyun durumu okunamadi (VM/oyun ayakta mi?)")
        return None
    log(f"[0] ONCE: konum=({g0['px']},{g0['py']}) skor={g0['score']} yem={g0['dots']} can={g0['lives']}")

    # hedef hucre duvar mi? (MovePlayer '#' disinda her seye izin verir)
    maze = vmctl.read_hex("*Test_64.exe", vmctl.GAME_BASE + 0x4010, 176)
    mm = vmctl.parse_dump(maze)
    dxy = {1:(-1,0),2:(1,0),3:(0,-1),4:(0,1)}
    dx, dy = dxy[direction]
    nx, ny = g0['px']+dx, g0['py']+dy
    cell = chr(mm.get(vmctl.GAME_BASE + 0x4010 + ny*16 + nx, 0x3F)) if 0 <= ny < 11 and 0 <= nx < 16 else '?'
    if cell == '#':
        log(f"[!] UYARI: hedef hucre ({nx},{ny}) = '#' DUVAR — MovePlayer oyun kurallarina gore hareketi REDDEDER.")
        log("    (onceki oturumdaki 'SOL/YUKARI calismadi' algisinin bir bileseni de buydu: gorunur hareket olmaz)")
        return ("BLOCKED_WALL", g0)
    log(f"[.] hedef hucre ({nx},{ny}) = '{cell}' (serbest)")

    # 1) canli probe: frame durumu (sanity)
    vmid0 = vmctl.vmx_pid()
    out = sh(f"C:\\ZaiBridgeFolder\\vmxgate3.exe --vmid {vmid0} calluser *Test_64.exe --dll Test_64.exe --func MovePlayer --probe", timeout=300)
    frames = [l for l in out.splitlines() if "RIP=" in l]
    log(f"[1] canli probe: {len(frames)} aday frame")
    for f in frames: log("    " + f.strip()[:120])

    # 2)+3) suspend + calluser — v1.5 SPAM KORUMALI yeniden deneme disiplini:
    #    yama olusmazsa (orn. hedef thread o anda syscall parkinda degildi ve
    #    RAM'de onun DTB'siyle cevrilen bir trap frame yoktu) VM RESUME edilir,
    #    thread durumu degisir, butun dongu YENIDEN denenir (en fazla 3 kez).
    #    Yama hic olusmazsa HICBIR ENTER gonderilmez — "konsol spam'i" imkansiz.
    rip_slot = None
    cave = None
    patch_ok = False
    out = ""
    for deneme in range(3):
        ok_suspend = suspend_vm()
        if not ok_suspend:
            log("    ! vmrun list hala vm gosteriyor — bir kez daha suspend")
            suspend_vm()
        vmid = vmctl.vmx_pid()
        if vmid:
            cmd = f"C:\\ZaiBridgeFolder\\vmxgate3.exe --vmid {vmid} calluser *Test_64.exe --dll Test_64.exe --func MovePlayer --rcx {direction} --yes"
        else:
            vmem = find_vmem()
            log(f"    vmx yok -> vmem: {vmem}")
            cmd = f"C:\\ZaiBridgeFolder\\vmxgate3.exe --vmem \"{vmem}\" calluser *Test_64.exe --dll Test_64.exe --func MovePlayer --rcx {direction} --yes"
        out = sh(cmd, timeout=400)
        if "VM CALISIYOR" in out:
            log("    ! calluser: VM hala calisiyor — suspend tekrar")
            continue
        m = re.search(r"ripSlot GPA 0x([0-9A-Fa-f]+)", out)
        m2 = re.search(r"RIP slot: 0x[0-9A-F]+ -> 0x([0-9A-Fa-f]+) OK", out)
        key = [l for l in out.splitlines() if any(k in l for k in
               ["[1]","[4]","[5]","[6]","[7]","[9]","SHELLCODE","rcx=","RIP slot","RSP slot","HATA","HAZIR","SECILEN"])]
        for l in key: log("    " + l.strip()[:150])
        if m and m2:
            rip_slot = int(m.group(1), 16)
            cave = int(m2.group(1), 16)
            patch_ok = True
            log(f"    ripSlot GPA = {hex(rip_slot)}  cave = {hex(cave)}  (yama HAZIR)")
            break
        log(f"    ! deneme {deneme+1}/3: yama olusamadi — VM devam ettirilip tekrar denenecek")
        resume_vm()
        wait_guest_up(60)

    if not patch_ok:
        log("[3] HATA: 3 denemede yama olusamadi (frame yok) — ENTER GONDERILMIYOR (spam korumasi)")
        log("    (VM suspend kaldiysa devam ettiriliyor)")
        resume_vm()
        return ("NO_PATCH", g0)

    # 4) resume
    resume_vm()
    log("[4] VM devam ettirildi, konuk ayaga kalkmasi bekleniyor...")
    g1, dt = wait_guest_up(90)
    if not g1:
        log("    ! konuk okunamadi (devam ediliyor)")
    else:
        log(f"    konuk ayakta ({dt:.0f}s) — konum=({g1['px']},{g1['py']})")

    # 5) tetik: tek tek ENTER, her seferinde dogrula
    fired = False
    for attempt in range(1, max_enters + 1):
        focus_vmware_and_enter()
        t0 = time.time()
        while time.time() - t0 < 12:
            g = vmctl.read_game()
            if g and (g['px'], g['py']) != (g0['px'], g0['py']):
                fired = True
                break
            time.sleep(3)
        log(f"[5] ENTER #{attempt}: konum = {((g['px'],g['py']) if g else 'okunamadi')}")
        if fired:
            break
        # slot tuketildi mi? (yama duruyorsa ENTER konsola gitmemis demektir)
        if rip_slot:
            vmid2 = vmctl.vmx_pid()
            if vmid2:
                o = sh(f"C:\\ZaiBridgeFolder\\vmxgate3.exe --vmid {vmid2} calluser *Test_64.exe --dll Test_64.exe --func MovePlayer --probe --checkslot {rip_slot:X}", timeout=300)
                sl = [l for l in o.splitlines() if "yama slotu" in l]
                for s in sl: log("    " + s.strip()[:150])
                mm2 = re.search(r"RIP=([0-9A-Fa-f]+)", "".join(sl))
                if mm2 and cave and int(mm2.group(1), 16) == cave:
                    log("    => yama slotu HENUZ duruyor: thread NtReadFile'da bekliyor (ENTER konsola ulasmadi)")
                elif mm2:
                    log("    => yama slotu degismis: frame turulmus (shellcode calismis olmali)")

    g2 = vmctl.read_game()
    if fired and g2:
        log(f"[6] SONUC: ({g0['px']},{g0['py']}) -> ({g2['px']},{g2['py']})  [{label}]  skor {g0['score']}->{g2['score']} yem {g0['dots']}->{g2['dots']}")
        return ("OK", g2)
    if g2 and (g2['px'], g2['py']) == (g0['px'], g0['py']):
        log("[6] SONUC: konum degismedi — hareket tetiklenemedi veya oyun reddetti")
        return ("NO_MOVE", g2)
    log("[6] SONUC: belirsiz (oyun okunamadi)")
    return ("UNKNOWN", g2)

if __name__ == "__main__":
    if len(sys.argv) < 2 or sys.argv[1] not in ("1", "2", "3", "4"):
        print("kullanim: move_v2.py <1|2|3|4>   (1=SOL 2=SAGA 3=YUKARI 4=ASAGI)")
        sys.exit(1)
    res = move(int(sys.argv[1]))
    log(f"\nFINAL: {res[0] if isinstance(res, tuple) else res}")
