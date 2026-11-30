#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
move_v3.py — MovePlayer güvenilir + SESSİZ çağrı hattı (v3, 30.11.2026)

Kullanıcı şikâyeti (x1): "MovePlayer denemek için sürekli ENTER basıyor
Test_64.exe'nin konsolunda" — v2'de her uyanma ENTER'ı oyunda
"(!) Gecersiz/bos giris (Enter?)" + labirent yeniden çizimi üretiyordu.

v3 kök çözümü (üç parça):
  1) SESSİZ UYANMA: oyunun geçersiz-giriş puts çağrısı (RVA 0x1973, 5 baytlık
     'call puts') VM askıda iken NOP'lanır → boş satır HİÇ hata metni yazdırmaz.
     Labirent yeniden çizimi @'ı RAM'deki GÜNCEL g_px/g_py'den okuduğu için
     uyanma ENTER'ı ekranı yeni konumla TEMİZ günceller (Katman-3 senkronu bedava).
     Doğrulama sonrası orijinal 5 bayt geri yazılır (oyun eski haline döner).
  2) ODAKSIZ TETİK: uyanma ENTER'ı PostMessage ile VMware.GuestWindow'a gider:
     başlık çubuğu tıklaması YOK, Ctrl+G YOK, odak çalma YOK, SendInput YOK.
  3) SIKI ENTER BÜTÇESİ: 1 PostMessage; checkslot "ulaşmadı" derse 1 tekerrür;
     o da ulaşmazsa 1 kez odak+SendInput (v2 hattı). Hiçbiri kör değil —
     her adım RAM (yama slotu + konum) kanıtıyla doğrulanır. Yama hiç
     oluşmazsa HİÇ ENTER gönderilmez.

Kullanım: python3 move_v3.py <1|2|3|4>   (1=SOL 2=SAĞA 3=YUKARI 4=AŞAĞI)
"""
import subprocess, json, time, sys, re, os, base64
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import vmctl

DIRNAME = {1: "SOL", 2: "SAGA(+x)", 3: "YUKARI(-y)", 4: "ASAGI(+y)"}
VMX_PATH = r"C:\Users\Admin\Documents\Virtual Machines\Clone of Admib\Clone of Admib.vmx"
VMEM_DIR = r"C:\Users\Admin\Documents\Virtual Machines\Clone of Admib"

# --- oyun geometrisi (statik analiz: test64_img_full.bin, offset==RVA) -------
GAME_BASE = vmctl.GAME_BASE                 # 0x7FF6073E0000 (pe komutuyla bu boot doğrulandı)
INVALID_PUTS_VA = GAME_BASE + 0x1973        # 'call puts' — geçersiz giriş yazısı
INVALID_PUTS_ORIG = "e8e80b0000"            # orijinal 5 bayt
NOP5 = "9090909090"
MAZE_VA = GAME_BASE + 0x4010

EVID = "/home/z/my-project/download/move_v3_log.txt"
os.makedirs(os.path.dirname(EVID), exist_ok=True)
log_f = open(EVID, "a", encoding="utf-8")
def log(msg):
    print(msg)
    log_f.write(msg + "\n"); log_f.flush()

# ---------------------------------------------------------------- bridge ---
def call(method, args, timeout=200):
    r = subprocess.run(["/home/z/my-project/scripts/zb.sh", "call", method, json.dumps(args)],
                       capture_output=True, text=True, timeout=timeout)
    for line in r.stdout.splitlines():
        if line.startswith("{"):
            try: return json.loads(line)
            except Exception: pass
    return {"raw": r.stdout[-400:]}

def sh(cmd, timeout=300):
    return vmctl.sh(cmd, timeout=timeout)

# ---------------------------------------------------------------- vm akışı --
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
    log(f"    -> {json.dumps(r, ensure_ascii=False)[:160]}")
    time.sleep(3)
    out = sh("\"C:\\Program Files (x86)\\VMware\\VMware Workstation\\vmrun.exe\" list")
    running = [l for l in out.splitlines() if ".vmx" in l]
    return len(running) == 0

def resume_vm():
    r = call("vm.start", {"index": 0, "timeout_ms": 300000})
    if r.get("already_running"):
        log("[*] kopru 'already_running' dedi -> ham vmrun start (resume)...")
        sh(f"\"C:\\Program Files (x86)\\VMware\\VMware Workstation\\vmrun.exe\" -T ws start \"{VMX_PATH}\"", timeout=300)
    else:
        log(f"    resume -> {json.dumps(r, ensure_ascii=False)[:140]}")

def wait_guest_up(timeout=90):
    t0 = time.time()
    while time.time() - t0 < timeout:
        g = vmctl.read_game()
        if g: return g, time.time() - t0
        time.sleep(4)
    return None, timeout

# ------------------------------------------------- sessiz uyanma: NOP yamasi -
def peek5(va):
    """Konuk VA'dan 5 bayt oku -> kompakt hex ('e8e80b0000') veya None."""
    vmid = vmctl.vmx_pid()
    if not vmid: return None
    pk = sh(f"C:\\ZaiBridgeFolder\\vmxgate3.exe --vmid {vmid} peek *Test_64.exe {va:X} 5", timeout=240)
    if not pk: return None
    # 1) kolaylik satiri: "heks: E8E80B0000"
    m = re.search(r"heks:\s*([0-9A-Fa-f]+)", pk)
    if m: return m.group(1).lower()
    # 2) hexdump satiri: "00007FF6073E1973  E8 E8 0B 00 00"
    m = re.search(r"[0-9A-Fa-f]{8,16}\s+((?:[0-9A-Fa-f]{2}[\s]+){4}[0-9A-Fa-f]{2})", pk)
    if m: return re.sub(r"\s", "", m.group(1)).lower()
    return None

def vmx_write(va, hexbytes):
    """Konuk VA'ya bayt yaz + peek ile geri okuyarak dogrula."""
    vmid = vmctl.vmx_pid()
    if not vmid: return False
    out = sh(f"C:\\ZaiBridgeFolder\\vmxgate3.exe --vmid {vmid} --yes write *Test_64.exe {va:X} {hexbytes}", timeout=240)
    time.sleep(1)
    got = peek5(va)
    if got and got == hexbytes.lower():
        return True
    ozet = ' | '.join(l.strip()[:80] for l in out.splitlines() if ('yaz' in l.lower() or 'OK' in l or 'HATA' in l))
    log(f"    (yazma cikti: {ozet[:180]})")
    return False

def silence_invalid_puts():
    log(f"[*] SESSIZ UYANMA: gecersiz-giris puts cagrisi NOP'laniyor @ {hex(INVALID_PUTS_VA)}")
    # once mevcut baytlari dogrula (yanlis adres yazma riskine karsi)
    cur = peek5(INVALID_PUTS_VA)
    if cur is None:
        log("    ! mevcut baytlar okunamadi — yazma IPTAL")
        return False
    if cur == NOP5:
        log("    zaten NOP durumda")
        return True
    if cur != INVALID_PUTS_ORIG:
        log(f"    ! beklenen {INVALID_PUTS_ORIG}, okunan {cur} — ADRES DOGRULANAMADI, yazmiyorum")
        return False
    if vmx_write(INVALID_PUTS_VA, NOP5):
        log("    -> NOP yazildi + geri okundu (dogrulandi)")
        return True
    log("    ! NOP yazma basarisiz")
    return False

def restore_invalid_puts():
    log("[*] puts cagrisi geri yaziliyor (oyun orijinal davranisina donuyor)...")
    for deneme in range(2):
        if vmx_write(INVALID_PUTS_VA, INVALID_PUTS_ORIG):
            log("    -> geri yazildi + dogrulandi")
            return True
        time.sleep(3)
    log("    ! GERI YAZMA BASARISIZ — oyun gecersiz girisi sessiz karsilayacak")
    log("      (tek basina duzeltme: vmxgate3 --vmid <pid> --yes write *Test_64.exe "
        f"{INVALID_PUTS_VA:X} {INVALID_PUTS_ORIG})")
    return False

# --------------------------------------------------------- odaksiz ENTER ----
PS_POST_ENTER = r'''
Add-Type 'using System;using System.Runtime.InteropServices;using System.Text;using System.Collections.Generic;
public class PE2 {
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
    if (t.ToString().Contains("Clone of Admib")) { main = h; }
    return true;
  }
  static bool OnC(IntPtr h, IntPtr p) {
    StringBuilder c = new StringBuilder(256); GetClassName(h, c, 256);
    kids.Add(h.ToInt64() + "|" + c); return true;
  }
  public static string Run() {
    EnumWindows(OnW, IntPtr.Zero);
    if (main == IntPtr.Zero) return "ERR|main yok";
    EnumChildWindows(main, OnC, IntPtr.Zero);
    IntPtr target = IntPtr.Zero; string tc = "";
    foreach (string k in kids) {
      string cls = k.Split("|".ToCharArray())[1];
      if (cls == "VMware.GuestWindow") { target = new IntPtr(long.Parse(k.Split("|".ToCharArray())[0])); tc = cls; break; }
    }
    if (target == IntPtr.Zero) foreach (string k in kids) {
      string cls = k.Split("|".ToCharArray())[1];
      if (cls == "MKSEmbedded") { target = new IntPtr(long.Parse(k.Split("|".ToCharArray())[0])); tc = cls; break; }
    }
    if (target == IntPtr.Zero) { target = main; tc = "VMUIFrame(main)"; }
    bool d = PostMessage(target, 0x100, (IntPtr)0x0D, (IntPtr)0x001C0001);  // WM_KEYDOWN VK_RETURN
    bool u = PostMessage(target, 0x101, (IntPtr)0x0D, (IntPtr)0xC01C0001);  // WM_KEYUP
    return "OK|" + tc + "|hwnd=" + target + "|down=" + d + "|up=" + u;
  }
}'
[PE2]::Run()
'''

def post_enter():
    """VMware.GuestWindow'a PostMessage ile tek ENTER — odak çalmadan."""
    b64 = base64.b64encode(PS_POST_ENTER.encode("utf-16-le")).decode()
    out = sh(f"C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe -NoProfile -EncodedCommand {b64}", timeout=120)
    line = [l for l in out.splitlines() if l.startswith(("OK|", "ERR|"))]
    res = line[0] if line else out.strip()[:120]
    log(f"    PostMessage ENTER -> {res}")
    return res.startswith("OK|")

def focus_enter():
    """Son çare: v2 hattı — pencereyi odakla, Ctrl+G, tek ENTER (SendInput)."""
    out = sh("C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe -NoProfile -Command \"(Get-Process vmware -ErrorAction SilentlyContinue | Where-Object {$_.MainWindowTitle -like '*Clone of Admib*'} | Select-Object -First 1).MainWindowHandle\"")
    m = re.search(r"(\d+)", out)
    if not m or int(m.group(1)) == 0:
        log("    ! VMware HWND bulunamadi")
        return False
    hwnd = int(m.group(1))
    # pencereyi one getir (tıklama YOK — SetForegroundWindow yeterli, Ctrl+G yine de)
    call("win.restore", {"hwnd": str(hwnd)})
    time.sleep(0.8)
    call("input.keys", {"keys": "{CTRL}g"})
    time.sleep(0.5)
    call("input.keys", {"keys": "{ENTER}"})
    log("    odak + Ctrl+G + tek ENTER (SendInput) gonderildi")
    return True

# ------------------------------------------------------------------ ana ----
def checkslot(rip_slot, cave):
    """Yama slotunu oku: (slot_duruyor, shellcode_calisti, bilinmiyor)"""
    vmid = vmctl.vmx_pid()
    if not vmid: return None
    o = sh(f"C:\\ZaiBridgeFolder\\vmxgate3.exe --vmid {vmid} calluser *Test_64.exe --dll Test_64.exe --func MovePlayer --probe --checkslot {rip_slot:X}", timeout=300)
    sl = [l for l in o.splitlines() if "yama slotu" in l or "RIP=" in l]
    for s in sl: log("    " + s.strip()[:150])
    mm = re.search(r"RIP=([0-9A-Fa-f]+)", "".join(sl))
    if mm and cave:
        if int(mm.group(1), 16) == cave: return "PARKED"   # slot duruyor — ENTER konsola gitmedi
        return "CONSUMED"                                   # yama tüketildi — shellcode çalıştı
    return None

def move(direction, max_post=2):
    label = DIRNAME.get(direction, str(direction))
    log(f"\n{'='*64}\n===== MovePlayer({direction}) [{label}] — v3 SESSIZ hat =====\n{'='*64}")

    g0 = vmctl.read_game()
    if not g0:
        log("[0] HATA: oyun durumu okunamadi (VM/oyun ayakta mi?)")
        return ("ERR", None)
    log(f"[0] ONCE: konum=({g0['px']},{g0['py']}) skor={g0['score']} yem={g0['dots']} can={g0['lives']}")

    # hedef hucre duvar mi? (MovePlayer yalniz '#'yi reddeder)
    mm_out = vmctl.read_hex("*Test_64.exe", MAZE_VA, 176)
    mm = vmctl.parse_dump(mm_out) if mm_out else {}
    dxy = {1:(-1,0),2:(1,0),3:(0,-1),4:(0,1)}
    dx, dy = dxy[direction]
    nx, ny = g0['px']+dx, g0['py']+dy
    cell = chr(mm.get(MAZE_VA + ny*16 + nx, 0x3F)) if 0 <= ny < 11 and 0 <= nx < 16 else '?'
    if cell == '#':
        log(f"[!] hedef hucre ({nx},{ny}) = '#' DUVAR — MovePlayer oyun kuralina gore reddeder. Cagri DENEMEYI")
        log("    v3'te duvar reddi de sessiz test edilebilir; yine de iptal ediliyor (temiz kanit icin).")
        return ("BLOCKED_WALL", g0)
    log(f"[.] hedef hucre ({nx},{ny}) = '{cell}' (serbest)")

    # 1) suspend + calluser (v2 disiplini, 3 deneme)
    rip_slot = None; cave = None; patch_ok = False
    for deneme in range(3):
        if not suspend_vm():
            suspend_vm()
        vmid = vmctl.vmx_pid()
        if vmid:
            cmd = f"C:\\ZaiBridgeFolder\\vmxgate3.exe --vmid {vmid} calluser *Test_64.exe --dll Test_64.exe --func MovePlayer --rcx {direction} --yes"
        else:
            vmem = find_vmem()
            cmd = f"C:\\ZaiBridgeFolder\\vmxgate3.exe --vmem \"{vmem}\" calluser *Test_64.exe --dll Test_64.exe --func MovePlayer --rcx {direction} --yes"
        out = sh(cmd, timeout=400)
        if "VM CALISIYOR" in out:
            log("    ! calluser: VM hala calisiyor — tekrar suspend")
            continue
        m = re.search(r"ripSlot GPA 0x([0-9A-Fa-f]+)", out)
        m2 = re.search(r"RIP slot: 0x[0-9A-F]+ -> 0x([0-9A-Fa-f]+) OK", out)
        for l in out.splitlines():
            if any(k in l for k in ["SECILEN", "SHELLCODE", "ripSlot", "RIP slot", "RSP slot", "HAZIR", "HATA"]):
                log("    " + l.strip()[:150])
        if m and m2:
            rip_slot = int(m.group(1), 16)
            cave = int(m2.group(1), 16)
            patch_ok = True
            log(f"    ripSlot GPA = {hex(rip_slot)}  cave = {hex(cave)}  (yama HAZIR)")
            break
        log(f"    ! deneme {deneme+1}/3: yama olusamadi — resume + tekrar")
        resume_vm()
        wait_guest_up(60)

    if not patch_ok:
        log("[3] HATA: 3 denemede yama olusamadi — HIC ENTER GONDERILMIYOR")
        resume_vm()
        return ("NO_PATCH", g0)

    # 2) SESSIZ UYANMA: askida iken gecersiz-puts'u NOP'la
    silenced = silence_invalid_puts()

    # 3) resume + kendiliginden atesleme kontrolu
    resume_vm()
    log("[4] VM devam ettirildi — konuk ayakta bekleniyor...")
    g1, dt = wait_guest_up(90)
    if g1: log(f"    konuk ayakta ({dt:.0f}s) — konum=({g1['px']},{g1['py']})")
    if g1 and (g1['px'], g1['py']) != (g0['px'], g0['py']):
        log("[5] yama resume'da KENDILIGINDEN ateslendi — HIC ENTER GEREKMEDI (0 tus)")
        finish(g0, g1, silenced, 0)
        return ("OK_SELF", g1)

    # 4) odaksiz tetik: PostMessage x (max 2), her adim RAM kanitli
    fired = False; enters = 0
    for attempt in range(1, max_post + 1):
        post_enter(); enters += 1
        t0 = time.time(); g = None
        while time.time() - t0 < 12:
            g = vmctl.read_game()
            if g and (g['px'], g['py']) != (g0['px'], g0['py']):
                fired = True; break
            time.sleep(3)
        log(f"[5] PostMessage ENTER #{attempt}: konum = {(g['px'],g['py']) if g else 'okunamadi'}")
        if fired: break
        st = checkslot(rip_slot, cave)
        if st == "CONSUMED":
            log("    => yama TUKETILMIS: shellcode calisti (hareket oyunca reddedilmis olabilir)")
            fired = True; break
        if st == "PARKED" and attempt < max_post:
            log("    => ENTER konsola ulasmadi — PostMessage bir kez daha (hedef child degisebilir)")
            continue
        break

    # 5) son care: odak + SendInput (tek ENTER)
    if not fired:
        st = checkslot(rip_slot, cave)
        if st == "PARKED":
            log("[6] PostMessage ulasamadi -> son care: odak + Ctrl+G + TEK ENTER (SendInput)")
            focus_enter(); enters += 1
            t0 = time.time()
            while time.time() - t0 < 12:
                g = vmctl.read_game()
                if g and (g['px'], g['py']) != (g0['px'], g0['py']):
                    fired = True; break
                time.sleep(3)
            log(f"    SendInput ENTER: konum = {(g['px'],g['py']) if g else 'okunamadi'}")

    g2 = vmctl.read_game()
    res = finish(g0, g2 if g2 else g1, silenced, enters)
    if fired and g2 and (g2['px'], g2['py']) != (g0['px'], g0['py']):
        return ("OK", g2)
    if g2 and (g2['px'], g2['py']) == (g0['px'], g0['py']):
        return ("NO_MOVE", g2)
    return ("UNKNOWN", g2)

def finish(g0, g_last, silenced, enters):
    """Sonuç doğrula + puts'u geri yaz + özet."""
    time.sleep(2)  # thread'in fgets'e geri park olması için
    if silenced:
        restore_invalid_puts()
    if g_last:
        moved = (g_last['px'], g_last['py']) != (g0['px'], g0['py'])
        log(f"[F] SONUC: ({g0['px']},{g0['py']}) -> ({g_last['px']},{g_last['py']})"
            f"  skor {g0['score']}->{g_last['score']}  yem {g0['dots']}->{g_last['dots']}"
            f"  | toplam ENTER: {enters}  | konsolda hata yazisi: {'YOK (sessiz)' if silenced else 'olabilir'}")
        return moved
    log(f"[F] SONUC: oyun okunamadi | toplam ENTER: {enters}")
    return False

if __name__ == "__main__":
    if len(sys.argv) < 2 or sys.argv[1] not in ("1", "2", "3", "4"):
        print("kullanim: move_v3.py <1|2|3|4>   (1=SOL 2=SAGA 3=YUKARI 4=ASAGI)")
        sys.exit(1)
    res = move(int(sys.argv[1]))
    log(f"\nFINAL: {res[0] if isinstance(res, tuple) else res}")
