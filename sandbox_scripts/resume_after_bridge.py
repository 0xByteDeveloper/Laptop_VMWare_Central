#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
resume_after_bridge.py — köprü (zbx4 agent) geri gelince kalan işleri sırayla bitirir:
  1) x1 kabul testinin kalan adımları (mevcut konumdan adaptif; v1.5 transition
     düzeltmesi + spam koruması ile)
  2) vmxgate3 yeni komutlarının hızlı canlı testi (pe / peek / search / free / handles)
  3) CE-GUARD uçtan uca testi:
       a) self-test: --prefix test_6 ile kurulum + konukta çağrı + telemetri
       b) kullanıcı senaryosu: --prefix chea --dur 180 (host'ta MessageBox)
Kullanim: python3 resume_after_bridge.py [check|verify|tools|guard-selftest|guard-user]
"""
import sys, os, time, json, subprocess

sys.path.insert(0, "/home/z/my-project/sandbox_scripts")
import vmctl

ZB = "/home/z/my-project/scripts/zb.sh"
VMX_PATH = r"C:\Users\Admin\Documents\Virtual Machines\Clone of Admib\Clone of Admib.vmx"
VMEM_DIR = r"C:\Users\Admin\Documents\Virtual Machines\Clone of Admib"


def bridge_ok():
    r = subprocess.run([ZB, "sh", r"C:\Windows\System32\cmd.exe /c echo ok", "30000"],
                       capture_output=True, text=True, timeout=60)
    return "ok" in r.stdout


def find_vmem():
    out = vmctl.sh(rf'C:\Windows\System32\cmd.exe /c dir /od "{VMEM_DIR}\*.vmem"')
    import re
    m = re.findall(r"(Clone of Admib-\S+\.vmem)", out)
    for t in m[::-1]:
        if "Snapshot" not in t:
            return f"{VMEM_DIR}\\{t}"
    return None


def suspend():
    r = subprocess.run([ZB, "vm", "suspend", "0"], capture_output=True, text=True, timeout=330)
    time.sleep(4)


def resume():
    r = subprocess.run([ZB, "vm", "start", "0"], capture_output=True, text=True, timeout=330)
    time.sleep(6)


def guard_phase(args, vmem=None, vmid=None):
    """guard fazini calistir (VM askida olmali install/remove icin)."""
    if vmem:
        cmd = f'C:\\ZaiBridgeFolder\\vmxgate3.exe --vmem "{vmem}" guard ' + args
    else:
        cmd = f"C:\\ZaiBridgeFolder\\vmxgate3.exe guard " + args
    return vmctl.sh(cmd, timeout=280)


def step_verify():
    """kalan dogrulama adimlari — mevcut konuma gore adaptif"""
    import move_v2, verify_move
    g = vmctl.read_game()
    if not g:
        print("oyun okunamadi — VM/oyun ayakta mi?"); return 1
    x, y = g["px"], g["py"]
    print(f"mevcut konum: ({x},{y})")
    # (1,1)-(2,2) cifti etrafinda tam dongu kurmaya calis:
    # dunge kalanlar: dun 8/8 + bugun 5 PASS; eksik yonleri tamamla
    seqs = {
        (1, 2): [3, 2, 1, 4],   # yukari saga sola asagi
        (2, 1): [1, 4, 3, 2],   # sola asagi yukari saga
        (1, 1): [4, 3, 2, 1],
        (2, 2): [3, 2, 1, 4],
    }
    seq = seqs.get((x, y))
    if not seq:
        print("bilinen dongu hucresinde degiliz — once 1,2 civarina tasinmali")
        return 1
    done = 0
    for i, d in enumerate(seq):
        print(f"--- adim {i+1}/4: yon {d} ---")
        r = subprocess.run([sys.executable, "/home/z/my-project/sandbox_scripts/verify_move.py",
                            "step", "step"], capture_output=True, text=True)  # placeholder
        # verify_move step'i indeks ister; diziyi hizalayalim:
        # (basit yol: dogrudan move_v2.move cagir)
        import io, contextlib
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            res = move_v2.move(d)
        out = buf.getvalue()
        tail = [l for l in out.splitlines() if "SONUC" in l or "ENTER #" in l]
        for l in tail: print("   ", l.strip()[:120])
        print("   durum:", res[0] if isinstance(res, tuple) else res)
        if isinstance(res, tuple) and res[0] == "OK":
            done += 1
        time.sleep(2)
    print(f"tur sonucları: {done}/4 OK")
    return 0


def step_tools():
    """yeni komutlarin hizli canli testi"""
    vmid = vmctl.vmx_pid()
    if not vmid:
        print("vmx calismiyor — once resume?"); return 1
    tests = [
        f"C:\\ZaiBridgeFolder\\vmxgate3.exe --vmid {vmid} pe *Test_64.exe Test_64.exe --exp --find MovePlayer",
        f"C:\\ZaiBridgeFolder\\vmxgate3.exe --vmid {vmid} peek *Test_64.exe 7FF6073E14C0 5",
        f"C:\\ZaiBridgeFolder\\vmxgate3.exe --vmid {vmid} search *Test_64.exe 4883EC --max 8",
        f"C:\\ZaiBridgeFolder\\vmxgate3.exe --vmid {vmid} free *Test_64.exe",
        f"C:\\ZaiBridgeFolder\\vmxgate3.exe --vmid {vmid} handles *csrss.exe",
    ]
    for t in tests:
        print("=" * 70)
        print(t.split("exe ", 1)[-1][:80])
        out = vmctl.sh(t, timeout=250)
        keep = [l for l in out.splitlines()
                if any(k in l for k in ["MovePlayer", "MZ", "eslesme", "SERBEST",
                                            "TOPLAM", "Process", "handle cozumlendi",
                                            "EXPORTS", "0x"])]
        for l in keep[:12]:
            print("  ", l[:130])
    return 0


def step_guard_selftest():
    """CE-GUARD self-test: --prefix test_6 (Test_64.exe cagiranlar) + konukta deneme"""
    print("[1] VM askiya aliniyor...")
    suspend()
    vmem = find_vmem()
    print("[2] guard kurulumu (prefix test_6)...")
    out = guard_phase("--phase install --prefix test_6", vmem=vmem)
    print(out[-800:])
    if "GUARD_INSTALLED" not in out:
        print("kurulum basarisiz"); resume(); return 1
    print("[3] VM devam + konukta OpenProcess denemesi (calluser ile)...")
    resume()
    vmid = vmctl.vmx_pid()
    # calluser: Test_64.exe icinde kernel32!OpenProcess(0x1FFFFF, 0, 4)
    cmd = (f"C:\\ZaiBridgeFolder\\vmxgate3.exe --vmid {vmid} calluser *Test_64.exe "
           f"--dll kernel32.dll --func OpenProcess --rcx 1FFFFF --rdx 0 --r8 4 --yes")
    # calluser aski ister: tekrar suspend
    print("[3a] deneme cagrisi icin tekrar aski...")
    suspend()
    vmid2 = vmctl.vmx_pid()
    if vmid2:
        cmd = cmd.replace(f"--vmid {vmid}", f"--vmid {vmid2}")
    else:
        vm = find_vmem()
        cmd = (f"C:\\ZaiBridgeFolder\\vmxgate3.exe --vmem \"{vm}\" calluser *Test_64.exe "
               f"--dll kernel32.dll --func OpenProcess --rcx 1FFFFF --rdx 0 --r8 4 --yes")
    out = vmctl.sh(cmd, timeout=280)
    print([l for l in out.splitlines() if "SONUC" in l or "HATA" in l][:5])
    resume()
    print("[4] telemetri (askida okunur)...")
    time.sleep(10)
    suspend()
    vm = find_vmem()
    vmid3 = vmctl.vmx_pid()
    out = guard_phase("--phase status", vmem=vm)
    print(out[-400:])
    print("[5] guard kaldiriliyor...")
    out = guard_phase("--phase remove", vmem=vm)
    print(out[-400:])
    resume()
    print("[6] bitti — VM calisir durumda.")
    return 0


def step_guard_user():
    """kullanici senaryosu: 3 dk 'chea' engelleme + host MessageBox"""
    print("Tek komut akisi baslatiliyor (suspend->kur->resume->MessageBox 180sn->kaldir)...")
    out = vmctl.sh("C:\\ZaiBridgeFolder\\vmxgate3.exe guard --dur 180 --prefix chea",
                   timeout=290)
    print(out[-1200:])
    return 0


if __name__ == "__main__":
    if not bridge_ok():
        print("KOPRU YOK: zbx4 agent yanit vermiyor. Host'ta agent'i yeniden "
              "baslat (zbagent.exe) veya laptop uyuyorsa uyandir, sonra tekrar dene.")
        sys.exit(2)
    what = sys.argv[1] if len(sys.argv) > 1 else "check"
    if what == "check":
        print("kopru CANLI")
        g = vmctl.read_game()
        print("oyun:", g)
    elif what == "verify":
        sys.exit(step_verify())
    elif what == "tools":
        sys.exit(step_tools())
    elif what == "guard-selftest":
        sys.exit(step_guard_selftest())
    elif what == "guard-user":
        sys.exit(step_guard_user())
    else:
        print(__doc__)
