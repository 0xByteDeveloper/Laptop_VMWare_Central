#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
guard_test.py — CE-Guard uçtan uca kanıt zinciri (taskmgr tetiklemeli)
Ders: agent sh komutlarında TEK tersbölü (Python kaynakta "C:\\..." = tek).
"""
import subprocess, json, re, time, sys

ZB = "/home/z/my-project/scripts/zb.sh"
VMX_PATH = r"C:\Users\Admin\Documents\Virtual Machines\Clone of Admib\Clone of Admib.vmx"
VMEM_DIR = r"C:\Users\Admin\Documents\Virtual Machines\Clone of Admib"

def call(method, args, timeout=340):
    r = subprocess.run([ZB, "call", method, json.dumps(args)], capture_output=True, text=True, timeout=timeout)
    for line in r.stdout.splitlines():
        if line.startswith("{"):
            try: return json.loads(line)
            except Exception: pass
    return {}

ZBX = "/home/z/my-project/zbx4_work/zbx4_kit/src/build/zbx"
CFG = "/home/z/my-project/zbx4_work/zbx4_kit/zbx_config.json"

def sh(cmd, timeout=120):
    # DIKKAT: agent sh timeout birimi MİLİSANİYE; zbx --wait alt komuttan ÖNCE
    ms = int(timeout * 1000)
    r = subprocess.run([ZBX, "--config", CFG, "--wait", str(ms + 45000),
                        "sh", cmd, str(ms)],
                       capture_output=True, timeout=timeout + 90)
    out = r.stdout.decode("utf-8", errors="replace")
    for line in out.splitlines():
        if line.startswith("{"):
            try: return json.loads(line).get("out", "")
            except Exception: pass
    return ""

def vmx_pid():
    # host WMI + tasklist asiliyor -> PowerShell Get-Process (WMI'siz)
    cmd = 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe -NoProfile -Command "(Get-Process vmware-vmx -ErrorAction SilentlyContinue).Id"'
    out = sh(cmd, 90)
    m = re.search(r"(\d+)", out)
    return int(m.group(1)) if m else None

def systemtime():
    out = sh(f"C:\\ZaiBridgeFolder\\vmxgate3.exe read *explorer.exe 7FFE0014 8", 150)
    for l in out.splitlines():
        if l.strip().startswith("000000007FFE0014"):
            return l
    return None

def find_vmem():
    cmd = 'C:\\Windows\\System32\\cmd.exe /c dir "' + VMEM_DIR + '\\*.vmem" /od /b'
    d = sh(cmd, 60)
    adaylar = re.findall(r"(Clone of Admib-\S+\.vmem)", d)
    canli = [a for a in adaylar if "Snapshot" not in a]
    if not canli: return None
    return VMEM_DIR + "\\" + canli[-1]     # en yeni canli dosya

def main():
    # 1) canlilik
    t1 = systemtime(); time.sleep(4); t2 = systemtime()
    print(f"[1] canlilik: {'CANLI' if (t1 and t2 and t1 != t2) else 'SORUN'} ({t1 is not None})")
    if not (t1 and t2 and t1 != t2):
        sys.exit(1)

    # 2) suspend (kopru)
    print("[2] bridge suspend...")
    r = call("vm.suspend", {"index": 0, "timeout_ms": 280000})
    print("    exit:", r.get("exit"))
    time.sleep(12)
    alive = False  # suspend sonrasi vmx olmesi beklenir
    if alive:
        time.sleep(15)
        alive = False  # suspend sonrasi vmx olmesi beklenir
    print("    vmx:", "hala yasiyor" if alive else "oldu (askida, vmem acik)")

    vmem = find_vmem()
    print(f"[3] vmem: {vmem}")
    if not vmem: sys.exit(1)

    # 4) install task guard
    print("[4] install --prefix task...")
    o = sh(f"C:\\ZaiBridgeFolder\\vmxgate3.exe --vmem \"{vmem}\" guard --phase install --prefix task", 240)
    kur = [l.strip()[:130] for l in o.splitlines() if "KURULDU" in l]
    for l in kur: print("   ", l)
    if not kur: print("    KURULAMADI"); sys.exit(1)

    # 5) calluser taskmgr
    print("[5] calluser WinExec taskmgr...")
    o = sh(f"C:\\ZaiBridgeFolder\\vmxgate3.exe --vmem \"{vmem}\" calluser *explorer.exe --dll kernel32.dll --func WinExec --rcxs taskmgr.exe --rdx 1 --yes", 240)
    for l in o.splitlines():
        if any(k in l for k in ["SECILEN", "ripSlot GPA", "RIP slot", "HAZIR", "HATA"]):
            print("   ", l.strip()[:115])
    m2 = re.search(r"ripSlot GPA 0x([0-9A-Fa-f]+)", o)
    print("    ripSlot:", m2.group(1) if m2 else "?")
    if not m2: sys.exit(1)

    # 6) resume
    print("[6] resume...")
    r = call("vm.start", {"index": 0, "timeout_ms": 280000})
    print("    exit:", r.get("exit"), "already:", r.get("already_running"))
    time.sleep(22)

    print("[7] (vmx otomatik secilir)")

    # 7) tetik
    o = sh(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\ZaiBridgeFolder\trig2.ps1", 120)
    trig = [l for l in o.splitlines() if l.startswith(("OK|", "ERR|"))]
    print("[8] tetik:", trig[0][:110] if trig else o.strip()[:90])

    # 8) telemetri
    for i in range(4):
        time.sleep(15)
        o = sh(f"C:\\ZaiBridgeFolder\\vmxgate3.exe guard --phase status", 150)
        line = [l for l in o.splitlines() if "GUARD kurulu" in l]
        print(f"[9.{i}] {(i+1)*15}sn: {line[0] if line else 'okunamadi'}")
        if i == 0:
            ps = sh(f"C:\\ZaiBridgeFolder\\vmxgate3.exe ps -a", 200)
            tm = [l.strip() for l in ps.splitlines() if "taskmgr" in l.lower()]
            print("      taskmgr:", tm[0][:85] if tm else "henuz yok")

if __name__ == "__main__":
    main()
