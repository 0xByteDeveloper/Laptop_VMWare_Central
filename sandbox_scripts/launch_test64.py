#!/usr/bin/env python3
# Clone VM'de Test_64.exe baslatma: suspend -> calluser WinExec -> resume -> kontrol
import subprocess, json, time, sys, re

Z = "/home/z/my-project/scripts/bridge_test/zbx"
CWD = "/home/z/my-project/scripts/bridge_test"

def zbx(*args, timeout=300):
    r = subprocess.run([Z] + list(args), capture_output=True, text=True, cwd=CWD, timeout=timeout)
    out = r.stdout.strip()
    # JSON satirini bul (qtt] satirlarini atla)
    for line in out.splitlines():
        if line.startswith("{"):
            try: return json.loads(line)
            except Exception: pass
    return {"raw": out}

def sh(cmd, timeout=300):
    r = zbx("sh", cmd, timeout=timeout)
    return r.get("out", "")

print("[1] Clone askiya aliniyor...")
r = zbx("vm", "suspend", "0", timeout=330)
print("    ->", json.dumps(r, ensure_ascii=False)[:200])

# vmx cikisini bekle (clone vmx su an 1828)
for i in range(30):
    time.sleep(3)
    out = sh("C:\\\\Windows\\\\System32\\\\wbem\\\\WMIC.exe process where \"name='vmware-vmx.exe'\" get ProcessId /format:list")
    pids = re.findall(r"ProcessId=(\d+)", out)
    print(f"    vmx PID'ler ({i}): {pids}")
    if "1828" not in pids:
        break
else:
    print("    UYARI: clone vmx hala calisiyor olabilir")

print("[2] vmem dosyasi bulunuyor...")
out = sh("C:\\\\Windows\\\\System32\\\\cmd.exe /c dir /od \"C:\\Users\\Admin\\Documents\\Virtual Machines\\Clone of Admib\\*.vmem\"")
print(out[-400:])
m = re.findall(r"(\d{2}\.\d{2}\.\d{4}\s+\d{2}:\d{2})\s+(\d[\d,\.]*)\s+(Clone of Admib-\S+\.vmem)", out)
if not m:
    print("HATA: vmem bulunamadi"); sys.exit(1)
vmem_name = m[-1][2]
vmem = f"C:\\Users\\Admin\\Documents\\Virtual Machines\\Clone of Admib\\{vmem_name}"
print("    vmem:", vmem, "(zaman:", m[-1][0], ")")

print("[3] calluser: explorer.exe icinde WinExec('Test_64.exe') ...")
cmd = (f"C:\\ZaiBridgeFolder\\vmxgate3.exe --vmem \"{vmem}\" "
       f"calluser *explorer.exe --dll kernel32.dll --func WinExec "
       f"--rcxs \"C:\\Users\\Admib\\Desktop\\Test_64.exe\" --rdx 1 --yes")
out = sh(cmd, timeout=300)
# onemli satirlari yazdir
for line in out.splitlines():
    if any(k in line for k in ["[1]", "[2]", "[3]", "[4]", "[5]", "[6]", "[7]", "[8]", "[9]", "SHELLCODE", "rcx=", "RIP slot", "RSP slot", "HAZIR", "HATA"]):
        print("   ", line[:160])

print("[4] VM devam ettiriliyor...")
r = zbx("vm", "start", "0", timeout=330)
print("    ->", json.dumps(r, ensure_ascii=False)[:200])
time.sleep(12)

print("[5] Yeni vmx PID + Test_64 kontrolu...")
out = sh("C:\\\\Windows\\\\System32\\\\wbem\\\\WMIC.exe process where \"name='vmware-vmx.exe'\" get ProcessId,CommandLine /format:list")
# Clone'a ait olani bul
blocks = out.split("CommandLine=")
clone_pid = None
for b in blocks:
    if "Clone of Admib.vmx" in b:
        pm = re.search(r"ProcessId=(\d+)", b)
        if pm: clone_pid = pm.group(1)
print("    Clone vmx PID:", clone_pid)
if not clone_pid:
    print("HATA: clone vmx bulunamadi"); sys.exit(1)

out = sh(f"C:\\ZaiBridgeFolder\\vmxgate3.exe --vmid {clone_pid} ps", timeout=300)
hit = [l for l in out.splitlines() if "Test_64" in l or "test_64" in l.lower()]
print("    Test_64 satiri:", hit if hit else "YOK!")
print("BITTI")
