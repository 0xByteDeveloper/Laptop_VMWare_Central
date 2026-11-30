#!/usr/bin/env python3
# MovePlayer cagri dongusu: suspend -> calluser MovePlayer(dir) -> resume -> Ctrl+G + ENTER -> dogrula
import subprocess, json, time, sys, re

Z = "/home/z/my-project/scripts/bridge_test/zbx"
CWD = "/home/z/my-project/scripts/bridge_test"
VMEM_DIR = "C:\\Users\\Admin\\Documents\\Virtual Machines\\Clone of Admib"
G_PX = 0x7FF6073E4008
G_PY = 0x7FF6073E400C

def zbx(*args, timeout=300):
    r = subprocess.run([Z] + list(args), capture_output=True, text=True, cwd=CWD, timeout=timeout)
    out = r.stdout
    for line in out.splitlines():
        if line.startswith("{"):
            try: return json.loads(line)
            except Exception: pass
    return {"raw": out}

def sh(cmd, timeout=300):
    r = zbx("sh", cmd, timeout=timeout)
    return r.get("out", "")

def get_clone_vmx_pid():
    out = sh("C:\\\\Windows\\\\System32\\\\wbem\\\\WMIC.exe process where \"name='vmware-vmx.exe'\" get ProcessId,CommandLine /format:list")
    for b in out.split("CommandLine="):
        if "Clone of Admib.vmx" in b:
            m = re.search(r"ProcessId=(\d+)", b)
            if m: return m.group(1)
    return None

def read_pos():
    pid = get_clone_vmx_pid()
    if not pid: return None
    out = sh(f"C:\\ZaiBridgeFolder\\vmxgate3.exe --vmid {pid} read *Test_64.exe {G_PX:X} 8")
    # hexdump satiri: '  00007FF6073E4008  01 00 00 00 01 00 00 00'
    for line in out.splitlines():
        if "00007FF6073E4008" in line and "INF" not in line:
            hexes = [h for h in line.split() if len(h) == 2 and all(c in "0123456789ABCDEFabcdef" for c in h)]
            if len(hexes) >= 8:
                bs = [int(h, 16) for h in hexes[:8]]
                px = bs[0] | (bs[1]<<8) | (bs[2]<<16) | (bs[3]<<24)
                py = bs[4] | (bs[5]<<8) | (bs[6]<<16) | (bs[7]<<24)
                return (px, py)
    return None

def read_score():
    pid = get_clone_vmx_pid()
    if not pid: return None
    out = sh(f"C:\\ZaiBridgeFolder\\vmxgate3.exe --vmid {pid} read *Test_64.exe 0x7FF6073E4140 8")
    for line in out.splitlines():
        if "00007FF6073E4140" in line and "INF" not in line:
            hexes = [h for h in line.split() if len(h) == 2 and all(c in "0123456789ABCDEFabcdef" for c in h)]
            if len(hexes) >= 8:
                bs = [int(h, 16) for h in hexes[:8]]
                score = bs[0] | (bs[1]<<8) | (bs[2]<<16) | (bs[3]<<24)
                dots = bs[4] | (bs[5]<<8) | (bs[6]<<16) | (bs[7]<<24)
                return (score, dots)
    return None

def send_enter():
    # kanitlanmis tetikleme yolu: konsol baslik cubuguna tikla (900,295)
    # -> VMware girisi yakalar + konuk konsolu odaklanir; sonra global ENTER
    zbx("call", "input.click", json.dumps({"x": 900, "y": 295}))
    time.sleep(1.0)
    zbx("call", "input.keys", json.dumps({"keys": "{ENTER}"}))

def find_vmem():
    out = sh(f"C:\\\\Windows\\\\System32\\\\cmd.exe /c dir /od \"{VMEM_DIR}\\*.vmem\"")
    m = re.findall(r"(\d{2}\.\d{2}\.\d{4}\s+\d{2}:\d{2})\s+[\d,\.]+\s+(Clone of Admib-\S+\.vmem)", out)
    for t, name in m:
        if "Snapshot" not in name:
            return f"{VMEM_DIR}\\{name}"
    return None

def move(dirval, label, max_enter_tries=4):
    print(f"\n===== MovePlayer({dirval}) [{label}] =====")
    print("[1] konum (onceki):", read_pos(), " skor/yem:", read_score())
    print("[2] VM askiya aliniyor...")
    zbx("vm", "suspend", "0", timeout=330)
    # vmx cikisini bekle
    for i in range(40):
        time.sleep(3)
        out = sh("C:\\\\Windows\\\\System32\\\\wbem\\\\WMIC.exe process where \"name='vmware-vmx.exe'\" get ProcessId /format:list")
        if "Clone" not in str(get_clone_vmx_pid_cmdline()):
            pids = re.findall(r"ProcessId=(\d+)", out)
            # clone cikti mi? (kalann Admib VM'i zaten askida; hicbiri yoksa da OK)
            if not pids:
                break
    vmem = find_vmem()
    print("[3] vmem:", vmem)
    out = sh(f"C:\\ZaiBridgeFolder\\vmxgate3.exe --vmem \"{vmem}\" calluser *Test_64.exe --dll Test_64.exe --func MovePlayer --rcx {dirval} --yes")
    key = [l for l in out.splitlines() if any(k in l for k in
        ["[4]", "[5]", "[6]", "SHELLCODE", "rcx=", "RIP slot", "RSP slot", "HATA", "[8]"])]
    for l in key: print("   ", l[:150])
    if any("HATA" in l for l in key):
        print("!!! yama hatasi — VM yine de devam ettiriliyor")
    print("[4] VM devam...")
    zbx("vm", "start", "0", timeout=330)
    time.sleep(10)
    print("[5] tetikleme: Ctrl+G + ENTER ...")
    before = read_pos()
    for attempt in range(max_enter_tries):
        send_enter()
        time.sleep(4)
        pos = read_pos()
        print(f"    deneme {attempt+1}: konum = {pos}  skor/yem = {read_score()}")
        if pos != before:
            print(f"[6] SONUC: {before} -> {pos}  ({label})")
            return pos
    print("[6] SONUC: konum degismedi")
    return before

def get_clone_vmx_pid_cmdline():
    return sh("C:\\\\Windows\\\\System32\\\\wbem\\\\WMIC.exe process where \"name='vmware-vmx.exe'\" get CommandLine /format:list")

if __name__ == "__main__":
    # argumanlar: 2=saga 4=asagi 1=sol 3=yukari
    seq = [(int(a), {"1": "SOL", "2": "SAGA(+x)", "3": "YUKARI", "4": "ASAGI(+y)"}[a]) for a in sys.argv[1:]] or [(2, "SAGA(+x)")]
    for d, lbl in seq:
        move(d, lbl)
    print("\nFINAL konum:", read_pos())
