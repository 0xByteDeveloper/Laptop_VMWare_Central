#!/usr/bin/env python3
"""Konuk sayfa tablosu yürüyüşü: VA -> fiziksel (geçiş/standby PTE'lerden PFN çıkar).
Kullanım: python3 ptwalk.py <hex VA>   (System DTB = 0x1AA000, vmid 16012)"""
import json, re, struct, subprocess, sys

VA = int(sys.argv[1], 16)
DTB = 0x1AA000
ZBX = "/home/z/my-project/work/bridge_test/zbx"
VMBRIDGE = r"C:\\ZaiBridgeFolder\\vmxgate3.exe --vmid 16012 physread"

def physread(addr, n=8):
    cmd = f'{ZBX} sh "{VMBRIDGE} {addr:X} {n}" 400000'
    import time
    for attempt in range(4):
        try:
            raw = subprocess.run(cmd, shell=True, capture_output=True, text=True,
                                 timeout=430, cwd="/home/z/my-project/work/bridge_test").stdout
            i = raw.find('{"exit"')
            if i < 0:
                raise ValueError('JSON yok (mqtt kopuk?)')
            d = json.loads(raw[i:])
            out = d.get('out', '')
            m = re.search(r'[0-9A-F]{6,14}\s+((?:[0-9A-F]{2} ){8})((?:[0-9A-F]{2} ){8})?', out)
            if not m:
                raise ValueError('hexdump bulunamadi: ' + out[-80:])
            bs = [int(x, 16) for x in m.group(1).split()]
            return struct.unpack('<Q', bytes(bs))[0]
        except Exception as e:
            print(f'  (deneme {attempt+1} hata: {e}, tekrar...)')
            time.sleep(3)
    return None

def walk(level, table_pa, idx):
    pte = physread(table_pa + idx * 8)
    if pte is None:
        return None
    print(f'{level}[{idx}] PTE = 0x{pte:016X}')
    return pte

pml4e = walk('PML4', DTB, (VA >> 39) & 0x1FF)
pdpte = walk('PDPT', pml4e & 0x000FFFFFFFFFF000, (VA >> 30) & 0x1FF)
pde   = walk('PD',   pdpte & 0x000FFFFFFFFFF000, (VA >> 21) & 0x1FF)
pte   = walk('PT',   pde & 0x000FFFFFFFFFF000, (VA >> 12) & 0x1FF)

frame = pte & 0x000FFFFFFFFFF000
flags = pte & 0xFFF
gpa = frame + (VA & 0xFFF)
print(f'PTE bayrakları = 0x{flags:X} (present={flags & 1})')
print(f'ÇERÇEVE = 0x{frame:X} | HEDEF GPA = 0x{gpa:X}')
# sayacı doğrudan fiziksel oku
val = physread(gpa, 24)
if val is not None:
    print('SAYAÇ(QWORD @+0) =', val)
