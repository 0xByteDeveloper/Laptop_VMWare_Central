#!/usr/bin/env python3
"""pdbguid.py — konuk ntoskrnl PE'sinden CodeView (RSDS) GUID+Age çıkarır.
NT tabanı = 0xFFFFF80030AAC000 (boot D, 30.11.2026 saha)."""
import json, re, struct, subprocess, sys, time

NT = 0xFFFFF80030AAC000
ZBX = "/home/z/my-project/work/bridge_test"
VMG = r"C:\\ZaiBridgeFolder\\vmxgate4.exe --vmid 16012"

def rd(va, n, tries=4):
    cmd = f'cd {ZBX} && ./zbx sh "{VMG} read 4 0x{va:X} {n}" 190000'
    for a in range(tries):
        try:
            raw = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=210).stdout
            i = raw.find('{"exit"')
            if i < 0: raise ValueError('mqtt')
            d = json.loads(raw[i:]); out = d.get('out', '')
            data = {}
            for line in out.split('\n'):
                m = re.match(r'\s*([0-9A-F]{6,16})\s{2,}((?:[0-9A-F]{2}\s+){0,15}[0-9A-F]{2})', line)
                if not m: continue
                addr = int(m.group(1), 16)
                bs = [int(x, 16) for x in m.group(2).split()]
                for k, v in enumerate(bs): data[addr + k] = v
            if not data: raise ValueError('hexdump yok')
            lo = min(data); hi = max(data)
            if va < lo or va + n - 1 > hi: raise ValueError('eksik aralik')
            return bytes(data[va + k] for k in range(n))
        except Exception as e:
            print(f'  (deneme {a+1}: {e})'); time.sleep(3)
    return None

# 1) DOS -> PE
dos = rd(NT, 0x40)
assert dos and dos[:2] == b'MZ', 'MZ yok'
e = struct.unpack('<I', dos[0x3C:0x40])[0]
print(f'e_lfanew = 0x{e:X}')

# 2) PE opsiyonel başlık: veri dizini [6] = Debug
pe = rd(NT + e, 0x100)
assert pe[:4] == b'PE\0\0'
nsec = struct.unpack('<H', pe[6:8])[0]
szopt = struct.unpack('<H', pe[0x14:0x16])[0]
magic = struct.unpack('<H', pe[0x18:0x1A])[0]
print(f'nSec={nsec} szOpt=0x{szopt:X} magic=0x{magic:X} (0x20b=PE32+)')
# veri dizinleri: opsiyonel başlık sonu — pe offset: 0x18+0x70 (PE32+ data dir base) ... dizi [6]
ddbase = 0x18 + 0x70
dbg_rva = struct.unpack('<I', pe[ddbase + 6*8:ddbase + 6*8 + 4])[0]
dbg_sz = struct.unpack('<I', pe[ddbase + 6*8 + 4:ddbase + 6*8 + 8])[0]
print(f'Debug Directory: RVA=0x{dbg_rva:X} size=0x{dbg_sz:X}')

# 3) debug dizin girdileri → CodeView (tip 2)
dd = rd(NT + dbg_rva, min(dbg_sz, 0x80))
off = 0
rsds = None
while off + 28 <= len(dd):
    typ = struct.unpack('<I', dd[off+12:off+16])[0]
    szdata = struct.unpack('<I', dd[off+16:off+20])[0]
    rawva = struct.unpack('<I', dd[off+20:off+24])[0]  # AddressOfRawData
    print(f'  girdi: tip={typ} boyut=0x{szdata:X} rawVA=0x{rawva:X}')
    if typ == 2:  # CodeView
        rsds = rd(NT + rawva, 32)
        break
    off += 28
assert rsds and rsds[:4] == b'RSDS', 'RSDS bulunamadi'
guid = rsds[4:20]
age = struct.unpack('<I', rsds[20:24])[0]
path = rsds[24:].split(b'\0')[0].decode('ascii', 'replace')
gs = '%08X%04X%04X' % struct.unpack('<IHH', struct.unpack('<IHH', guid[:8]) ) if False else None
# GUID duz bicim:
d1, d2, d3 = struct.unpack('<IHH', guid[:8])
g = '%08X%04X%04X%s' % (d1, d2, d3, guid[8:].hex().upper())
print(f'PDB: {path}')
print(f'GUID+Age: {g}{age:X}')
print(f'Sembol URL: https://msdl.microsoft.com/download/symbols/{path.split(chr(92))[-1]}/{g}{age:X}/{path.split(chr(92))[-1]}')
