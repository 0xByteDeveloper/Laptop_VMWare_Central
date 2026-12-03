#!/usr/bin/env python3
# stub_verify.py — awEmitStub (C++) baytlarının birebir doğrulaması
# (1) Python replikası, (2) GNU as referansı — bayt bayt karşılaştır
import struct, subprocess, sys

HDR = 0x111100000000
RING = 0x111100002000
ENTS = 1024

# --- awEmitStub replikası (ControlManagerUI.cpp ile birebir) ---
def emit_stub():
    sc = bytearray()
    def imm64(v): sc.extend(struct.pack("<Q", v))
    sc.extend([0x48, 0xB9]); imm64(HDR)                                   # mov rcx, hdr
    sc.extend([0x41, 0xBB, 0x01, 0x00, 0x00, 0x00])                       # mov r11d, 1
    sc.extend([0xF0, 0x44, 0x0F, 0xC1, 0x59, 0x20])                       # lock xadd [rcx+0x20], r11d
    sc.extend([0x65, 0x4C, 0x8B, 0x0C, 0x25, 0x48, 0x00, 0x00, 0x00])    # mov r9, gs:[0x48]
    sc.extend([0x45, 0x8B, 0xC3])                                        # mov r8d, r11d
    sc.extend([0x41, 0x81, 0xE0]); sc.extend(struct.pack("<I", ENTS-1))  # and r8d, ENTS-1
    sc.extend([0x4D, 0x6B, 0xC0, 0x20])                                   # imul r8, r8, 32
    sc.extend([0x48, 0xBA]); imm64(RING)                                  # mov rdx, ring
    sc.extend([0x4C, 0x01, 0xD0])                                         # add r8, rdx
    sc.extend([0x4D, 0x89, 0x10])                                         # mov [r8], r10
    sc.extend([0x49, 0x89, 0x40, 0x08])                                   # mov [r8+8], rax
    sc.extend([0x48, 0x8B, 0x14, 0x24])                                   # mov rdx, [rsp]
    sc.extend([0x49, 0x89, 0x50, 0x10])                                   # mov [r8+0x10], rdx
    sc.extend([0x4D, 0x89, 0x48, 0x18])                                   # mov [r8+0x18], r9
    sc.extend([0x41, 0xFF, 0xE2])                                         # jmp r10
    return bytes(sc)

# --- GNU as referansı ---
ASM = f""".code64
.intel_syntax noprefix
mov rcx, 0x{HDR:016x}
mov r11d, 1
lock xadd dword ptr [rcx+0x20], r11d
mov r9, qword ptr gs:[0x48]
mov r8d, r11d
and r8d, {ENTS-1}
imul r8, r8, 32
mov rdx, 0x{RING:016x}
add r8, rdx
mov qword ptr [r8], r10
mov qword ptr [r8+8], rax
mov rdx, qword ptr [rsp]
mov qword ptr [r8+0x10], rdx
mov qword ptr [r8+0x18], r9
jmp r10
"""
open("/tmp/vrf_stub.s", "w").write(ASM)
subprocess.run(["as", "-o", "/tmp/vrf_stub.o", "/tmp/vrf_stub.s"], check=True)
out = subprocess.run(["objdump", "-d", "-M", "intel", "/tmp/vrf_stub.o"],
                    capture_output=True, text=True, check=True).stdout
ref = bytearray()
for line in out.splitlines():
    ls = line.strip()
    if ":" not in ls or not ls.split(":")[0].strip().isalnum():
        continue
    parts = ls.split(":\t")
    if len(parts) < 2:
        continue
    for b in parts[1].split()[:2][:len(parts[1].split())]:
        pass
    toks = parts[1].split()
    # toks = bayt dizisi (adlar \t'ten sonra)
    i = 0
    for t in toks:
        if len(t) == 2 and all(c in "0123456789abcdef" for c in t):
            ref.append(int(t, 16)); i += 1
        else:
            break

mine = emit_stub()
print("mine :", mine.hex(" "))
print("gnuAS:", bytes(ref).hex(" "))
if bytes(ref) == mine:
    print(f"DOGRULANDI: {len(mine)} bayt birebir ayni (GNU as referansi)")
    sys.exit(0)
print("FARK VAR!")
sys.exit(1)
