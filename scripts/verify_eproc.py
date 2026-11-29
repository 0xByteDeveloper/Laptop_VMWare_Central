#!/usr/bin/env python3
# verify_eproc.py — 'Proc' tag hits çevresini oku, EPROCESS geometrisini doğrula
# host_va = 0x1AF5C740000 + gpa  (vmem base + GPA)
import subprocess, json, sys

ZBX = "/home/z/my-project/zbx4_work/zbx4_kit/src/build/zbx"
CFG = "/home/z/my-project/zbx4_work/zbx4_kit/zbx_config.json"
BASE = 0x1AF5C740000
PID = 8392

def read_mem(host_va, n):
    r = subprocess.run([ZBX, "--config", CFG, "vm", "mem", "read", str(PID),
                        hex(host_va), str(n)], capture_output=True, text=True, timeout=90)
    try:
        j = json.loads(r.stdout.strip().splitlines()[-1])
        return bytes.fromhex(j["hex"])
    except Exception as e:
        print("oku hatasi", hex(host_va), e, r.stdout[-200:], r.stderr[-200:])
        return None

def rd64(buf, off): return int.from_bytes(buf[off:off+8], "little")

gpas = [int(l, 16) for l in open("/tmp/sel8.txt") if l.strip()]
for gpa in gpas:
    tag_host = BASE + gpa
    buf = read_mem(tag_host - 0x10, 0x4C0)
    if buf is None: continue
    tag_off = 0x10  # buffer içinde tag konumu
    # pool header: buf[0x08..0x10] = PreviousSize|PoolIndex|BlockSize|PoolType, tag at buf+0x10
    prev_sz = int.from_bytes(buf[0x00:0x02], "little")
    blk_sz  = int.from_bytes(buf[0x04:0x06], "little")
    ptype   = int.from_bytes(buf[0x06:0x08], "little")
    # EPROCESS adayı tag+0x08
    e = tag_off + 0x08
    etype = buf[e+0x00]
    esize = buf[e+0x02]
    dtb   = rd64(buf, e+0x28)
    pid   = rd64(buf, e+0x2e0)
    flink = rd64(buf, e+0x2e8)
    blink = rd64(buf, e+0x2f0)
    name  = buf[e+0x450:e+0x460]
    ppid  = rd64(buf, e+0x3c0)
    nm = name.split(b"\x00")[0].decode("latin1", "replace")
    print(f"GPA {hex(gpa)} mod16={gpa & 0xF}: pool(prev={prev_sz:#x} blk={blk_sz:#x} type={ptype:#x}) | "
          f"EPROC@+8: type={etype:#x} size={esize:#x} dtb={dtb:#x} pid={pid} flink={flink:#x} blink={blink:#x} ppid={ppid} name={nm!r}")
