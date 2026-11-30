#!/usr/bin/env python3
# pdb_offsets.py — misafir ntkrnlmp.pdb'den (build'e özel, ground truth) yapı ofsetlerini çıkarır.
# MSF kap → TPI akışı (stream 2) → lfClass/lfStructure kayıtları adına göre bul →
# LF_FIELDLIST içindeki LF_MEMBER girdilerinden alan ofsetlerini çöz.
# Kullanım: python3 pdb_offsets.py <pdb> [tipadı ...]
import sys, struct, json

def msf_streams(data):
    assert data[:32] == b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\x00\x00\x00", "MSF imza yok"
    bs, _free, nblocks, dirsize, _u, blockmap = struct.unpack_from("<IIIIII", data, 0x20)
    # dizin blok haritası
    ndirblocks = (dirsize + bs - 1) // bs
    dirblocks = struct.unpack_from("<%dI" % ndirblocks, data, blockmap * bs)
    raw = b"".join(data[b * bs:(b + 1) * bs] for b in dirblocks)[:dirsize]
    nstreams = struct.unpack_from("<I", raw, 0)[0]
    sizes = struct.unpack_from("<%dI" % nstreams, raw, 4)
    off = 4 + 4 * nstreams
    streams = []
    for sz in sizes:
        nb = (sz + bs - 1) // bs if sz else 0
        blocks = struct.unpack_from("<%dI" % nb, raw, off) if nb else ()
        off += 4 * nb
        streams.append(b"".join(data[b * bs:(b + 1) * bs] for b in blocks)[:sz])
    return streams

def tpi_records(tpi):
    # doğrulanmış başlık: version@0, hdrSize@4, tiMin@8, tiMax@0xC, kayıtBayt@0x10
    ver, hdrsize, tiMin, tiMax, recsz = struct.unpack_from("<IIIII", tpi, 0)
    if recsz + hdrsize != len(tpi):
        raise RuntimeError("TPI başlık/boyut uyumsuz: %d+%d != %d" % (hdrsize, recsz, len(tpi)))
    end = hdrsize + recsz
    rules = [lambda L: (L + 3) & ~3,                 # uzunluk 2'yi içermez (u16+u16), 4'e yuvarla
             lambda L: L,                            # uzunluk kendisi tam
             lambda L: (L + 2 + 3) & ~3]             # uzunluk leaf'i içerir + yuvarla
    for rule in rules:
        recs, p, ti = [], hdrsize, tiMin
        while p + 4 <= end:
            reclen = struct.unpack_from("<H", tpi, p)[0]
            if reclen == 0: break
            nxt = p + 2 + rule(reclen)
            if nxt <= p or nxt > end + 4: recs = None; break
            recs.append((ti, tpi[p + 2:p + 2 + reclen]))
            p = nxt
            ti += 1
        if recs and p >= end - 8 and len(recs) == tiMax - tiMin:
            return dict(header=hdrsize, ver=ver, n=len(recs)), recs
    raise RuntimeError("TPI kayıt yürüyüşü başarısız")

def zstr(buf, off):
    e = buf.find(b"\0", off)
    if e < 0: e = len(buf)
    return buf[off:e].decode("latin1", "replace"), e + 1

def parse_struct(rec):
    # lfClass/lfStructure/lfUnion/lfInterface: count(2) property(2) field(4) derived(4)
    # vshape(4) +2 (dizilim deneysel: ad @+0x14), ad zstr
    leaf = struct.unpack_from("<H", rec, 0)[0]
    if leaf not in (0x1504, 0x1505, 0x1506, 0x150C):
        return None
    if len(rec) < 20: return None
    count, prop = struct.unpack_from("<HH", rec, 2)
    field, derived, vshape = struct.unpack_from("<III", rec, 6)
    name, _ = zstr(rec, 20)
    return dict(leaf=leaf, count=count, prop=prop, field=field, derived=derived,
                vshape=vshape, name=name, fwd=bool(prop & 0x80))

def parse_fieldlist(rec, members):
    # LF_FIELDLIST(0x1203): ardışık alt kayıtlar — bu PDB (ver 0x131ca0b) biçiminde:
    #   LF_MEMBER(0x150D): [leaf][attrs u16][ti u32][offset u16][ad zstr]
    #   alt kayıtlar 2 bayta hizalanır (0xF1 pad), LF_INDEX(0x000D) devam listesine atlar
    p = 2
    guard = 0
    while p + 2 <= len(rec) and guard < 4096:
        guard += 1
        sub = struct.unpack_from("<H", rec, p)[0]
        if sub == 0x150D:  # LF_MEMBER
            if p + 10 > len(rec): return
            ti, = struct.unpack_from("<I", rec, p + 4)
            off, = struct.unpack_from("<H", rec, p + 8)
            name, e = zstr(rec, p + 10)
            members.append(dict(off=off, ti=ti, name=name))
            p = e
            while p < len(rec) and 0xF0 <= rec[p] <= 0xFF: p += 1   # 0xF1.. pad işaretleri
        elif sub == 0x150E:  # LF_STMEMBER (statik üye — ofset yok)
            if p + 8 > len(rec): return
            ti, = struct.unpack_from("<I", rec, p + 4)
            name, e = zstr(rec, p + 8)
            members.append(dict(off=None, ti=ti, name=name, static=True))
            p = (e + 1) & ~1
        elif sub == 0x000D:  # LF_INDEX: fieldlist devamı
            nxt, = struct.unpack_from("<I", rec, p + 4)
            return nxt  # takip edilecek TI
        else:
            return None  # bilinmeyen alt kayıt — bu bölümü bırak

def main():
    path = sys.argv[1]
    want = sys.argv[2:] or ["_OBJECT_TYPE", "_OB_CALLBACK", "_KLDR_DATA_TABLE_ENTRY",
                             "_UNICODE_STRING", "_OBJECT_TYPE_INITIALIZER"]
    data = open(path, "rb").read()
    streams = msf_streams(data)
    print(f"[i] MSF: {len(streams)} akış | TPI boyut = {len(streams[2])}")
    hdr, recs = tpi_records(streams[2])
    print(f"[i] TPI: başlık @{hdr['header']:#x}, ver {hdr['ver']:#x}, {hdr['n']} kayıt")
    # ad → tip
    by_ti = {ti: r for ti, r in recs}
    structs = {}
    for ti, r in recs:
        st = parse_struct(r)
        if st and st["name"] and st["name"].startswith("_"):
            cur = structs.get(st["name"])
            if cur is None:
                structs[st["name"]] = (st, ti)
            elif (not st["fwd"] and st["field"]) and not (not cur[0]["fwd"] and cur[0]["field"]):
                structs[st["name"]] = (st, ti)
    out = {}
    for name in want:
        if name not in structs:
            print(f"[!] {name}: PDB'de yok"); continue
        st, ti = structs[name]
        members = []
        fl = st["field"]
        for _ in range(8):   # LF_INDEX zincirlerini izle
            if not fl or fl not in by_ti: break
            fl2 = parse_fieldlist(by_ti[fl], members)
            if fl2 is None or fl2 is True or isinstance(fl2, int) is False: break
            fl = fl2
        out[name] = dict(ti=ti, fwd=st["fwd"], nfields=len(members),
                         fields={m["name"]: m["off"] for m in members if not m.get("static")},
                         statics=[m["name"] for m in members if m.get("static")])
        print(f"\n=== {name} (TI {ti:#x}, ileri-ref={st['fwd']}, {len(members)} alan) ===")
        for m in members:
            if m.get("static"): print(f"  [statik] {m['name']}")
            else: print(f"  +0x{m['off']:03X}  {m['name']}  (TI {m['ti']:#x})")
    json.dump(out, open("/home/z/my-project/work/pdb_offsets.json", "w"), indent=1)
    print("\n[i] -> work/pdb_offsets.json")

if __name__ == "__main__":
    main()
