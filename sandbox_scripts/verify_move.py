#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
verify_move.py — x1 KABUL TESTI (adim-adim surum; sandbox geri donusumune dayanikli)

Kullanim:
  python3 verify_move.py step <0..7>    # siradaki hareketi calistirir (ONE Bash call)
  python3 verify_move.py report         # sonuclari tablolastirir, KABUL/RED verir

Dizi: YUKARI SAGA SOL ASAGI x2  (dunku 8/8 dongusunun aynisi, iki tam tur)
Her hareket: move_v2 hatti (suspend -> trap-frame hijack -> resume -> TEK ENTER),
RAM dogrulamali, hareket basina EN FAZLA 3 ENTER (spam imkansiz).
Sonuclar evidence/verify_move_results.jsonl dosyasina eklenir.
"""
import sys, os, time, json, re

sys.path.insert(0, "/home/z/my-project/sandbox_scripts")

EVID_DIR = "/home/z/my-project/evidence"
RESL = os.path.join(EVID_DIR, "verify_move_results.jsonl")
SEQ = [3, 2, 1, 4, 3, 2, 1, 4]
NAME = {1: "SOL", 2: "SAGA", 3: "YUKARI", 4: "ASAGI"}


def run_step(i):
    import move_v2, vmctl
    d = SEQ[i]
    print("===== ADIM %d/%d: %s =====" % (i + 1, len(SEQ), NAME[d]), flush=True)
    g0 = vmctl.read_game()
    if not g0:
        rec = {"i": i, "dir": d, "status": "VM_DEAD", "before": None, "after": None,
               "enters": 0, "dt": 0, "t": time.strftime("%H:%M:%S")}
        _append(rec)
        print("HATA: oyun okunamadi — VM ayakta mi?", flush=True)
        return 1
    # bu adim oncesi log konumu (ENTER sayimi icin)
    logpos = 0
    try:
        move_v2.log_f.flush()
        logpos = move_v2.log_f.tell()
    except Exception:
        pass
    t0 = time.time()
    res = move_v2.move(d)
    dt = time.time() - t0
    enters = 0
    try:
        move_v2.log_f.flush()
        with open(move_v2.EVID, "r", encoding="utf-8") as lf:
            lf.seek(logpos)
            block = lf.read()
        enters = len(re.findall(r"ENTER #\d+", block))
    except Exception:
        pass
    g2 = vmctl.read_game()
    status = res[0] if isinstance(res, tuple) else str(res)
    rec = {
        "i": i, "dir": d, "dirName": NAME[d],
        "before": [g0["px"], g0["py"]],
        "after": [g2["px"], g2["py"]] if g2 else None,
        "status": status, "enters": enters, "dt": round(dt, 1),
        "t": time.strftime("%H:%M:%S"),
    }
    _append(rec)
    ok = status == "OK" and rec["after"] and rec["after"] != rec["before"]
    print("ADIM SONUC: %s %s -> %s durum=%s ENTER=%d sure=%.0fs %s"
          % (NAME[d], rec["before"], rec["after"], status, enters, dt,
             "PASS" if ok else "FAIL"), flush=True)
    return 0 if ok else 2


def _append(rec):
    os.makedirs(EVID_DIR, exist_ok=True)
    with open(RESL, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")


def report():
    if not os.path.exists(RESL):
        print("sonuc yok"); return 1
    recs = [json.loads(l) for l in open(RESL, encoding="utf-8") if l.strip()]
    print("=" * 78)
    print("VERIFY-MOVE Kabul Testi — 4 yon x 2 tur (dunku 8/8 dongusunun tekrari)")
    print("=" * 78)
    print("%-5s %-8s %-12s %-12s %-10s %-7s %-6s %s"
          % ("#", "YON", "ONCE", "SONRA", "DURUM", "ENTER", "sure", "hukum"))
    print("-" * 78)
    npass = nfail = nent = nspam = 0
    for r in recs:
        ok = r["status"] == "OK" and r["after"] and r["after"] != r["before"]
        nent += r["enters"]
        nspam += 1 if r["enters"] > 1 else 0
        if ok: npass += 1
        else:  nfail += 1
        print("%-5d %-8s %-12s %-12s %-10s %-7d %-6.0f %s"
              % (r["i"] + 1, r["dirName"], str(r["before"]), str(r["after"]),
                 r["status"], r["enters"], r["dt"], "PASS" if ok else "FAIL"))
    print("-" * 78)
    print("TOPLAM: %d/%d PASS | toplam ENTER: %d | 1'den fazla ENTER tuketen adim: %d"
          % (npass, len(recs), nent, nspam))
    if npass == len(SEQ) and len(recs) == len(SEQ) and nspam == 0:
        print("HUKUM: KABUL — 8/8 PASS, her hareket TEK ENTER ile, spam YOK.")
        print("       MovePlayer problemi cozulmus olarak dogrulandi.")
    elif npass == len(SEQ) and len(recs) == len(SEQ):
        print("HUKUM: KABUL (sartli) — tum hareketler OK; %d adim coklu ENTER." % nspam)
    else:
        print("HUKUM: DEVAM EDIYOR / RED — %d adim tamamlandi." % len(recs))
    print("=" * 78)
    # kanit dosyasi
    out = os.path.join(EVID_DIR, "verify_move_sonuc_29112026.txt")
    with open(out, "w", encoding="utf-8") as f:
        f.write("VERIFY-MOVE Kabul Testi (29.11.2026) — vmxgate v1.4 + move_v2 hatti\n")
        f.write("Dizi: %s\n\n" % " -> ".join(NAME[d] for d in SEQ))
        for r in recs:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
        f.write("\nTOPLAM: %d/%d PASS, toplam ENTER=%d, coklu-ENTER adimi=%d\n"
                % (npass, len(recs), nent, nspam))
    print("kanit dosyasi: %s" % out)
    return 0


if __name__ == "__main__":
    if len(sys.argv) >= 2 and sys.argv[1] == "step" and len(sys.argv) > 2:
        sys.exit(run_step(int(sys.argv[2])))
    if len(sys.argv) >= 2 and sys.argv[1] == "report":
        sys.exit(report())
    if len(sys.argv) >= 2 and sys.argv[1] == "reset":
        if os.path.exists(RESL): os.remove(RESL)
        print("sonuclar temizlendi")
        sys.exit(0)
    print("kullanim: verify_move.py step <0..7> | report | reset")
