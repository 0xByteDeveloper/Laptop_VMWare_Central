#!/usr/bin/env python3
# push_zbx4_chunk.py v2 — parca parca it + PowerShell birlestir + MD5 dogrula (temizlik YOK)
import sys, os, base64, json, hashlib
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import zbxctl4 as Z

local, remote = sys.argv[1], sys.argv[2]
CHUNK = 96 * 1024
data = open(local, "rb").read()
md5 = hashlib.md5(data).hexdigest()
n = (len(data) + CHUNK - 1) // CHUNK
print("yerel:", len(data), "bayt, md5:", md5, "parca:", n)

for i in range(n):
    b64 = base64.b64encode(data[i*CHUNK:(i+1)*CHUNK]).decode("ascii")
    p = remote + ".part%03d" % i
    r = Z.call("fs.write", {"path": p, "b64": b64}, timeout=120)
    if r.get("err"):
        print("ERR part", i, r["err"]); sys.exit(1)
    ret = r.get("ret") or {}
    wrote = int(ret.get("bytes", -1))
    exp = len(data[i*CHUNK:(i+1)*CHUNK])
    if wrote != exp:
        print("ERR part", i, "boyut uyusmaz:", wrote, "!=", exp); sys.exit(1)
    print("part %03d OK (%d bayt)" % (i, wrote))

# birlestir (PowerShell binary-safe, cmd yok — PATH kisitli)
concat = (
  "$parts = Get-ChildItem -LiteralPath (Split-Path '" + remote + "') | Where-Object Name -like '" +
  os.path.basename(remote) + ".part*';"
  "$n = @($parts).Count; \"parca sayisi: $n\";"
  "$buf = New-Object System.IO.MemoryStream;"
  "foreach ($p in ($parts | Sort-Object Name)) { $b = [IO.File]::ReadAllBytes($p.FullName); $buf.Write($b, 0, $b.Length) };"
  "[IO.File]::WriteAllBytes('" + remote + "', $buf.ToArray());"
  "(Get-FileHash -Algorithm MD5 '" + remote + "').Hash;"
  "(Get-Item -LiteralPath '" + remote + "').Length"
)
r = Z.call("sh", {"cmd": "powershell -NoProfile -Command \"" + concat + "\"", "timeout_ms": 120000}, timeout=180)
out = ((r.get("ret") or {}).get("out") or "").replace("\r", "").strip()
print("PC cikti:", out[:120])
lines = [x.strip() for x in out.splitlines() if x.strip()]
rmd5 = ""
rlen = -1
for L in lines:
    if len(L) == 32 and all(c in "0123456789ABCDEFabcdef" for c in L):
        rmd5 = L.upper()
    elif L.isdigit():
        rlen = int(L)
print("PC md5:", rmd5, "boyut:", rlen)
ok = (rmd5 == md5.upper()) and (rlen == len(data))
print("DOGRULAMA:", "OK — birebir" if ok else "HATA")
sys.exit(0 if ok else 1)
