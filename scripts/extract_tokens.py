#!/usr/bin/env python3
"""Kullanicinin orijinal mesajindan tokenlari birebir cikar ve dosyalara yaz."""
import sqlite3

con = sqlite3.connect('file:/home/z/.zcode/cli/db/db.sqlite?mode=ro', uri=True)
con.row_factory = sqlite3.Row
cur = con.cursor()

rows = cur.execute(
    "SELECT text FROM input_history ORDER BY rowid").fetchall()
full = "\n----\n".join(r['text'] for r in rows)
open('/home/z/my-project/work/user_original_message.txt', 'w').write(full)
print("[+] user message saved, chars:", len(full))

# Token segmentlerini cikar
import re
jwt = re.search(r'eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+', full)
pat = re.search(r'github_pat_[A-Za-z0-9_]+', full)
if jwt:
    open('/home/z/my-project/work/.zai_token', 'w').write(jwt.group(0))
    print("[+] zai JWT:", jwt.group(0)[:80], "...")
if pat:
    open('/home/z/my-project/work/.gh_token', 'w').write(pat.group(0))
    print("[+] gh PAT:", pat.group(0)[:40], "...")

# JWT payload dogrulama
import base64, json
tok = jwt.group(0)
h, p, s = tok.split('.')
def dec(x): return base64.urlsafe_b64decode(x + '=' * (-len(x) % 4))
print("[*] payload:", dec(p).decode())
print("[*] sig len:", len(s))
