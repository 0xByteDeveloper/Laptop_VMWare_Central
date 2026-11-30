#!/usr/bin/env python3
"""zcode CLI db'sinden ilk basarili curl komutunun birebir metnini kurtar."""
import sqlite3

con = sqlite3.connect('file:/home/z/.zcode/cli/db/db.sqlite?mode=ro', uri=True)
con.row_factory = sqlite3.Row
cur = con.cursor()

# input_history icerigine bak
print("=== input_history columns ===")
cols = [r[1] for r in cur.execute("PRAGMA table_info(input_history)").fetchall()]
print(cols)
for row in cur.execute("SELECT * FROM input_history ORDER BY rowid").fetchall()[:20]:
    d = dict(row)
    print({k: (v[:120] if isinstance(v, str) else v) for k, v in d.items()})

# part tablosunda token/komut ara
print("\n=== part columns ===")
cols = [r[1] for r in cur.execute("PRAGMA table_info(part)").fetchall()]
print(cols)
