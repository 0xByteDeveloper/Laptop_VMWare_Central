#!/bin/bash
# zg.sh — zbx sh sarmalayici: JSON 'out' alanini duz metin basar
ZBX=/home/z/my-project/zbx4_work/zbx4_kit/src/build/zbx
CFG=/home/z/my-project/zbx4_work/zbx4_kit/zbx_config.json
T=${2:-60000}
W=$((T + 45000))
"$ZBX" --config "$CFG" --wait $W sh "$1" "$T" 2>/dev/null | python3 -c "
import json,sys
raw = sys.stdin.read()
try:
    d = json.loads(raw)
    print('exit=%s truncated=%s timeout=%s' % (d.get('exit'), d.get('truncated'), d.get('timeout')))
    print(d.get('out',''))
except Exception as e:
    print('PARSE HATASI:', e)
    print(raw[:2000])
"
