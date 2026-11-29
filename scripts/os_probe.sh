#!/bin/bash
# os_probe.sh — konuk RAM'inde işletim sistemi imzalarını physscan ile sayar
Z=/home/z/my-project/zbx4_work/zbx4_kit/src/build/zbx
C=/home/z/my-project/zbx4_work/zbx4_kit/zbx_config.json

probe() {
  local name="$1" hex="$2"
  $Z --config $C sh "C:\ZaiBridgeFolder\vmxgate.exe physscan $hex" 120000 2>/dev/null | python3 -c "
import sys, json, re
r = json.load(sys.stdin)
out = r.get('out','')
tot = re.search(r'toplam (\d+) eslesme', out)
print('%-28s -> %s' % ('$NAME', tot.group(1) if tot else 'HATA'))
" 2>/dev/null || echo "$NAME -> RPC hatasi"
}

probe "Proc (bilinen, kontrol)"     "50726F63"
probe "UTF16 Windows"               "570069006E0064006F0077007300"
probe "ASCII ntoskrnl.exe"          "6E746F736B726E6C2E657865"
probe "UTF16 SystemRoot"            "530079007300740065006D0052006F006F007400"
probe "ASCII SeaBIOS"               "53656142494F53"
probe "ASCII GRUB"                  "47525542"
probe "ASCII memtest"               "6D656D74657374"
probe "UTF16 explorer.exe"          "6500780070006C006F007200650072002E00650078006500"
probe "ASCII KERNEL32.dll"          "4B45524E454C33322E646C6C"
probe "ASCII Software\\Micro"       "536F6674776172655C4D6963726F"
