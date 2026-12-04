#!/bin/bash
# setup_mingw64_rootless.sh — MinGW-w64 x64 derleyicini sudo'suz kurar
# (apt-get download + dpkg -x → scripts/mingw-setup/mingw64 öneki)
# Kaynak kodun beklediği yol: /home/z/my-project/scripts/mingw-setup/mingw64
set -e
PREFIX=/home/z/my-project/scripts/mingw-setup/mingw64
DL=/home/z/my-project/scripts/mingw-setup/debs
mkdir -p "$PREFIX" "$DL"
cd "$DL"

# derleyici paketleri + bariz host bağımlılıkları
PKGS="gcc-mingw-w64-x86-64-posix binutils-mingw-w64-x86-64 mingw-w64-x86-64-dev mingw-w64-common"
# host tarafı çalışma-zamanı bağımlılıkları (gcc binary'sinin lib'leri)
PKGS="$PKGS libisl23 libmpc3 libmpfr6 libzstd1 zlib1g"

for p in $PKGS; do
  if ls "${p}"_*.deb >/dev/null 2>&1; then echo "[var] $p hazir"; continue; fi
  echo "[cek] $p"
  apt-get download "$p" 2>/dev/null || echo "[!!] $p indirilemedi (varsa devam)"
done

for f in *.deb; do
  echo "[ac] $f"
  dpkg -x "$f" "$PREFIX"
done

G="$PREFIX/usr/bin/x86_64-w64-mingw32-g++-posix"
ls -la "$G" 2>/dev/null && echo "OK: $G" || { echo "HATA: g++ bulunamadi"; ls "$PREFIX/usr/bin/" | grep mingw; exit 1; }
ls "$PREFIX/usr/lib/gcc/x86_64-w64-mingw32/" | head -3
echo "Kurulum tamam: $PREFIX"
