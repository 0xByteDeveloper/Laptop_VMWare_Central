#!/bin/bash
# ============================================================================
# setup_mingw64.sh — root'suz x86_64-w64-mingw32 çapraz derleyici (posix threads)
# Yöntem: wine-32bit-runner skill'inin kullanıcı apt ağacı (aptroot) altyapısı.
# Kurulum: $HOME/mingw64 — çalıştırma: $HOME/mingw64/usr/bin/x86_64-w64-mingw32-g++
# ============================================================================
set -uo pipefail

A="$HOME/aptroot"
M="$HOME/mingw64"

log(){ echo "=== $* ==="; }
die(){ echo "HATA: $*" >&2; exit 1; }

. /etc/os-release 2>/dev/null && SUITE="${VERSION_CODENAME:-trixie}" || SUITE=trixie

# ------------------------------------------------- 1. kullanıcı apt ağacı
setup_apt_tree(){
  mkdir -p "$A/etc/apt/sources.list.d" "$A/etc/apt/preferences.d" \
           "$A/etc/apt/apt.conf.d" "$A/var/lib/apt/lists/partial" \
           "$A/var/cache/apt/archives/partial" "$A/var/lib/dpkg" "$A/dl"
  touch "$A/var/lib/dpkg/status"
  cat > "$A/etc/apt/sources.list" <<EOF
deb [arch=amd64] http://deb.debian.org/debian $SUITE main
EOF
}
APT(){ apt-get -o Dir::Etc::SourceList="$A/etc/apt/sources.list" \
       -o Dir::Etc::SourceParts="$A/etc/apt/sources.list.d" \
       -o Dir::State="$A/var/lib/apt" \
       -o Dir::State::Status="$A/var/lib/dpkg/status" \
       -o Dir::Cache="$A/var/cache/apt" "$@"; }

if [ ! -x "$M/usr/bin/x86_64-w64-mingw32-g++.posix" ] && [ ! -x "$M/usr/bin/x86_64-w64-mingw32-g++-posix" ]; then
  log "1/3 apt update ($SUITE, amd64)"
  setup_apt_tree
  APT update 2>&1 | tail -1 || true

  log "2/3 paketler indiriliyor + $M'e ayıklanıyor"
  PKGS="g++-mingw-w64-x86-64-posix gcc-mingw-w64-x86-64-posix \
        gcc-mingw-w64-x86-64-posix-runtime gcc-mingw-w64-base \
        binutils-mingw-w64-x86-64 mingw-w64-x86-64-dev mingw-w64-common"
  mkdir -p "$M" "$A/dl"
  ( cd "$A/dl" && APT download $PKGS ) 2>&1 | grep -E "^Get:|^E:" || true
  for pkg in $PKGS; do
    d=$(cd "$A/dl" 2>/dev/null && ls -t ${pkg}_*.deb 2>/dev/null | head -1) || true
    [ -n "${d:-}" ] || die "indirilemedi: $pkg"
    dpkg -x "$A/dl/$d" "$M"
  done

  log "3/3 mutlak symlink'ler $M içine yönlendiriliyor"
  # Debian paketleri /usr altındaki mutlak symlink'lerle gelir; sandbox'ta
  # gerçek /usr'ye gidip kaybolurlar. Hedefi $M altındaki karşılığıyla değiştir.
  find "$M" -xtype l | while read -r l; do
    tgt=$(readlink "$l")
    case "$tgt" in
      /*) new="$M$tgt" ;;
      *)  continue ;;
    esac
    if [ -e "$new" ]; then ln -sfn "$new" "$l"; else rm -f "$l"; fi
  done
fi

echo "kurulum tamam: $M"
ls "$M"/usr/bin/ | grep -E "x86_64-w64-mingw32-(g\+\+|gcc|ld|windres)" | head -10
