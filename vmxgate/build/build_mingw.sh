#!/usr/bin/env bash
# ============================================================================
#  vmxgate — MinGW-w64 derleme betiği (x64, statik)
#  Windows (MSYS2/Git-Bash) veya Linux çapraz derleme.
#  Örnekler:
#    CXX=x86_64-w64-mingw32-clang++ ./build/build_mingw.sh   (llvm-mingw)
#    CXX=x86_64-w64-mingw32-g++      ./build/build_mingw.sh   (klasik mingw-w64)
# ============================================================================
set -e
cd "$(dirname "$0")/.."

# Derleyici tespiti
if [ -z "$CXX" ]; then
    for c in x86_64-w64-mingw32-clang++ x86_64-w64-mingw32-g++ \
             /home/z/tools/llvm-mingw-*/bin/x86_64-w64-mingw32-clang++; do
        if command -v "$c" >/dev/null 2>&1 || [ -x "$c" ]; then CXX="$c"; break; fi
    done
fi
if [ -z "$CXX" ]; then
    echo "HATA: x86_64 MinGW derleyici bulunamadi (CXX= ile verebilirsiniz)"; exit 1
fi
echo "Derleyici: $CXX"

CXXFLAGS="-std=c++17 -O2 -Wall -Wextra -Wno-unused-parameter -DUNICODE -D_UNICODE -DPSAPI_VERSION=1"
LIBS="-lpsapi"

mkdir -p bin

echo "[1/3] vmxgate.dll derleniyor..."
"$CXX" $CXXFLAGS -shared \
    src/core/vg_dll.cpp src/core/vg_core.cpp src/core/vg_vmx.cpp \
    src/core/vg_vmem.cpp src/core/vg_phys.cpp src/core/vg_pagewalk.cpp \
    src/core/vg_eprocess.cpp src/core/vg_scan.cpp src/common/vg_log.cpp \
    -o bin/vmxgate.dll $LIBS -static-libgcc -static-libstdc++ \
    -Wl,--out-implib,bin/libvmxgate.a

echo "[2/3] vmxgate.exe derleniyor..."
"$CXX" $CXXFLAGS -municode \
    src/cli/main.cpp src/cli/calluser.cpp src/common/vg_log.cpp \
    -o bin/vmxgate.exe $LIBS -static -static-libgcc -static-libstdc++

rm -f bin/libvmxgate.a   # CLI DLL'i LoadLibrary ile kullanir; import kutuphanesi gerekmez

echo "[3/3] Bitti:"
ls -la bin/
echo
echo "Kullanim: cd bin && vmxgate.exe -v ps   (VM calisirken, yonetici konsolunda)"
