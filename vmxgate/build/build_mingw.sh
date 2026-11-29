#!/bin/bash
# build_vmxgate.sh — vmxgate v1.5'i rootless MinGW x64 ile derle (posix thread modeli)
set -e
M="${MINGW64:-/home/z/my-project/scripts/mingw-setup/mingw64}"
CXX="$M/usr/bin/x86_64-w64-mingw32-g++-posix"
B="-B$M/usr/lib/gcc/x86_64-w64-mingw32/14-posix/"
cd "$(dirname "$0")/.."
F="-std=c++17 -O2 -Wall -Wextra -Wno-unused-parameter -Wno-cast-function-type -DUNICODE -D_UNICODE -DPSAPI_VERSION=1 $B"
mkdir -p bin

echo "[1/2] vmxgate3.dll..."
"$CXX" $F -shared src/core/vg_dll.cpp src/core/vg_core.cpp src/core/vg_vmx.cpp \
    src/core/vg_vmem.cpp src/core/vg_phys.cpp src/core/vg_pagewalk.cpp \
    src/core/vg_eprocess.cpp src/core/vg_scan.cpp src/core/vg_threads.cpp \
    src/core/vg_handles.cpp src/core/vg_regions.cpp src/core/vg_kernel.cpp \
    src/common/vg_log.cpp \
    -o bin/vmxgate3.dll -lpsapi -static-libgcc -static-libstdc++ \
    -Wl,--out-implib,bin/libvmxgate.a

echo "[2/2] vmxgate3.exe..."
"$CXX" $F -municode src/cli/main.cpp src/cli/calluser.cpp src/cli/cli_inspect.cpp \
    src/cli/cli_host.cpp src/cli/cli_guard.cpp src/common/vg_log.cpp \
    -o bin/vmxgate3.exe -lpsapi -lversion -lshell32 -static -static-libgcc -static-libstdc++

rm -f bin/libvmxgate.a
ls -la bin/
