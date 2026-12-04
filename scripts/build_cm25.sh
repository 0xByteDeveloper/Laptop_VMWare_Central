#!/bin/bash
# build_cm25.sh — v2.5 x6 API İZLE derlemesi (ControlManagerUI.exe)
set -e
M="/home/z/my-project/scripts/mingw-setup/mingw64"
CXX="$M/usr/bin/x86_64-w64-mingw32-g++-posix"
B="-B$M/usr/lib/gcc/x86_64-w64-mingw32/14-posix/"
cd /home/z/my-project/work/laptop_vmware_central/ControlManager
F="-std=c++17 -O2 -Wall -Wno-unused-variable -Wno-cast-function-type -Wno-format -DUNICODE -D_UNICODE $B -L/home/z/my-project/scripts/mingw-libs"
echo "[1/1] ControlManagerUI.exe (v2.5 x6) ..."
"$CXX" $F -municode ControlManagerUI.cpp -o bin/ControlManagerUI.exe \
    -lws2_32 -static -static-libgcc -static-libstdc++
ls -la bin/ControlManagerUI.exe
