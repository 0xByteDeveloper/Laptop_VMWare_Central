#!/bin/bash
# build_controlmanager.sh — ControlManager v2.0'ı rootless MinGW x64 ile derle
set -e
M="/home/z/my-project/scripts/mingw-setup/mingw64"
CXX="$M/usr/bin/x86_64-w64-mingw32-g++-posix"
B="-B$M/usr/lib/gcc/x86_64-w64-mingw32/14-posix/"
cd /home/z/my-project/work/repo_latest/ControlManager
F="-std=c++17 -O2 -Wall -Wno-unused-variable -Wno-cast-function-type -Wno-format -DUNICODE -D_UNICODE $B"
mkdir -p bin
echo "[derle] ControlManager.exe ..."
"$CXX" $F -municode ControlManager.cpp -o bin/ControlManager.exe \
    -static -static-libgcc -static-libstdc++
ls -la bin/
