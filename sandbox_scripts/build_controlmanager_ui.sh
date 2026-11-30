#!/bin/bash
# build_controlmanager_ui.sh — ControlManagerUI.exe (HTTP sunucu + HTML arayuz)
set -e
M="/home/z/my-project/scripts/mingw-setup/mingw64"
CXX="$M/usr/bin/x86_64-w64-mingw32-g++-posix"
B="-B$M/usr/lib/gcc/x86_64-w64-mingw32/14-posix/"
cd /home/z/my-project/work/repo_latest/ControlManager
F="-std=c++17 -O2 -Wall -Wno-unused-variable -Wno-cast-function-type -Wno-format -DUNICODE -D_UNICODE $B -L/home/z/my-project/scripts/mingw-libs"
echo "[1/2] ControlManagerUI.exe ..."
"$CXX" $F -municode ControlManagerUI.cpp -o bin/ControlManagerUI.exe \
    -lws2_32 -static -static-libgcc -static-libstdc++
echo "[2/2] ControlManager.exe (CLI) ..."
"$CXX" $F -municode ControlManager.cpp -o bin/ControlManager.exe \
    -static -static-libgcc -static-libstdc++
ls -la bin/
