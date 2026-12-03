@echo off
rem ============================================================
rem build_windows.bat — zbagent.exe + zbx.exe derleme (MinGW-w64)
rem Gereksinim: MinGW-w64 (g++ 9+) PATH'te
rem Alternatif MSVC komutu README_TR.md bolum 4'te
rem ============================================================
where x86_64-w64-mingw32-g++ >nul 2>nul || (echo HATA: x86_64-w64-mingw32-g++ bulunamadi & exit /b 1)

set CXXFLAGS=-std=c++17 -O2 -Wall -Wno-unused-parameter -static -static-libgcc -static-libstdc++

echo [1/2] zbagent.exe derleniyor...
x86_64-w64-mingw32-g++ %CXXFLAGS% -o zbagent.exe ^
    src\agent\agent_main.cpp ^
    src\agent\caps_fs.cpp ^
    src\agent\caps_sys.cpp ^
    src\agent\vmware_ctl.cpp ^
    src\agent\vmware_ui.cpp ^
    src\agent\vmware_mem.cpp ^
    src\common\zb_crypto.cpp ^
    src\common\zb_net.cpp ^
    src\common\zb_proto.cpp ^
    -lws2_32 -lbcrypt -luser32 -lgdi32 -lgdiplus -lpsapi -lshell32 ^
    -lole32 -loleaut32 -loleacc -ladvapi32 -luuid -lkernel32
if errorlevel 1 exit /b 1

echo [2/2] zbx.exe derleniyor...
x86_64-w64-mingw32-g++ %CXXFLAGS% -o zbx.exe ^
    src\client\zbx.cpp ^
    src\common\zb_crypto.cpp src\common\zb_net.cpp src\common\zb_proto.cpp ^
    -lws2_32 -lbcrypt -ladvapi32 -luser32
if errorlevel 1 exit /b 1

echo OK: zbagent.exe + zbx.exe
