@echo off
REM ============================================================================
REM  vmxgate — MSVC derleme betiği (x64)
REM  Gereksinim: "x64 Native Tools Command Prompt for VS 2022"
REM ============================================================================
setlocal

if not exist bin mkdir bin

set CXXFLAGS=/nologo /W4 /O2 /EHsc /std:c++17 /D_CRT_SECURE_NO_WARNINGS /D_WIN64
set LIBS=psapi.lib

echo [1/3] vmxgate.dll derleniyor...
cl %CXXFLAGS% /LD src\core\vg_dll.cpp src\core\vg_core.cpp src\core\vg_vmx.cpp src\core\vg_vmem.cpp src\core\vg_phys.cpp src\core\vg_pagewalk.cpp src\core\vg_eprocess.cpp src\core\vg_scan.cpp src\common\vg_log.cpp /Fe:bin\vmxgate.dll /Fo:bin\ /link %LIBS%
if errorlevel 1 goto :err

echo [2/3] vmxgate.exe derleniyor...
cl %CXXFLAGS% /DUNICODE /D_UNICODE src\cli\main.cpp src\common\vg_log.cpp /Fe:bin\vmxgate.exe /Fo:bin\ /link %LIBS%
if errorlevel 1 goto :err

echo [3/3] Temizlik...
del bin\*.obj 2>nul

echo.
echo TAMAM: bin\vmxgate.exe + bin\vmxgate.dll hazir.
echo Kullanim: cd bin ^&^& vmxgate.exe -v ps
exit /b 0

:err
echo HATA: derleme basarisiz.
exit /b 1
