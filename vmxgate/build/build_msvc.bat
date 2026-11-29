@echo off
REM build_msvc.bat — vmxgate v1.5 (x64 Native Tools Command Prompt icinde calistir)
setlocal
cd /d "%~dp0.."
set SRC_CORE=src\core\vg_dll.cpp src\core\vg_core.cpp src\core\vg_vmx.cpp src\core\vg_vmem.cpp src\core\vg_phys.cpp src\core\vg_pagewalk.cpp src\core\vg_eprocess.cpp src\core\vg_scan.cpp src\core\vg_threads.cpp src\core\vg_handles.cpp src\core\vg_regions.cpp src\core\vg_kernel.cpp src\common\vg_log.cpp
set SRC_CLI=src\cli\main.cpp src\cli\calluser.cpp src\cli\cli_inspect.cpp src\cli\cli_host.cpp src\cli\cli_guard.cpp src\common\vg_log.cpp
set FLAGS=/std:c++17 /O2 /EHsc /W3 /DUNICODE /D_UNICODE /DPSAPI_VERSION=1 /utf-8
if not exist bin mkdir bin
echo [1/2] vmxgate3.dll...
cl %FLAGS% /LD %SRC_CORE% /Fe:bin\vmxgate3.dll /link psapi.lib
echo [2/2] vmxgate3.exe...
cl %FLAGS% %SRC_CLI% /Fe:bin\vmxgate3.exe /link psapi.lib version.lib shell32.lib
endlocal
