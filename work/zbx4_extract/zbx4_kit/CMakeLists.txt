# ============================================================================
# CMakeLists.txt — ZBX v4 (zbagent + zbx)
# Kullanım:
#   cmake -B build -DCMAKE_BUILD_TYPE=Release
#   cmake --build build --config Release
# MSVC ve MinGW-w64 ile çalışır (Windows), Linux'ta zbx + test agent üretir.
# ============================================================================
cmake_minimum_required(VERSION 3.15)
project(zbx4 CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release)
endif()

add_compile_options(-Wno-unused-parameter)

set(COMMON_SRC
    src/common/zb_crypto.cpp
    src/common/zb_net.cpp
    src/common/zb_proto.cpp)

# ---------------------------------------------------------------- zbx ------
add_executable(zbx src/client/zbx.cpp ${COMMON_SRC})

if(WIN32)
    target_link_libraries(zbx PRIVATE ws2_32 bcrypt advapi32 user32)
    # statik çalıştırılabilir (MinGW)
    if(CMAKE_CXX_COMPILER_ID MATCHES "GNU")
        target_link_options(zbx PRIVATE -static -static-libgcc -static-libstdc++)
    endif()
else()
    find_package(OpenSSL REQUIRED)
    target_link_libraries(zbx PRIVATE OpenSSL::Crypto Threads::Threads)
endif()

# ------------------------------------------------------------- zbagent -----
if(WIN32)
    add_executable(zbagent
        src/agent/agent_main.cpp
        src/agent/caps_fs.cpp
        src/agent/caps_sys.cpp
        src/agent/vmware_ctl.cpp
        src/agent/vmware_ui.cpp
        src/agent/vmware_mem.cpp
        ${COMMON_SRC})
    target_link_libraries(zbagent PRIVATE
        ws2_32 bcrypt user32 gdi32 gdiplus psapi shell32
        ole32 oleaut32 oleacc advapi32 uuid kernel32)
    if(CMAKE_CXX_COMPILER_ID MATCHES "GNU")
        target_link_options(zbagent PRIVATE -static -static-libgcc -static-libstdc++)
    endif()
else()
    # Linux test agent (vm.* komutları 'windows-only' hatası döner)
    add_executable(zbagent-test
        src/agent/agent_main.cpp
        src/agent/caps_fs.cpp
        src/agent/caps_sys.cpp
        ${COMMON_SRC})
    target_link_libraries(zbagent-test PRIVATE OpenSSL::Crypto Threads::Threads)
endif()

find_package(Threads REQUIRED)
