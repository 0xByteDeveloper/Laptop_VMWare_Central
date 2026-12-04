#!/bin/bash
# build_linux.sh — Linux tarafı derleme: zbx (istemci) + zbagent-test (test agent)
set -e
cd "$(dirname "$0")"   # zbridge_cpp kökü
mkdir -p build
CXX=${CXX:-g++}
FLAGS="-std=c++17 -O2 -Wall -Wextra -Wno-unused-parameter -pthread"

echo "=== zbx (istemci) ==="
$CXX $FLAGS -o build/zbx client/zbx.cpp common/zb_crypto.cpp common/zb_net.cpp common/zb_proto.cpp -lcrypto

echo "=== zbagent-test (Linux test agent) ==="
$CXX $FLAGS -DZB_TEST_AGENT -o build/zbagent-test agent/agent_main.cpp \
    agent/caps_fs.cpp agent/caps_sys.cpp \
    common/zb_crypto.cpp common/zb_net.cpp common/zb_proto.cpp -lcrypto

echo "OK: build/zbx, build/zbagent-test"
