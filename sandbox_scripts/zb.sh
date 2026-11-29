#!/bin/bash
# zbx sarmalayici - sandbox cwd sifirlanmasina karsi sabit config yolu kullanir
Z=/home/z/my-project/scripts/bridge_test/zbx
CFG=/home/z/my-project/scripts/bridge_test/zbx_config.json
exec "$Z" --config "$CFG" "$@"
