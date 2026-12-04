// ============================================================================
// caps_fs.h — Dosya sistemi + kabuk komutu yetenekleri (Windows + Linux)
// ============================================================================
#pragma once
#include "../common/zb_proto.h"

namespace zb {
void registerFsHandlers(Agent& ag);   // fs.* + sh
}
