// ============================================================================
// caps_sys.h — Süreç / pencere / klavye-fare / ekran görüntüsü / pano
// Blok başlıkları Türkçe, satır içi yorumlar İngilizce.
//
// Windows: tam yetenek seti (Proje 1)
// Linux   : test agent için alt küme (ps.list, ps.kill, ps.start, sys.info)
// ============================================================================
#pragma once
#include "../common/zb_proto.h"

namespace zb {
void registerSysHandlers(Agent& ag);

#ifdef _WIN32
// vmware_*.cpp içinden de kullanılan ortak parçalar:
struct WinProcRow { DWORD pid, ppid; std::wstring name, path; };
std::vector<WinProcRow> snapshotProcs(std::string& err);

// JSON'dan HWND çözümle ("0x1234" veya sayı)
HWND hwndFromJson(const Json& a);

// vmware_ui.cpp içinden (vm.ui.keys / vm.ui.click)
Json inputKeysImpl(const Json& a, std::string& err);
Json inputClickImpl(const Json& a, std::string& err);
#endif
}
