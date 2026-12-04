// ============================================================================
// vmware.h — Proje 2: VMware Workstation 15.5 Pro kontrolcüsü
// Blok başlıkları Türkçe, satır içi yorumlar İngilizce.
//
// Üç katman (hibrit, kullanıcı tercihi):
//   vmware_ctl.cpp — vmrun sarmalayıcı + envanter (inventory.vmls) + VMX parse
//                    → vm.list / vm.start / vm.stop / vm.suspend / vm.reset...
//   vmware_ui.cpp  — UI framework TESPİTİ (Qt? MFC? custom Win32?) + pencere
//                    ağacı + menü ağacı (HMENU/MSAA) + WM_COMMAND → Win32
//                    dünyasında UniversalMVPUIAlgorithm_QT benzeri yaklaşım
//   vmware_mem.cpp — ReadProcessMemory bellek okuma/yazma/tarama + modüller
//                    + mini-debugger (attach, INT3, event log)
//
// Windows-only; Linux test agent'ta komutlar "windows-only" hatası döner.
// ============================================================================
#pragma once
#include "../common/zb_proto.h"
#include "caps_sys.h"     // WinProcRow, snapshotProcs, hwndFromJson (Windows)

namespace zb {
void registerVmHandlers(Agent& ag);
}
