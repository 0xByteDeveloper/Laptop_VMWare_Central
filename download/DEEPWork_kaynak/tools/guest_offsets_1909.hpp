// ============================================================================
//  guest_offsets_1909.hpp — Windows 10 1909 (build 18363, x64) doğrulanmış
//  çekirdek/kullanıcı yapı ofset tablosu (DEEPWork 03 dokümanının kod hali)
//
//  Kaynak ve doğrulama yöntemi:
//   - Ofsetler Vergilius Project (vergiliusproject.com) 1909 x64 yapı
//     sayfalarından alınmıştır (_EPROCESS, _KTHREAD, _KAPC).
//   - Deponun canlı ampirik kalibrasyonu (EPROCESS "Proc" pool-tag taraması
//     + aday/oylama) aynı seti bulmuştur: UniqueProcessId=0x2e8,
//     ActiveProcessLinks=0x2f0, ImageFileName=0x450 → iki yöntem birebir
//     örtüşür (DEEPWork 03 §1).
//   - KAPC_STATE alan sırası repnz APC serisinden (ApcListHead[2], Process,
//     InProgressFlags, KernelApcPending, UserApcPendingAll; sizeof=0x2b).
//
//  KULLANIM KURALI: Sabit ofsetlere körü körüne güvenme. Bu tablo "önce
//  bunu dene" setidir; uymazsa deponun kalibrasyon rutini (vg_eprocess)
//  devreye girer (farklı derleme/patch'te set değişir — chat'te aynı aile
//  iki VM'de 0x354/0x4BC'lik set de görmüştü).
// ============================================================================
#pragma once
#include <cstdint>

namespace off1909 {

// ---------------------------------------------------------------- _EPROCESS
// sizeof = 0x880
struct Eproc {
    static constexpr uint32_t size            = 0x880;
    static constexpr uint32_t Pcb             = 0x000;  // _KPROCESS gömülü
    static constexpr uint32_t DirectoryTableBase = 0x028; // KPROCESS içinde
    static constexpr uint32_t UniqueProcessId = 0x2E8;
    static constexpr uint32_t ActiveProcessLinks = 0x2F0;
    static constexpr uint32_t Token            = 0x360;  // _EX_FAST_REF
    static constexpr uint32_t InheritedFromUniqueProcessId = 0x3E8;
    static constexpr uint32_t Peb              = 0x3F8;  // USER VA!
    static constexpr uint32_t ObjectTable      = 0x418;  // _HANDLE_TABLE*
    static constexpr uint32_t ImageFileName    = 0x450;  // char[15]
    static constexpr uint32_t ThreadListHead   = 0x488;
    static constexpr uint32_t VadRoot          = 0x658;
};

// ---------------------------------------------------------------- _KTHREAD
// sizeof = 0x600  (ETHREAD = KTHREAD + uzantı)
struct Kthread {
    static constexpr uint32_t size         = 0x600;
    static constexpr uint32_t StackLimit    = 0x30;
    static constexpr uint32_t StackBase     = 0x38;
    static constexpr uint32_t KernelStack   = 0x58;
    static constexpr uint32_t TrapFrame     = 0x90;   // KTRAP_FRAME*
    static constexpr uint32_t ApcState     = 0x98;   // _KAPC_STATE
    static constexpr uint32_t WaitStatus   = 0xC8;
    static constexpr uint32_t Teb          = 0xF0;   // USER VA; 0=sistem
    static constexpr uint32_t State        = 0x184;  // 5=Waiting
    static constexpr uint32_t WaitIrql     = 0x186;
    static constexpr uint32_t WaitMode     = 0x187;  // 1=UserMode
    static constexpr uint32_t Process      = 0x220;  // _KPROCESS* (sahip)
    static constexpr uint32_t WaitReason   = 0x283;
    static constexpr uint32_t ThreadListEntry = 0x2F8;

    // Thread durumu (KTHREAD.State)
    enum State_ : uint8_t {
        StInitialized = 0, StReady = 1, StRunning = 2, StStandby = 3,
        StTerminated = 4, StWaiting = 5, StTransition = 6,
    };
};

// --------------------------------------------------------------- _KAPC_STATE
// KTHREAD+ApcState içinde; sizeof = 0x2b (43)
//   +0x00 ApcListHead[0] (KernelMode kuyruğu)
//   +0x10 ApcListHead[1] (UserMode kuyruğu)   <-- KAPC'yi buraya bağla
//   +0x20 Process
//   +0x28 InProgressFlags  (b0 KernelApcInProgress, b1 SpecialApcInProgress)
//   +0x29 KernelApcPending
//   +0x2a UserApcPendingAll (b0 SpecialUserApcPending, b1 UserApcPending)
struct ApcState {
    static constexpr uint32_t KernelListHead = 0x00;
    static constexpr uint32_t UserListHead   = 0x10;
    static constexpr uint32_t Process        = 0x20;
    static constexpr uint32_t InProgressFlags = 0x28;
    static constexpr uint32_t KernelApcPending = 0x29;
    static constexpr uint32_t UserApcPendingAll = 0x2A;

    static constexpr uint8_t BIT_SpecialUserApcPending = 0x01;
    static constexpr uint8_t BIT_UserApcPending        = 0x02;

    // KTHREAD içindeki mutlak konumlar (ApcState=0x98):
    static constexpr uint32_t kthread_UserListHead   = 0x98 + 0x10;   // 0xA8
    static constexpr uint32_t kthread_UserApcPendingAll = 0x98 + 0x2A; // 0xC2
};

// -------------------------------------------------------------------- _KAPC
// sizeof = 0x58 ; Type = 0x12 (ApcObject)
struct Kapc {
    static constexpr uint32_t size           = 0x58;
    static constexpr uint32_t Type            = 0x00;
    static constexpr uint32_t Size            = 0x02;
    static constexpr uint32_t Thread         = 0x08;  // _KTHREAD*
    static constexpr uint32_t ApcListEntry   = 0x10;  // LIST_ENTRY
    static constexpr uint32_t KernelRoutine  = 0x20;
    static constexpr uint32_t RundownRoutine = 0x28;
    static constexpr uint32_t NormalRoutine  = 0x30;  // user hedef
    static constexpr uint32_t NormalContext = 0x38;  // arg1 (rcx)
    static constexpr uint32_t SystemArgument1 = 0x40; // arg2 (rdx)
    static constexpr uint32_t SystemArgument2 = 0x48; // arg3 (r8)
    static constexpr uint32_t ApcStateIndex  = 0x50;  // 0=OriginalApcEnvironment
    static constexpr uint32_t ApcMode        = 0x51;  // 1=UserMode
    static constexpr uint32_t Inserted       = 0x52;

    static constexpr uint8_t TYPE_ApcObject  = 0x12;
    static constexpr uint8_t MODE_KernelMode  = 0;
    static constexpr uint8_t MODE_UserMode    = 1;
};

// -------------------------------------------------------------- _KTRAP_FRAME
// calluser imza taraması bu düzeni arar (syscall dönüş çerçevesi):
//   +0x180 RIP | +0x188 SegCs (alt16=0x33) | +0x198 EFlags
//   +0x1A0 RSP | +0x1A8 SegSs (alt16=0x2B)
//   ve RIP-2'de 0F 05 (syscall) doğrulaması.
struct KtrapFrame {
    static constexpr uint32_t SegCs = 0x188;
    static constexpr uint32_t EFlags = 0x198;
    static constexpr uint32_t SegSs = 0x1A8;
    static constexpr uint32_t RIP = 0x180;
    static constexpr uint32_t RSP = 0x1A0;
    static constexpr uint16_t SEL_RING3_CODE = 0x33;
    static constexpr uint16_t SEL_RING3_DATA = 0x2B;
};

// ------------------------------------------------------------------ PEB/TEB
// (USER VA'lar; okuma için hedef DTB ile sayfa gezintisi zorunlu)
struct Peb {
    static constexpr uint32_t BeingDebugged   = 0x02;
    static constexpr uint32_t ImageBaseAddress = 0x10;
    static constexpr uint32_t Ldr             = 0x18;  // _PEB_LDR_DATA*
    static constexpr uint32_t ProcessParameters = 0x20;
};
struct LdrDataTableEntry {  // InLoadOrderModuleList zincirinden
    static constexpr uint32_t DllBase     = 0x30;
    static constexpr uint32_t EntryPoint  = 0x38;
    static constexpr uint32_t FullDllName = 0x48;  // UNICODE_STRING
    static constexpr uint32_t BaseDllName = 0x58;  // UNICODE_STRING
};
struct Teb {
    static constexpr uint32_t ProcessEnvironmentBlock = 0x08;
    static constexpr uint32_t StackBase  = 0x30;
    static constexpr uint32_t StackLimit = 0x38;
};

// --------------------------------------------------------- KUSER_SHARED_DATA
struct Ksd {  // konuk VA 0x7FFE0000 (DTB ile çevrilir; canlılık kanıtı)
    static constexpr uint64_t guest_va = 0x7FFE0000;
    static constexpr uint32_t TickCountMultiplier = 0x00; // 0x0FA00000 imza
    static constexpr uint32_t SystemTime  = 0x14;   // FILETIME
    static constexpr uint32_t TimeZoneBias = 0x2C;
};

// -------------------------------------------------------------- sabit işaretler
struct Sig {
    static constexpr uint32_t eproc_pool_tag = 0x636F7250; // 'Proc' LE
    static constexpr uint8_t  syscall_opcodes[2] = {0x0F, 0x05};
};

} // namespace off1909
