// ============================================================================
//  vmxgate — Agentless VMware guest memory introspection (host usermode)
//  common/vg_types.hpp — public data structures shared by DLL and CLI
//
//  Teknik temel: LeechCore device_vmware.c zinciri (chat'te doğrulandı):
//    1) SeDebugPrivilege
//    2) vmware-vmx.exe sürecini bul (Toolhelp32)
//    3) OpenProcess(VM_READ | VM_WRITE | VM_OPERATION)   — sürücüsüz, ring-3
//    4) VirtualQueryEx + GetMappedFileNameW -> ".vmem" destekli konuk RAM'i
//    5) GPA -> host VA doğrusal eşleme (3-4GB PCI deliği atlanır)
//    6) ReadProcessMemory / WriteProcessMemory -> konuğun TÜM fiziksel RAM'i
//    7) Üst katman: DTB + 4-düzey sayfa yürüyüşü + EPROCESS taraması
// ============================================================================
#pragma once

#include <stdint.h>
#include <stddef.h>

#ifdef _WIN32
  #define VG_EXPORT extern "C" __declspec(dllexport)
#else
  #define VG_EXPORT extern "C"
#endif

#define VG_API_VERSION        1u
#define VG_MAX_GPA_RANGES     8u
#define VG_MAX_PROCESSES      1024u
#define VG_MAX_HANDLES        4096u
#define VG_NAME_LEN           16u
#define VG_PATH_LEN           512u

#define VG_VERSION_MAJOR 1
#define VG_VERSION_MINOR 0
#define VG_VERSION_STR  "1.4"

// ---------------------------------------------------------------------------
// Hata kodları
// ---------------------------------------------------------------------------
enum VgStatus {
    VG_OK                   = 0,
    VG_ERR_NOT_INIT         = -1,   // vgInit çağrılmamış
    VG_ERR_ALREADY_INIT     = -2,
    VG_ERR_NO_DEBUG_PRIV    = -3,   // SeDebugPrivilege verilemedi (admin değil?)
    VG_ERR_VMX_NOT_FOUND    = -4,   // vmware-vmx.exe bulunamadı
    VG_ERR_OPEN_PROCESS     = -5,   // OpenProcess başarısız
    VG_ERR_NO_VMEM          = -6,   // .vmem bölgesi bulunamadı
    VG_ERR_INVALID_PARAM    = -7,
    VG_ERR_READ_FAILED      = -8,   // ReadProcessMemory başarısız
    VG_ERR_WRITE_FAILED     = -9,   // WriteProcessMemory başarısız
    VG_ERR_TRANSLATION      = -10,  // VA->GPA çevirisi başarısız (sayfa yok)
    VG_ERR_NO_PROCESSES     = -11,  // EPROCESS taraması sonuç vermedi
    VG_ERR_NOT_FOUND        = -12,  // istenen süreç bulunamadı
    VG_ERR_TOO_SMALL        = -13,  // verilen tampon küçük
    VG_ERR_UNSUPPORTED      = -14,
    VG_ERR_INTERNAL         = -99
};

// ---------------------------------------------------------------------------
// Yapılandırma (vgInit'e verilir)
// ---------------------------------------------------------------------------
#pragma pack(push, 8)
struct VGConfig {
    uint32_t structSize;          // sizeof(VGConfig) — ABI uyumu için
    uint32_t logLevel;            // 0=ERROR 1=WARN 2=INFO 3=DEBUG 4=TRACE
    uint32_t vmxPid;              // 0 = otomatik (tek vmware-vmx varsayılır)
    uint32_t readOnly;            // 1 = PROCESS_VM_READ ile aç (yazma yok)
    uint32_t relaxedScan;         // 1 = gevşek bölge filtreleri (hata ayıklama)
    uint32_t offsLinks;           // 0 = otomatik kalibrasyon; değilse EPROCESS ofsetini zorla
    uint32_t offsName;            // 0 = otomatik
    uint32_t offsPpid;            // 0 = otomatik
    uint32_t vmemMode;            // 1 = .vmem dosyasından doğrudan (askıdaki VM, vmx süreci gerekmez)
    const wchar_t* vmemPath;      // vmemMode=1 iken .vmem dosya yolu
};

// GPA -> host VA eşlemesi (LeechCore LcMemMap_AddRange mantığı)
struct VgGpaRange {
    uint64_t gpaStart;            // konuk fiziksel başlangıç
    uint64_t gpaEnd;              // konuk fiziksel bitiş (dahil değil)
    uint64_t hostVa;              // vmware-vmx içindeki karşılık gelen VA
    uint64_t regionSize;          // barındıran vmem bölgesinin boyutu
};

// Bağlantı/durum bilgisi
struct VGInfo {
    uint32_t structSize;
    uint32_t apiVersion;
    uint32_t vmxPid;              // vmware-vmx.exe PID
    uint32_t isReadOnly;
    uint64_t vmxProcessHandle;    // OpenProcess handle'ı (bilgi amaçlı)
    wchar_t vmxImagePath[VG_PATH_LEN];
    wchar_t vmemFilePath[VG_PATH_LEN];
    uint32_t gpaRangeCount;
    VgGpaRange gpaRanges[VG_MAX_GPA_RANGES];
    uint64_t guestRamSize;        // erişilebilir toplam konuk RAM'i
    uint64_t pciHoleStart;        // klasik 0xC0000000
    uint64_t pciHoleEnd;          // klasik 0x100000000
    // çözülen konuk ofsetleri (otomatik kalibrasyon sonucu)
    uint32_t offsLinks;           // EPROCESS+ActiveProcessLinks
    uint32_t offsPid;             // EPROCESS+UniqueProcessId
    uint32_t offsName;            // EPROCESS+ImageFileName
    uint32_t offsPpid;            // EPROCESS+InheritedFromUniqueProcessId
    uint32_t offsDtb;             // KPROCESS+DirectoryTableBase (0x28)
    char     offsetSetName[64];   // hangi ofset seti kazandı
    uint64_t systemDtb;           // System (PID 4) sürecinin DTB'si
    uint32_t processCount;        // son taramadaki süreç sayısı
};

// Konuk süreci (fiziksel EPROCESS taraması + pslist yürüyüşü)
struct VgProcess {
    uint64_t eprocessPhys;        // EPROCESS'in konuk fiziksel adresi
    uint64_t dtb;                 // DirectoryTableBase (CR3)
    uint64_t linksVa;             // ActiveProcessLinks VA'sı (kernel)
    int32_t  pid;                 // UniqueProcessId
    int32_t  ppid;                // InheritedFromUniqueProcessPid (-1=bilinmiyor)
    int32_t  active;              // 1 = pslist zincirinde (0 = yalnızca psscan)
    int32_t  reserved;
    char     name[VG_NAME_LEN];   // ImageFileName (16)
};

// Handle tablosu girdisi (DENEYSEL — otomatik ObjectTable tespiti ile)
struct VgHandleEntry {
    uint64_t handleValue;         // konuk handle değeri (slot*4)
    uint64_t objectPtr;           // çözülen kernel nesne işaretçisi
    uint64_t rawEntryQ0;          // HANDLE_TABLE_ENTRY[0] ham
    uint64_t rawEntryQ1;          // HANDLE_TABLE_ENTRY[1] ham
    uint32_t grantedAccess;       // en iyi tahmin (Q1 alt bitleri)
    uint32_t typeIndex;           // en iyi tahmin (Q1 üst bitleri)
};
#pragma pack(pop)
