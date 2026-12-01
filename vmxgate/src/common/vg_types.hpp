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

#define VG_API_VERSION        2u
#define VG_MAX_GPA_RANGES     8u
#define VG_MAX_PROCESSES      1024u
#define VG_MAX_HANDLES        8192u
#define VG_MAX_THREADS        8192u
#define VG_MAX_REGIONS        16384u
#define VG_NAME_LEN           16u
#define VG_PATH_LEN           512u
#define VG_TYPE_LEN           24u

#define VG_VERSION_MAJOR 1
#define VG_VERSION_MINOR 6
#define VG_VERSION_STR  "1.6"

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

// ---------------------------------------------------------------------------
// v1.5 — derin introspection yapıları
// ---------------------------------------------------------------------------

// Konuk thread'i (ETHREAD fiziksel taraması + alan oylamasıyla çözülür)
struct VgThreadInfo {
    uint64_t kthreadPhys;         // KTHREAD/ETHREAD gövdesinin konuk GPA'sı
    uint64_t ownerEprocVa;        // KTHREAD->Process (sahip EPROCESS VA)
    int32_t  tid;                 // Cid.UniqueThread
    int32_t  pid;                 // sahibinin PID'si (eproc haritasından)
    int32_t  state;               // KTHREAD.State (5=beklemede)
    int32_t  waitReason;          // KTHREAD.WaitReason
    int32_t  priority;            // KTHREAD.Priority
    int32_t  basePriority;
    uint64_t startAddress;        // ETHREAD.StartAddress
    uint64_t win32StartAddress;   // ETHREAD.Win32StartAddress (0 = sistem thread'i)
    uint64_t teb;                 // KTHREAD.Teb (0 = sistem thread'i)
    uint64_t createTime;          // ETHREAD.CreateTime (FILETIME, 0=bilinmiyor)
};

// v2 handle girdisi — kalibre edilmiş çözücü + nesne başlığı çözümlemesi
struct VgHandleInfo {
    uint64_t handle;
    uint64_t object;              // çözülen kernel VA
    uint64_t objectGpa;           // çevrilmiş GPA (0 = çevrilemedi)
    uint64_t rawQ0, rawQ1;
    uint32_t grantedAccess;
    uint32_t pointerCount;        // OBJECT_HEADER.PointerCount
    uint32_t hdrHandleCount;      // OBJECT_HEADER.HandleCount
    uint8_t  typeIndexRaw;        // saklanan (kodlanmış) tip indeksi
    uint8_t  typeIndexDec;        // çözülen tip indeksi
    uint16_t flags;
    char     typeName[VG_TYPE_LEN];
};

// Süreç VA uzayı bölge haritası (sayfa tablosu yürüyüşünden)
enum VgRegionKind {
    VG_REGION_FREE     = 0,       // hiç PTE yok (serbest)
    VG_REGION_COMMIT   = 1,       // present sayfalar
    VG_REGION_STANDBY  = 2,       // transition (beklemede, sayfalanabilir)
    VG_REGION_LARGE    = 3        // 2M/1G büyük sayfa eşlemesi
};
struct VgRegionInfo {
    uint64_t vaStart;
    uint64_t vaEnd;               // dahil değil
    uint32_t kind;                // VgRegionKind
    uint32_t pageCount;
};

// Konuk kernel keşfi (ntoskrnl tabanı, SSDT, KPCR, tipler, mağara)
struct VgKernelInfo {
    uint32_t structSize;
    uint64_t kpcrVa;              // CPU0 KPCR (self-pointer taraması)
    uint64_t idleThreadVa;        // KPCR->Prcb.CurrentThread (doğrulama)
    uint64_t ntBase;              // ntoskrnl.exe taban VA
    uint64_t ntEnd;
    uint64_t ssdtDescVa;          // &KeServiceDescriptorTable
    uint64_t ssdtArrayVa;         // SSDT[0].Base (hizmet işaretçi dizisi)
    uint32_t ssdtLimit;
    uint32_t ssdtEntrySize;       // v1.6: girdi bayt genişliği (4=modern x64 dword, 8=eski varsayım)
    uint32_t ntBuild;             // PEB->OSBuildNumber (System PEB)
    uint64_t ntOpenProcessVa;     // export: nt!NtOpenProcess
    uint64_t zwOpenProcessVa;     // export: nt!ZwOpenProcess (SSN stub)
    uint32_t openProcessIndex;    // SSDT indeksi (Zw stub'tan)
    uint64_t ssdtOpenProcessVa;   // SSDT[index] çözümü (NtOpenProcess == olmalı)
    uint32_t kthreadProcOff;      // kalibre: KTHREAD->Process
    uint32_t eprocNameOff;        // EPROCESS+ImageFileName
    uint64_t psProcessTypeVa;     // OBJECT_TYPE("Process")
    uint64_t obTypeIndexTableVa;  // tip indeks tablosu
    uint32_t obTypeCount;
    uint8_t  obHeaderCookie;      // çözüldüyse
    uint8_t  cookieSolved;
    uint64_t kernelCaveVa;        // nt .text sonu ölü-dolgu mağarası
    uint32_t kernelCaveLen;
    uint64_t dataSlackVa;         // v5.1: nt .data son sayfa slack'i (telemetri — RW sayfa)
};

// CE-GUARD: NtOpenProcess'i yakala-engelle (x3)
struct VgGuardConfig {
    uint32_t structSize;
    char     namePrefix[8];       // çağıran adı ön eki (küçük harf, 4+ karakter)
    uint32_t blockAll;            // 1 = tüm çağıranları engelle (tehlikeli)
    uint32_t reserved;
};
struct VgGuardState {
    uint64_t stubVa;              // mağaradaki stub VA
    uint64_t dataVa;              // telemetri bloğu VA
    uint64_t ssdtEntryVa;         // yamalanan &SSDT[index]
    uint64_t originalEntry;       // orijinal değer (geri yükleme için)
    uint32_t index;
    uint32_t entrySize;           // v1.6: SSDT girdi bayt genişliği (kaldırma için)
    uint32_t installed;
};
struct VgGuardStats {
    uint64_t seenCount;           // v6: görülen TÜM NtOpenProcess çağrıları
    uint64_t blockedCount;        // engellenen çağrılar (önek + enforce)
    uint32_t prefixDword;         // v6: aktif önek ('chea' LE)
    uint32_t mode;                // v6: 0=izleme (engelleme yok), 1=enforce
    uint64_t lastCallerEprocess;  // son çağıranın EPROCESS VA'sı
    uint64_t lastDesiredAccess;   // son çağrının erişim maskesi
};
#pragma pack(pop)
