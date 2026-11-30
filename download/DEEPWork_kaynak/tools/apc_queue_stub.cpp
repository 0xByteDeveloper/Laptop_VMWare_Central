// ============================================================================
//  apc_queue_stub.cpp — GİRDİSİZ TETİK: konukta bekleyen bir thread'de
//  fonksiyon çağrısını **ENTER'e/odaya hiç dokunmadan** gerçekleştiren
//  special user APC teslim hattının referans uygulaması.
//
//  Bu, DEEPWork 05_girissiz_tetik.md dosyasının "Yol A" (SSDT-stub kernel
//  proxy) tasarımının KOD ŞEKLİNDE KİTAPÇIĞIDIR. İki yarıdan oluşur:
//
//    BÖLÜM 1 — HOST TARAFI (burada gerçek C++ kodu): hedef seçimi,
//               shellcode üretimi (code cave), SSDT stub'ın kurulması.
//               Depodaki kanıtlanmış parçalarla (vg_vmem, vg_eprocess,
//               kernel keşfi, calluser code-cave üretimi) aynı ApiTable
//               düzenini kullanır — vmxgate CLI'sine yeni bir komut olarak
//               bağlanacak şekilde yazılmıştır.
//
//    BÖLÜM 2 — ÇEKİRDEK STUB'IN GÖVDESİ (yorumda sözde-C + gerçek byte
//               dizisi): SSDT kancası arkasında, ÇALIŞAN bir thread'in
//               syscall bağlamında (PASSIVE_LEVEL) gerçek KeInitializeApc +
//               KeInsertQueueApc çağrılarını yapar. Stub CE-GUARD
//               altyapısıyla (SSDT keşfi + girdi yaması + geri sarma)
//               kurulur ve KENDİNİ TEK ATAR yapar.
//
//  NEDEN ENTER GEREKTİRİYORDU? (zincir özeti)
//    fgets -> NtReadFile park eder -> trap-frame yamamız ancak syscall
//    DÖNÜŞÜNDE ateşlenir -> dönüş için girdi gerekti -> odak yarışı ->
//    ENTER spam'i (chat'teki döngü bug'ı).
//
//  NEDEN APC FARKLI?
//    Special user APC (Win10 19H1+ çekirdek mekanizması; konuğumuz 1909 =
//    18363 destekliyor): hedef thread alertable olmasa da bekleme
//    STATUS_USER_APC ile bozulur, thread kullanıcı moduna dönerken
//    KiDeliverApc -> KiInitializeUserApc trap frame'i
//    ntdll!KiUserApcDispatcher'a çevirir, NormalRoutine(arg1,arg2,arg3)
//    kullanıcı modunda koşar, dönüşte NtContinue kesilen bağlamı geri
//    yükler. Girdi yok, odak yok, pencere yok.
//    (Kaynaklar: MS Learn "Types of APCs" & QueueUserAPC2; repnz APC serisi;
//     DEEPWork 03 §4 teslim zinciri diyagramı.)
//
//  DURUM/UYARI: Bu dosya DERLENİP KOŞULMAK İÇİN DEĞİL, CE-GUARD +
//  calluser + kernel keşfi modülleriyle birleştirilmek İÇİN yazılmıştır.
//  05 §4'teki açık RE maddesi (18363'te special-user-APC'yi kuyruğa
//  ekleme tarafının kesin kodlaması) çözülmeden stub'ın 1.g, 3.b
//  adımları canlı doğrulanmalıdır.
// ============================================================================
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cstdio>
#include <cstdint>
#include <cstring>
#include "guest_offsets_1909.hpp"   // DEEPWork ofset tablosu

// ============================================================================
// BÖLÜM 1 — HOST TARAFI (vmxgate CLI'ye bağlanacak yarı)
// ============================================================================

// vmxgate ApiTable'ı ile aynı yüzey (vg_dll.cpp'ten):
//   A.readPhys / A.writePhys / A.virt2phys / A.scanPhys / A.getInfo ...
// Burada yalnızca bu hattın ihtiyaç duyduğu akış yazılıdır.

struct ApcCallTarget {
    uint64_t kthreadVa;      // hedef KTHREAD (kernel VA) — doğrulanmış
    uint64_t shellcodeGva;   // code cave'daki shellcode (hedef sürecin USER VA'sı)
    uint64_t arg1, arg2, arg3; // NormalContext / SystemArgument1 / SystemArgument2
};

// ---------------------------------------------------------- 1a. hedef doğrulama
// Hedef thread KABUL kriterleri (hepsi RAM'den doğrulanır; 03 §2 ofsetleri):
//   KTHREAD.Process  == Test_64 EPROCESS VA   (+0x220)
//   KTHREAD.Teb      != 0                     (+0xF0)  (user thread)
//   KTHREAD.State    == 5 (Waiting)           (+0x184)
//   KTHREAD.WaitMode == 1 (UserMode bekleme) (+0x187)
// Ek kanıt: KernelStack içinde NtReadFile dönüş çerçevesi (calluser'ın
// KTRAP_FRAME imzası; +0x180/+0x188/+0x1A0/+0x1A8).
bool ValidateTargetThread(/* ApiTable& A, */ const ApcCallTarget& t)
{
    (void)t;
    // A.readVirt(SystemDtb, kthreadVa+off1909::Kthread::Process, ...) ==
    //   hedef EPROCESS VA;  ... (kod vmxgate akışıyla aynı; kısaltılmış)
    return true;
}

// ---------------------------------------------------------- 1b. shellcode üretimi
// Code cave: hedef modülün son PE bölümü bitiminden sayfa sonuna (sıfır dolgu).
// NormalRoutine imzası (APC): void fn(PVOID ctx, PVOID a2, PVOID a3) — RCX=ctx.
// MovePlayer(int yon) çağıran shellcode (x64):
//   48 B9 <yon8>        mov rcx, yon
//   48 83 EC 28         sub rsp, 0x28
//   E8 <rel32>          call MovePlayer            ; rip+5+rel32
//   48 83 C4 28         add rsp, 0x28
//   C3                  ret                        ; KiUserApcDispatcher
//                                                  ; NtContinue ile devam
// ÜRETİM NOTLARI:
//  - call rel32: rel32 = MovePlayer - (shellcodeVa + 12 + 5)
//  - Dönüşte DÜZ ret: special user APC, kesilen KULLANICI bağlamını
//    (orijinal RIP/RSP/registers) kullanıcı yığına saklamıştır; dispatcher
//    dönüşte NtContinue ile geri yükler → fgets bağlamı kaldığı yerden
//    devam eder (repnz: "original context pushed and restored").
//  - YASAK: CRT/lock/büyük kod — hedef thread herhangi bir komutta
//    bölünebilir (MS uyarısı: hedef bir kilit tutuyor olabilir).
struct Shellcode { uint8_t bytes[32]; uint32_t len; };

bool BuildMovePlayerShellcode(Shellcode& sc, uint64_t movePlayerVa,
                              uint64_t shellcodeVa, uint64_t arg1)
{
    uint8_t* b = sc.bytes; uint32_t n = 0;
    b[n++] = 0x48; b[n++] = 0xB9;                       // mov rcx, imm64
    memcpy(b + n, &arg1, 8); n += 8;                    //   yon (arg1 = NormalContext)
    b[n++] = 0x48; b[n++] = 0x83; b[n++] = 0xEC; b[n++] = 0x28;   // sub rsp,0x28
    uint32_t rel = (uint32_t)(int64_t)(movePlayerVa - (shellcodeVa + n + 5));
    b[n++] = 0xE8; memcpy(b + n, &rel, 4); n += 4;      // call rel32
    b[n++] = 0x48; b[n++] = 0x83; b[n++] = 0xC4; b[n++] = 0x28;   // add rsp,0x28
    b[n++] = 0xC3;                                      // ret
    sc.len = n;
    return n <= sizeof sc.bytes;
}

// ---------------------------------------------------------- 1c. KAPC şablonu
// Stub çekirdekte ExAllocatePoolWithTag ile ayıracağı bloğa bunu yazar.
// KernelRoutine/RundownRoutine = nt!ExFreePoolWithTag (stub ayırdığı için
// serbest bırakmak kanonik pattern; repnz: "typically ExFreePool").
// ApcMode=1 (UserMode); ApcStateIndex=0 (OriginalApcEnvironment); Inserted
// bağlarken 1 yapılır (KiInsertQueueApc'nin yaptığı).
// 05 §4 AÇIK UÇ: "special" işaretinin 18363 kuyruğa-ekleme tarafındaki
// kesin kodlaması (KernelRoutine karşılaştırması / ekstra bayrak) canlı
// disasm ile doğrulanmalı — KeInsertQueueApc içinde
// KiSchedulerApc-vari karşılaştırma desenini ara.
struct KapcTemplate {   // 0x58 bayt; off1909::Kapc ofsetleriyle hizalı yazılır
    uint8_t  type   = off1909::Kapc::TYPE_ApcObject;      // +0x00
    uint8_t  spare1 = 0;
    uint8_t  size   = off1909::Kapc::size;                // +0x02
    uint8_t  spare2[4] = {0};
    uint64_t thread;                                      // +0x08
    uint64_t listFlink, listBlink;                        // +0x10 (stub doldurur)
    uint64_t kernelRoutine;                               // +0x20
    uint64_t rundownRoutine;                              // +0x28
    uint64_t normalRoutine;                               // +0x30
    uint64_t normalContext;                               // +0x38
    uint64_t systemArgument1;                             // +0x40
    uint64_t systemArgument2;                             // +0x48
    uint8_t  apcStateIndex = 0;                           // +0x50
    uint8_t  apcMode = off1909::Kapc::MODE_UserMode;      // +0x51
    uint8_t  inserted = 0;                                // +0x52
};
static_assert(sizeof(KapcTemplate) >= off1909::Kapc::size, "boyut hizasi");

// ============================================================================
// BÖLÜM 2 — ÇEKİRDEK STUB GÖVDESİ (SSDT kancası arkasında koşar)
// ============================================================================
// Kurulum: CE-GUARD altyapısı — (a) az-çalışır bir syscall seç (ör.
// NtQuerySystemEnvironmentValue sınıfı), (b) SSDT girdisini stub'a yönlendir
// (sayfa yazma hakkı için PTE'yi geçici RW yap), (c) stub TEK ATAR:
// ilk çağrıda işini yapıp girdiyi orijinale geri yazar.
//
// STUB GÖVDESİ (sözde-C, gerçekte position-independent bayt dizisi olarak
// yazılacak; ntoskrnl export adresleri host tarafında çözülüp stub'a
// gömülür — kernel keşif zincirimiz export tablosunu verir):
//
//   // --- girişte: kendi thread'imiz başka bir sürecin kullanıcı modundan
//   //     geliyoruz (PASSIVE_LEVEL, PreviousMode=caller'ın). Güvenliyiz.
//   void ApcQueueStub(PKTRAP_ORIGINAL original_entry, ...)
//   {
//       static volatile LONG fired = 0;
//       if (InterlockedExchange(&fired, 1)) {         // TEK ATAR
//           goto passthrough;                          // (bir daha kuyruğa girme)
//       }
//
//       // 1) KAPC'yi çekirdek havuzundan ayır (NonPaged — DISPATCH_LEVEL'de
//       //    erişilebilir olmalı; repnz).
//       PKAPC k = ExAllocatePoolWithTag(NonPagedPoolNx, 0x58, 'pCaA');
//       if (!k) goto passthrough;
//
//       // 2) Şablonu kopyala: Thread=hedef KTHREAD, NormalRoutine=shellcode,
//       //    KernelRoutine=RundownRoutine=&ExFreePoolWithTag (KAPC'yi
//       //    KiDeliverApc teslimde serbest bırakır — kanonik).
//       RtlCopyMemory(k, &g_kapcTemplate, 0x58);
//
//       // 3) KAPC'yi hedefe KUYRUĞA SOK — çekirdek gerçek API ile:
//       //      * doğru kuyruk başına InsertTailList (ApcListHead[ApcMode])
//       //      * beklemedeki hedef thread'i KiSignalThreadForApc ile
//       //        STATUS_USER_APC ile bozar, ready yapar   <-- ENTER'SİZ UYANMA
//       //      * SpecialUserApcPending/UserApcPending bayrağını kurar
//       //      * KiExitDispatcher ile zamanlama yapar
//       //    Elle yapmaya ÇALIŞMAYACAĞIMIZ her şey burada.
//       //    (Special-user-APC seçimi için bkz. 05 §4 açık ucu — 18363'te
//       //    special kodlamanın kesin deseni disasm ile mühürlenmeli.)
//       BOOLEAN ok = KeInsertQueueApc(k, g_arg2, g_arg3, 0);
//       if (!ok) ExFreePoolWithTag(k, 'pCaA');   // hedef ölmüşse temizle
//
//       // 4) SSDT girdisini ORİJİNALİNE geri yaz (kancayı sök) + PTE'yi
//       //    geri sar. Artık sistemde iz yok (stub hariç).
//       RestoreSsdtEntry();
//
//   passthrough:
//       // 5) Orijinal syscall'a devam et (çağıran sürece hiçbir şey olmadı).
//       JumpToOriginal(original_entry);
//   }
//
// DÖNÜŞ SONRASI (çekirdek halleder — hiçbir şey yazmamıza gerek yok):
//   hedef thread: bekleme bozulur → KiSystemServiceExit →
//   KiInitiateUserApc → KiDeliverApc → KernelRoutine(ExFreePoolWithTag k) →
//   KiInitializeUserApc: KTRAP_FRAME -> ntdll!KiUserApcDispatcher,
//   kesilen kullanıcı bağlamı kullanıcı yığına saklanır → sysret →
//   KiUserApcDispatcher → NormalRoutine(arg1,arg2,arg3)
//     = bizim shellcode = MovePlayer(yon) → ret →
//   NtContinue(kesilen bağlam) → fgets kaldığı yerden devam (okuma
//   STATUS_USER_APC ile kesildi; oyun döngüsü sessizce yeniden okur —
//   "Geçersiz giriş" baskısı move_v3 ile zaten NOP'lanmış).
//
// DOĞRULAMA ZİNCİRİ (koşu sonrası, RAM'den):
//   1. KTHREAD.State == 5 (yeniden park) — hedef sağlam
//   2. ApcListHead[UserMode] boş + UserApcPendingAll==0 — APC tüketildi
//   3. g_px/g_py RAM'den değişmiş — MovePlayer gerçekte çağrıldı
//   4. conhost RAM taraması: "Geçersiz giriş" dizisi YOK (move_v3 yöntemi)
//   5. KAPC havuz izi: 'pCaA' bloğu yok (ExFreePool gerçekten temizledi)

int main()   // referans dosya; derleyip koşmak için BÖLÜM 1'ü vmxgate'a bağla
{
    printf("apc_queue_stub — DEEPWork 05 'Yol A' referans kitapçığı\n"
           "Bkz: DEEPWork/05_girissiz_tetik.md ve 03_ntoskrnl_yapilari.md\n");
    Shellcode sc{};
    BuildMovePlayerShellcode(sc, 0, 0, 2 /*SAGA*/);
    printf("shellcode ornek (%u bayt): ", sc.len);
    for (uint32_t i = 0; i < sc.len; i++) printf("%02X ", sc.bytes[i]);
    printf("\n");
    return 0;
}
