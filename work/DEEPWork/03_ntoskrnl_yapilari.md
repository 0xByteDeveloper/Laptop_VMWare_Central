# 03 — ntoskrnl Yapıları: EPROCESS / KTHREAD / KAPC / KTRAP_FRAME / TEB / PEB

> Konuk **Windows 10 1909 (build 18363, x64)** için doğrulanmış ofset
> tabloları ve bellek-yazma (VMI) tarafında bunların nasıl kullanıldığı.
> Ofsetler [Vergilius Project](https://www.vergiliusproject.com/)
> 1909 x64 yapı sayfalarından alınmış ve deponun **canlı ampirik
> kalibrasyon sonuçlarıyla çapraz doğrulanmıştır**:
> kalibrasyonun kazanan seti (links=0x2F0, name=0x450) Vergilius'un
> `UniqueProcessId=0x2e8, ActiveProcessLinks=0x2f0, ImageFileName=0x450`
> değerleriyle **birebir** örtüşüyor. Bu, "ampirik keşif" hattımızın
> doğruluğunun bağımsız kanıtıdır; aynı zamanda her yeni derlemede
> kalibrasyonu ilk deneyecek ofset setini verir.

---

## 1. _EPROCESS (Win10 1909 x64, sizeof = 0x880)

| Alan | Ofset | Not |
|---|---|---|
| `Pcb` (_KPROCESS) | +0x000 | baştan gömülü; `DirectoryTableBase` **+0x28** |
| `UniqueProcessId` (HANDLE) | **+0x2e8** | PID çapası (0-64K tamsayı) |
| `ActiveProcessLinks` (LIST_ENTRY) | **+0x2f0** | PsActiveProcessHead zinciri |
| `Token` (_EX_FAST_REF) | +0x360 | düşük 4 bit refcount |
| `InheritedFromUniqueProcessId` | +0x3e8 | üst PID |
| `Peb` (PEB*) | **+0x3f8** | **user-mode VA** — sayfa tablosu çevirisi gerekir |
| `ObjectTable` (_HANDLE_TABLE*) | **+0x418** | §6 |
| `ImageFileName` (char[15]) | **+0x450** | bizim "zai-bridge" yazma hedefimiz |
| `ThreadListHead` | +0x488 | ETHREAD'lere KAPC hedefi ararken |
| `VadRoot` | +0x658 | §7 |

**Tarama pratiği (depoda kanıtlanmış):** `"Proc"` pool etiketi (EPROCESS
havuz bloğu başında `POOL_HEADER` içinde) fiziksel RAM'de taranır; her
aday blokta `UniqueProcessId`/`ImageFileName`/`ActiveProcessLinks`
ofsetleri **aday+oylama+doğrulama** ile keşfedilir (PID küçük tamsayı,
link çifti çekirdek işaretçisi, PID=4 bloğunda isim "System"). 1909'da
beklenen set: `0x2e8 / 0x2f0 / 0x450`. Farklı set çıkarsa (ör. başka
derlemede +0x354/+0x4BC görmüştük) yapı başka sürümdür — kalibrasyon
zaten bunu otomatik çözer.

**Ağaç yürüyüşü:** `PsActiveProcessHead` (ntoskrnl .data'da, self-ref
PML4 + fiziksel PE taramasıyla ntoskrnl base + export bulunur) →
`ActiveProcessLinks` çift yönlü; yürümenin fiziksel karşılığı: VA→GPA
çevirisi DTB=**0x1AA000** (System DTB, ps çıktımızdan) üzerinden yapılır.
Link listesinde olmayan (gizli) süreçler **yalnız pool taramasıyla**
bulunur — psscan/pslist farkının sebebi budur.

## 2. _KTHREAD (Win10 1909 x64, sizeof = 0x600)

| Alan | Ofset | Not |
|---|---|---|
| `StackLimit` | +0x30 | çekirdek yığını |
| `StackBase` | +0x38 | |
| `KernelStack` | +0x58 | parked thread'in çekirdek yığın tepesi |
| **`TrapFrame`** (KTRAP_FRAME*) | **+0x90** | calluser'ın kilit alanı |
| **`ApcState`** (_KAPC_STATE) | **+0x98** | §4 — APC kuyrukları burada |
| `WaitStatus` | +0xc8 | |
| `Teb` (TEB*) | **+0xf0** | user VA; 0 = sistem thread'i |
| `MiscFlags.ApcQueueable` (bit) | +0x74 içinde | exit sırasında temizlenir |
| `State` (UCHAR) | **+0x184** | 5=Waiting, 1=Ready, 2=Running... |
| `WaitIrql` / `WaitMode` | +0x186 / **+0x187** | 1=UserMode beklemesi |
| `Process` (_KPROCESS*) | **+0x220** | sahibin EPROCESS VA'sı |
| `WaitReason` | +0x283 | 6=UserRequest vb. |
| `ThreadListEntry` | +0x2f8 | EPROCESS.ThreadListHead zinciri |

ETHREAD = KTHREAD + uzantı (Cid.UniqueThread, StartAddress,
Win32StartAddress ETHREAD tarafında; depodaki `vg_threads` bunları alan
oylamasıyla çözer). **APC hedefi seçerken** doğrulama seti: `Process` VA
hedef EPROCESS'e eşit + `Teb != 0` + `State==5` + `WaitMode==1`.

## 3. _KTRAP_FRAME (syscall giriş/çıkış çerçevesi)

calluser'ın imzayla taradığı düzen (x64, syscall girişi):

```
...  (Rbx Rdi Rsi Xmm5..15 ...)
+0x168  R10  (syscall öncesi RCX'nin kopyası)
+0x170  R11  (RFLAGS kopyası — syscall semantiği)
+0x178  AuxKernelStack / kod
+0x180  RIP  = kullanıcı dönüş adresi (ntdll stub'ında, syscall+2)
+0x188  SegCs  (alt 16 bit = 0x33 → ring-3)
+0x18A  CodingChoice
+0x18E  SegFs
+0x190  ...
+0x198  EFlags
+0x1A0  RSP  = kullanıcı RSP
+0x1A8  SegSs (alt 16 bit = 0x2B)
```

İmza taramamız tam bu kalıp: `[RIP][CS=0x33][EFlags][RSP][SS=0x2B]`
ve RIP−2'de `0F 05` (syscall) — yani "syscall'a inmiş, dönüşü bekleyen"
bir kullanıcı thread'inin dönüş çerçevesi. RIP/RSP slotlarını shellcode'a
yönlendirmek (mevcut calluser) = thread syscall'dan dönerken kodumuzu
çalıştırır. **Ampirik doğrulaması:** `--checkslot` ile yamanın tüketilip
tüketilmediği çerçeveden okunur (chat'te kanıtlandı).

Bu çerçeve, aynı zamanda **KAPC teslim yolu**nun kesişim noktasıdır
(`KiSystemServiceExit` → `KiInitiateUserApc` → `KiInitializeUserApc`
çerçeveyi **ntdll!KiUserApcDispatcher**'a çevirir) — bkz. 05.

## 4. _KAPC_STATE ve _KAPC (APC düzlemi)

**_KAPC_STATE** (KTHREAD+0x98, sizeof 0x2b):

| Alan | Ofset (KAPC_STATE içi) | KTHREAD içi |
|---|---|---|
| `ApcListHead[0]` (KernelMode kuyruğu) | +0x00 | +0x98 |
| `ApcListHead[1]` (UserMode kuyruğu) | +0x10 | +0xa8 |
| `Process` | +0x20 | +0xb8 |
| `InProgressFlags` (KernelApcInProgress b0, SpecialApcInProgress b1) | +0x28 | +0xc0 |
| `KernelApcPending` | +0x29 | +0xc1 |
| **`UserApcPendingAll`** (b0=`SpecialUserApcPending`, b1=`UserApcPending`) | **+0x2a** | **+0xc2** |

**_KAPC** (sizeof 0x58):

| Alan | Ofset |
|---|---|
| `Type` = **0x12** (ApcObject) | +0x00 |
| `Size` = 0x58 | +0x02 |
| `Thread` (KTHREAD*) | +0x08 |
| `ApcListEntry` | +0x10 |
| `KernelRoutine` | +0x20 |
| `RundownRoutine` | +0x28 |
| **`NormalRoutine`** (user hedef) | +0x30 |
| `NormalContext` (arg1) | +0x38 |
| `SystemArgument1` (arg2) | +0x40 |
| `SystemArgument2` (arg3) | +0x48 |
| `ApcStateIndex` (0=OriginalApcEnvironment) | +0x50 |
| **`ApcMode`** (1=UserMode) | +0x51 |
| `Inserted` | +0x52 |

Teslim zinciri (repnz APC serisinden özetlenmiş; kaynaklar: 05 §1):
`KeInsertQueueApc` → `KiInsertQueueApc` (kuyruk kuyruğuna `InsertTailList`)
→ bekleme-uyarıma `KiSignalThreadForApc` → dönüşte `KiSystemServiceExit`
→ `UserApcPending`/`SpecialUserApcPending` kontrolü → `KiInitiateUserApc`
→ `KiDeliverApc` (KAPC'yi pop, `KernelRoutine` çağır)
→ `KiInitializeUserApc` (trap frame'i **KiUserApcDispatcher**'a çevirir,
kesilen kullanıcı bağlamını kullanıcı yığına saklar)
→ sysret → `KiUserApcDispatcher` → `NormalRoutine(arg1,arg2,arg3)`
→ `NtContinue` ile kesilen bağlam geri yüklenir.

## 5. Kullanıcı tarafı: PEB / TEB / KUSER_SHARED_DATA

**_TEB** (her user thread; KTHREAD.Teb user VA; `gs:[0x30]` self):
`+0x00` NT_TIB self, **`+0x08` ProcessEnvironmentBlock**, `+0x30` StackBase,
`+0x38` StackLimit, `+0x48` TLS dizisi, `+0xE0`/`+0xF8` (GDI/TEB uyumlu),
Win32ClientInfo (+0x800)... Depo pratiği: PEB'i pagefile'a düşmüş süreçten
öbür süreç üzerinden okuma hilesi zaten kanıtlanmış (README §modül listesi).

**_PEB** (x64):
`+0x02 BeingDebugged`, `+0x10 ImageBaseAddress`,
**`+0x18 Ldr`** (_PEB_LDR_DATA*), **`+0x20 ProcessParameters`** (RTL_USER_PROCESS_PARAMETERS*),
`+0x28 SubSystemData`, `+0x88 OSMajorVersion`... `Ldr.InLoadOrderModuleList`
(+0x10) → `_LDR_DATA_TABLE_ENTRY`: `+0x30 DllBase`, `+0x38 EntryPoint`,
`+0x48 FullDllName`, `+0x58 BaseDllName` (UNICODE_STRING: Length/MaxLen/Buffer).
calluser'ın `--dll/--func` çözümü bu zinciri yürütür; **Test_64.exe'nin
MovePlayer export'u** böyle çözüldü.

**KUSER_SHARED_DATA @ 0x7FFE0000** (her user process'te aynı fiziksel
sayfa; host 0x7FFE0000+0x8000):
`+0x00 TickCount`(+`0x0FA00000` multiplier imzası), **`+0x14 SystemTime`**
(FILETIME), `+0x2c TimeZoneBias`, `+0x2c8 InterruptTime`, `+0x308 Cookie`,
`+0x300` civarı SystemRoot... Chat'te canlılık kanıtı bu sayfadan
yapıldı (SystemTime'ın okuma anına denk gelmesi + TR sapması −180 dk).

## 6. Handle tablosu (EPROCESS.ObjectTable → _HANDLE_TABLE)

Model (v1.5'te kalibre çözücümüzle zaten çalışıyor; teori kaynağı:
ntamonsec "Journey into Object Manager executive handles" + volatility3):
`TableCode` düşük 2 bit = seviye (0/1/2 katmanlı), üst bitler = tablo
tabanı. Win8+ girdi kodlaması **sıkıştırılmış/obfuscated** olduğundan
depodaki çözücü kodlamayı **canlı EPROCESS çapasından öğrenir** (bilinen
bir EPROCESS VA'sının hangi girdide kodlandığı ölçülür), sonra
`OBJECT_HEADER.TypeIndex` çözümünde `ObHeaderCookie` ile XOR'lanan tip
indeksi (`nt!ObHeaderCookie` globali — kernel keşif zincirimizde zaten
bulunabilir) kullanılır: `tip = TypeIndex ^ ObHeaderCookie ^ (obj_adres>>8)`
(MSB baskısı derlemeye göre değişebilir — kalibrasyon bunu da kapsar).

## 7. VAD ve bellek haritası

`VPROCESS.VadRoot` (+0x658, _MM_AVL_TABLE): adres-uzayı bölgeleri.
Bizim `vads`/`free` komutları sayfa tablosu yürüyüşüyle commit/standby/
free haritasını çıkarır; VAD yürüyüşü bunu adla/tiple zenginleştirir
(özellikle RWX/code-cave adayları için). **Code-cave seçimi** (calluser):
modülün son PE bölümü bitiminden itibaren sayfa sonuna kadar sıfır-dolgu
alanı — VAD'de aynı bölge commit+RWX görünür.

## 8. SSDT ve syscall izleme

`nt!KeServiceDescriptorTable` (export) → `ServiceTable` SSN→VA haritası.
CE-GUARD kanca modeli: girdiyi stub'a yönlendir. **"Tüm kernel çağrılarını
görebilir miyiz"** sorusunun bellek-yazma yanıtı: SSDT girdilerini
sayfa-içi kancayla kendi stub'ımıza çevirir, stub'ımız orijinali
çağırıp host'a telemetri yazar (DRAKVUF'un int3/EPT modelinin
Workstation uyarlaması — detay 06 §4). `gs:[0x188]` = KAPC_STATE değil,
GS tabanından KPCR çözümü: `KPCR.Prcb.CurrentThread` (gs:0x188)
çağıran thread'i verir (CE-GUARD filtresi bunu kullanıyor).

## 9. Kalibrasyon metodolojisi (sürüm-bağımsızlık)

Sabit ofset güvenme: chat'te iki aynı aile VM'de farklı setler
(0x354/0x4BC'ye karşı 0x2e8/0x2f0/0x450) çıktı. Doğru yaklaşım (depoda
kurulu, bu dosyayla mühürlendi):

1. **Önce bilinen seti dene** (1909: yukarıdaki tablo — Vergilius'tan),
2. uymazsa **aday ofset taraması**: PID=4 bloğu, isim alanı ASCII,
   link çiftleri çekirdek VA aralığında, çapraz-self-doğrulama,
3. kazan seti o VM boot'unun kalibasyonu olur; her yeni boot'ta yeniden
   doğrula (derleme/patch değişebilir),
4. yapı ofsetleri gibi **yapı boyutları** da oylamaya girsin (0x880/0x600).

Kaynaklar: Vergilius 1909 `_EPROCESS/_KTHREAD/_KAPC` sayfaları;
repnz APC serisi (KAPC/KAPC_STATE teslim zinciri); MS Learn
`Types of APCs`, `QueueUserAPC2`; DRAKVUF `libinjector`; deponun
`evidence/kernel_kesif_zinciri_29112026.txt` ve `vg_*` kaynakları.
