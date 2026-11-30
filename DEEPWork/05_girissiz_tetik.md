# 05 — Girdisiz Tetik Kitabı: ENTER-Spam'in Kesin Çözümü (APC Teslimi)

> **Problem (01 §3):** trap-frame hijack, thread'in syscall'dan
> **dönmesini** gerektiriyor; `fgets`'li konsol oyununda dönüş sadece
> konsol girdisi gelince olur → ENTER'e bağımlılık → odak yarışı →
> spam / VM kapanması. move_v2/v3 bunu *yönetilebilir* kıldı; bu dosya
> bağımlılığı **tamamen kaldıran** tasarımları içerir: tetik için
> **hiçbir girdi, hiçbir odak, hiçbir UI otomasyonu yok.**

---

## 1. Doğru primitif: APC (Asynchronous Procedure Call)

Windows, "bir thread'i beklemeden koparıp kullanıcı modunda bir fonksiyon
çalıştır" işi için **APC** mekanizmasına sahiptir. Teslim zinciri
(repnz APC serisi + MS Learn; özeti 03 §4):

```
KeInitializeApc(kapc, thread, env, KernelRoutine, RundownRoutine,
                NormalRoutine, ApcMode, ctx)
KeInsertQueueApc(kapc, arg2, arg3, boost)
   └─ KiInsertQueueApc  → ApcState.ApcListHead[ApcMode] kuyruğuna ekle
   └─ (bekleyen thread'e) KiSignalThreadForApc → bekleme STATUS_USER_APC ile bozulur
   └─ thread kullanıcı moduna dönerken KiSystemServiceExit →
      KiInitiateUserApc → KiDeliverApc → KiInitializeUserApc:
      KTRAP_FRAME'i ntdll!KiUserApcDispatcher'a çevirir; KAPC'yi çözer,
      NormalRoutine(arg1=NormalContext, arg2=SystemArgument1, arg3=SystemArgument2)
      kullanıcı modunda çağrılır → NtContinue ile kesilen bağlam geri yüklenir
```

**Kritik fark tablosu** (kaynak: MS "Types of APCs" + QueueUserAPC2
dokümanları + repnz):

| APC türü | hedef ne kadar meşgulse teslim | fgets (UserMode, non-alertable bek.) |
|---|---|---|
| normal **user APC** | sadece alertable user beklemesi | ❌ teslim olmaz (bu yüzden ENTER gerekiyordu) |
| normal **kernel APC** | IRQL düşüşü; user beklemesini bölüp **dönen syscall tekrar bekler** | ❌ thread'i kullanıcı moduna **döndürmez** |
| **SPECIAL user APC** (Win10 19H1+; konuğumuz 1909 = 18363 **destekliyor**) | **alertable olmasa da**: user kodu çalışıyorsa anında bölünür; syscall/non-alertable beklemede bekleme bozulur ve thread kullanıcı moduna **döner** | ✅ **tam istediğimiz** |

Önemli ince nokta (Microsoft'un kendi cümlesi): "Special user-mode APCs
always execute, even if the target thread is not in an alertable state."
Win32 sarmalayıcısı `QueueUserAPC2`/`NtQueueApcThreadEx2` Win11'de açıldı;
**çekirdek tarafındaki mekanizma (SpecialUserApcPending bayrağı + teslim
yolu) 19H1'den beri var** — yani 18363'te çekirdek üzerinden kullanılabilir.

## 2. Neden "dışarıdan bellek yazarak" sırf KAPC yazmak yetmez — ve ne yetiyor

Kuyruğa bağlanma + `SpecialUserApcPending` bayrağı yazmak dışarıdan
kolay (tüm ofsetler 03 §4'te). Ama `KeInsertQueueApc`'nin canlı
sürümü ayrıca **thread'i hazır duruma getirir** (KiSignalThreadForApc:
dispatcher bekleme listelerinden söker, uygun CPU'nun ready kuyruğuna
koyar). Bunu elle taklit etmek = KTHREAD.State + WaitBlock linkleri +
KPRCB ready listesi cerrahisi: **yapılabilir ama en kırılgan yol**.

**Sağlam tercih sıralaması (bu deponun kanıtlanmış parçalarıyla):**

- **Yol A (önerilen): SSDT-stub kernel proxy.** CE-GUARD altyapısını
  (SSDT keşfi + stub yazma + geri sarma) yeniden kullan: nadiren çağrılan
  bir syscall'ın girdisini stub'umuza çevir; stub **çalışan bir thread'in
  syscall bağlamında** (PASSIVE_LEVEL) `ExAllocatePoolWithTag` ile KAPC
  ayırır, `KeInitializeApc`+`KeInsertQueueApc`'yi **gerçek çekirdek
  API'leriyle** çağırır (bayrak sinyalleme/readying işini çekirdek doğru
  yapar!), sonra SSDT'yi geri sarar. Hedef thread = oyun thread'i;
  `NormalRoutine` = code-cave'daki `MovePlayer` shellcode'u.
  **ENTER yok, odak yok, elle scheduler cerrahisi yok.**
- **Yol B: proxy thread hijack.** Aktif herhangi bir thread (ör. svchost)
  trap-frame hijack edilir; **kullanıcı modunda** çalışan shellcode
  `ntdll!NtQueueApcThread(Ex)` çağırır (açık thread handle'ı da shellcode
  `NtOpenThread` ile açar). Special user APC istiyorsak Ex2 yoksa Win10
  sistemlerde SSN doğrudan SSDT'den çözülüp `syscall` stub'ı ile
  çağrılabilir (SSN keşfi zaten depoda). KAPC'yi çekirdek ayırır →
  sinyalleme doğru olur. (DRAKVUF'un `inject_function_call`'ının
  VMware uyarlaması da bu fikirdir: 02 §2.)
- **Yol C: elle scheduler cerrahisi.** KAPC'yi kendimiz yazarız
  (kernel code-cave / havuz boşluğu), kuyruğa bağlarız,
  `SpecialUserApcPending=1` yaparız ve thread'i elle hazır ederiz
  (State=5→Ready, WaitBlock'ları dispatcher listesinden sökeriz,
  KPRCB ready kuyruğuna ekleriz). En çok RE isteyen, en kırılgan yol —
  ama hiç syscall fırsatı beklemeyen ortamlar için öğrenilmesi şart.
- **Yol D: conhost girdi-kuyruğu enjeksiyonu.** ENTER'in kendisini
  (UI yerine) **conhost.exe'in girdi ring-buffer'ına** bellek-yazma ile
  yerleştirmek (INPUT_RECORD + kuyruk imleçleri + InputBuffer.Event'in
  SignalState'ini 1 yapıp bekleme listesindeki thread'leri hazır etmek).
  Odak katmanını tamamen atlar; ama conhost iç yapıları (1909'da
  CONSOLE_INFORMATION) imza taraması gerektirir. Oyunu bozmamak için
  ENTER yerine oyunun beklediği geçerli komutu da yazabiliriz.
- **Yol E (hâlâ girdi ama odaksız): debugStub.** 04 §5 — GDB hattı
  üzerinden vCPU register yazımı: VMware'in kendi durdur/yaz/devam
  aracı; trap-frame taraması bile gereksiz.

## 3. Yol A'nın somut tarifi (tasarım + parametreler)

1. **Hedef seçimi:** oyun thread'i — doğrulama: `KTHREAD.Process` ==
   Test_64 EPROCESS VA, `Teb != 0`, `State==5 (Waiting)`,
   `WaitMode==1 (UserMode)` (03 §2). Fazladan doğrulama: `WaitReason`
   (6=UserRequest) + KernelStack'te NtReadFile kareleri.
2. **Shellcode (code-cave, mevcut calluser üretimi):**
   `mov rcx, yon; sub rsp,0x28; call MovePlayer; add rsp,0x28; ret`.
   APC çağrı kuralı: NormalRoutine(PVOID ctx/PVOID, PVOID, PVOID) — rcx
   yön parametresini taşır (APC wrapper'a gerek yok; shellcode tek parametreli).
   **Shellcode düz `ret` ile biter** — `KiUserApcDispatcher` dönüşte
   kesilen bağlamı `NtContinue` ile geri yükler; orijinal fgets bağlamı
   APC tarafından kullanıcı yığına saklanmıştır (repnz: "APC runs on the
   same user-mode stack; original context pushed and restored").
3. **KAPC içerik şablonu** (03 §4 ofsetleriyle):
   `Type=0x12`, `Size=0x58`, `Thread=KTHREAD VA`,
   `KernelRoutine`/`RundownRoutine` = **nt!ExFreePoolWithTag** adresi
   (KAPC'yi stub ayırdığı için `KernelRoutine`'te serbest bırakmak
   kanonik pattern — repnz: "typically ExFreePool"),
   `NormalRoutine`=shellcode VA, `NormalContext`=arg1, `SystemArgument1/2`
   = arg2/arg3, `ApcStateIndex=0`, `ApcMode=1 (UserMode)`.
4. **SSDT-stub gövdesi** (`tools/apc_queue_stub.cpp`): kendi çağrısında
   `ExAllocatePoolWithTag(NonPagedPoolNx, 0x58, 'pCaA')` → KAPC şablonunu
   doldur → `KeInitializeApc` (parametre sırası yukarıda) →
   `KeInsertQueueApc(kapc, arg2, arg3, 0)` → SSDT girdisini orijinale
   geri yaz → orijinal syscall'a devam. Hook süresi: milisaniyeler.
5. **Güvenlik:** hook edilecek syscall az-çalışır bir tane seçilmeli
   (ör. `NtQuerySystemEnvironmentValue` sınıfı; sistem 1-2 saniyede
   birilerinde tetikler) ve stub **tek-atar** olmalı (atomic bayrakla
   kendini pasifleştirir) — yoksa her çağrıda APC kuyruğa girer.
6. **Doğrulama zinciri (bizim disiplin):** RAM'den `g_px/g_py` oku →
   APC kuyruğunun boşaldığını gör (`ApcListHead[1]` boş +
   `SpecialUserApcPending==0`) → oyun thread'i yeniden `State==5`'e
   dönmüş, **"Geçersiz giriş" yazısı hiç üretilmemiş** (conhost RAM
   taraması — move_v3'ün kanıt yöntemi, eşleşme 0 beklenir; special
   APC okuma syscall'ını STATUS_USER_APC ile keser, fgets NULL döner,
   oyun döngüsü (NOP'lanmış baskıyla) sessizce yeniden okumaya geçer).
7. **Riskler (dürüstçe):** (a) special user APC, kullanıcı kodu
   **herhangi bir komutta** bölünebilir → shellcode yalnız
   bağımsız kod içermeli (CRT/kilit kullanan çağrı YASAK — MS dokümanı
   uyarısı: "target thread may already own the lock"); (b) KAPC
   NonPagedPool'da olmalı; (c) stub, APC kuyruğa girerken hedef thread
   zaten ölüyorsa `KeInsertQueueApc` FALSE döner → stub temizler.

## 4. Bilinmeyen/açık uçlar (RE madde listesi — dürüst durum)

- **18363'te special-user-APC işaretinin KAPC tarafındaki birebir
  kodlaması** (bayrak/KernelRoutine kombinasyonu) kaynaklarımca
  kesin kapatılamadı: teslim tarafı (`SpecialUserApcPending` bit 0,
  `KiSystemServiceExit` kontrolü — repnz) ve "alertable olmasa da
  teslim" davranışı (MS "Types of APCs") **doğrulanmış**; kuyruğa
  ekleme tarafının hangi parametrelerle "special" seçildiği ise
  konuğun ntoskrnl'inde **tek disasm ile** çözülmeli: `KeInsertQueueApc`
  içinde `KernelRoutine == &KiSchedulerApc`-vari karşılaştırma /
  `ApcMode+flag` deseni aranacak. Bu 15 dakikalık bir canlı RE
  adımıdır (kernel keşif zincirimizle yapılabilir); Yol A'nın 4.
  adımı bu desen bulunmadan **normal user APC** olarak kurulursa
  ENTER'e döner — dikkat.
- Elle scheduler cerrahisi (Yol C) için `KTHREAD.WaitBlock[]`
  ofsetleri (1909: +0xb0 civarı blok dizisi) ve KPRCB ready-list
  düzeni ayrıca doğrulanmalı.
- `KiUserApcDispatcher`'ın special varyantı kesilen **tam CONTEXT'i**
  (sadece trap-frame değil, kullanıcı RSP dahil) saklar mı? —
  disasm `NtContinue` çağrısıyla doğrulanmalı (kaynaklarda
  "special user APC saves the full context" deniyor; ekran kanıtımız
  RAM'den g_px/g_py zaten bize yeter).

## 5. Neden bu, "döngü bug'ının" gerçek kök çözümü

move_v2/v3 tetiği **girdi olayına** bağladı: girdi → thread uyanır →
bizim yamalı frame'imiz/ya da oyunun kendi döngüsü koşar. Girdi olayı
odak katmanına yaşar (VMware diyaloğu, masaüstü, başka pencere) →
her odak değişimi yarış üretir → betik tekrar dener → gözlenen
"spam + kapanma + döngü". APC teslimi tetiği **çekirdek zamanlamasına**
bağlar: girdi yok, odak yok, pencere yok. Aynı hattın genel adı:
**"girdisiz uyandırma" (input-free wakeup)**. Bu kitaptaki Yol A
deponun mevcut parçaları (SSDT stub + code cave + kernel export keşfi)
ile birleştirildiğinde, chat'teki x1 maddesi teknik olarak kapanır.

Kaynaklar: MS Learn — `QueueUserAPC2`, `Types of APCs`; repnz —
"APC Series: User APC API", "User APC Internals" (KAPC/KTRAP_FRAME
teslim zinciri); ntdoc — `NtQueueApcThreadEx2` (flag anlamları);
repnz/apc-research — `SpecialUserApcExample` ("delivered even if not
in an alertable state"); ZYS-Create1024/APC-Injector (KeInitializeApc
kullanım örneği); deponun `CE_GUARD.md` (SSDT stub altyapısı) ve
`calluser.cpp` (code cave + trap-frame).
