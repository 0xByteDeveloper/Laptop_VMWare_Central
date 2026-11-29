# Host (Ana PC) Üzerinden VMware Sanal Makinesine "Ajansız" Erişim — Teknik Araştırma Raporu

**Tarih:** 29 Kasım 2026
**Konu:** Windows 10 ana makineden (host), VMware Workstation 15.5 üzerinde çalışan Windows 10 sanal makinesinin (guest) süreç listesi, handle bilgileri ve belleğine — konuğa hiçbir araç/sürücü kurmadan, host tarafında da çekirdek sürücüsü (kernel driver) kullanmadan — erişilebildiği iddiasının doğrulanması
**Yöntem:** İnternet kaynakları, GitHub (API + kaynak kod analizi), akademik yayınlar ve teknik bilgi birikiminin sentezi
**Kapsam notu:** VMware Workstation 15.5.0 (build 14665864, 19 Eylül 2019) esas alınmış; bulgular 16.x/17.x sürümleri için de büyük ölçüde geçerlidir.

---

## Yönetici Özeti (TL;DR)

**İddia büyük ölçüde DOĞRU.** Bu bir söylenti değil, iyi belgelenmiş ve açık kaynak kodla kanıtlanmış bir mimari gerçektir:

> VMware Workstation Type-2 (hosted) bir hipervizördür. Çalışan her sanal makinenin **tüm fiziksel RAM'i, host tarafında `vmware-vmx.exe` adlı sıradan bir kullanıcı sürecinin (usermode process) adres alanında** tutulur. Bu süreç açılabildiği anda (OpenProcess), konuğun tüm belleği standart Windows API'leriyle (`ReadProcessMemory` / `WriteProcessMemory`) okunup yazılabilir.

Bu tekniğin en bilinen açık kaynak implementasyonu, tanınmış adli bilişim (forensics) kütüphanesi **LeechCore**'un `device_vmware.c` dosyasıdır. Bu kütüphane, **"VMware Workstation 15.5 ve üzeri, okuma YAZMA modunda, vmware-vmx sürecinin PID'ini vererek canlı konuk belleğine erişim"** şeklinde resmi olarak belgelenmiştir. Üst katmanda **MemProcFS** ve **Volatility 3** ile konuğun süreç listesi (`windows.pslist`), açık handle'ları (`windows.handles`) ve çekirdek yapıları çözümlenir.

Ancak anlatıda **üç önemli nokta yanlış/eksik aktarılmış**:

1. **"Ring 0 / Ring 1" terminolojisi hatalı.** Doğrusu: *host'ta ring 3 (usermode) çalışan araç, konuğun ring-0 (kernel) verisine erişim kazanır.* Windows ring 1 ve 2'yi hiç kullanmaz; ring 1/2 kavramı modern x86 Windows'ta karşılıksızdır. Hipervizör katmanı ise halk dilinde "ring -1" olarak anılır.
2. **"Hypervisor katmanından görüntülüyor" ifadesi teknik olarak yanlış yönlendirmedir.** Erişim hipervizör katmanından (VMCS/EPT) geçmez; erişim **VMX sürecinin kullanıcı belleğindeki, .vmem dosyasıyla desteklenmiş (backed) düz bir fiziksel bellek eşlemesine** yapılır. Hipervizörün kendisi bu zincirin dışındadır.
3. **"Thread açma" ve "kernel işlemler" abartıya açık.** Bellek okuma/yazma doğrudan mümkündür; ancak konuk içinde kod çalıştırmak/thread yaratmak için `CreateRemoteThread` benzeri hazır bir yol yoktur — konuk çekirdek yapılarını elle yamalamak (patch) gerekir; bu ileri seviye ve kırılgan bir iştir.

**Bağlam:** Bu teknik, oyun hilesi (anti-cheat atlatma), adli bilişim (agentless memory forensics) ve kötücül yazılım analizi dünyalarında iyi bilinir. Akademik boyutu da vardır: Şubat 2025'te yayımlanan **"VIC: Evasive Video Game Cheating via Virtual Machine Introspection"** (arXiv:2502.12322) makalesi, hipervizör/VM tabanlı introspection ile yazılan hilelerin 5 popüler anti-cheat sistemi tarafından **tespit edilemediğini** göstermiştir. Anti-cheat endüstrisinin cevabı ise teknik tespit değil, **sanal makineleri topluca engellemek** olmuştur (Riot Vanguard resmi olarak VM'lerde çalışmaz; EAC/BattlEye oyun bazında VM'leri engeller).

**En kritik mimari gerçek:** Bu bir güvenlik açığı (CVE) değildir; VMware'in bilinen tasarımıdır. **Sanal makine, host'un kullanıcısına ve yöneticisine karşı bir güven sınırı değildir.** VM'in belleği zaten host'ta o kullanıcının sahip olduğu bir süreçtir.

---

## 1. İddiaların Madde Madde Doğrulaması

| # | İddia | Sonuç | Açıklama |
|---|-------|-------|----------|
| 1 | Host'taki Windows 10'dan, VM içindeki süreç listesi alınabilir | **DOĞRU** | Konuk fiziksel belleği okunarak `EPROCESS` zinciri çözümlenir. MemProcFS ve Volatility 3 bunu standart özellik olarak yapar (`windows.pslist`). |
| 2 | Süreçlerin handle'ları alınabilir | **DOĞRU (çözümleme yoluyla)** | Konuğun `EPROCESS->ObjectTable` (HANDLE_TABLE) yapısı bellekten çözümlenir (Volatility `windows.handles` eklentisi). Dikkat: konuğun HANDLE değerleri host'ta *kullanılamaz*; sadece *okunup yorumlanabilir*. |
| 3 | Kernel (çekirdek) süreçlerinin/alanlarının bilgisine erişilebilir | **DOĞRU** | Fiziksel bellek erişimi = konuk çekirdeği dahil her şeyin okunması. KASLR'lı çekirdeğin bulunması (PT scan / DTB taraması) standart tekniktir. |
| 4 | Konuğa hiçbir araç/program kurulmaz | **DOĞRU** | Gerek yoktur; konuk belleği zaten host sürecindedir. Konuk tamamen "temiz" kalır — tekniğin bütün amacı budur. |
| 5 | Host tarafında sürücü (driver) kurulmasına gerek yoktur | **DOĞRU** | Zincirin tamamı usermode API'lerdir: `EnumProcesses`, `OpenProcess`, `VirtualQueryEx`, `GetMappedFileNameW`, `ReadProcessMemory`, `WriteProcessMemory`. Kendi çekirdek sürücünüzü yüklemezsiniz. |
| 6 | Bellek okuma + yazma yapılabilir | **DOĞRU** | LeechCore VMware aygıtı açıkça "read/write mode" destekler (`ProcessVMWrite` + `WriteProcessMemory`). |
| 7 | Konuk içinde thread açılabilir / kod çalıştırılabilir | **KISMEN** | Doğrudan API yok. Konuk belleğine kod yazıp mevcut bir thread'in yürütme akışını (RIP/KCONTEXT), user APC kuyruğunu veya bir fonksiyon işaretçisini yamalayarak tetikleme *mümkündür*; ancak bu "hazır paket" değil, sürüme bağımlı ileri seviye iştir. |
| 8 | "Usermode teknik ile ring 0/ring 1 işlevi" | **KISMEN (terminoloji hatalı)** | Doğru öz: *host ring-3 aracı → konuk ring-0 verisine erişir.* Windows ring 1/2 kullanmaz. Kod çalıştırma olmadığı için "ring-0 *yürütme*" elde edilmez. Detay: Bölüm 6. |
| 9 | "Windows'un Hypervisor katmanından görüntüleme" | **GEVŞEK/YANLIŞ İFADE** | Okuma hipervizör katmanından değil, VMX sürecinin bellek eşlemesinden yapılır. Gerçek "hipervizör arayüzü" kullanan resmi yol VMware'in GDB stub'ıdır (Bölüm 7). |
| 10 | "Cheat Engine'e kendi tool'unu injectliyor" | **MAKUL / TOPLULUK PRATİĞİ** | Cheat Engine'in yerleşik "VMware konuk okuma" özelliği yoktur. Ancak CE açık kaynak, Lua/DLL ile genişletilebilir bir host aracıdır; VMX belleğini okuyan bir DLL'in CE içine enjekte edilmesi veya CE benzeri arayüzlü harici araçlar kullanılması toplulukta bilinen yaklaşımdır (bkz. UnknownCheats tartışması). |
| 11 | Sadece C/C++ ile yapılabilir | **DOĞRU DEĞİL (sadece C/C++ değil)** | Teknik dil bağımsızdır: LeechCore C, Python/C# API'leri de sunar; MemProcFS'in resmi Python/Rust/Java/Go API'leri vardır. Konuğun yapı çözümlemesi (EPROCESS vb.) Windows sürümüne göre ofset bilgisi ister — asıl zorluk budur, dil değil. |
| 12 | "Hiçbir program kurmadan VMware'i kontrol eder" | **AŞIRI GENELLEME** | Bellek R/W = konuğun *durumunu* değiştirebilirsiniz (oyun değeri, token, yapılar). "Kontrol" (komut çalıştırma, sürücü yükleme vb. idari işlemler) için ek iş gerekir. Resmi idari yol (vmrun) ise VMware Tools ister (Bölüm 7.3). |

---

## 2. Neden Mümkün: VMware'in "Hosted" (Type-2) Mimarisi

### 2.1 Süreç mimarisi

VMware Workstation çalışırken host'ta tipik şu yapı oluşur:

- **`vmware.exe`** — kullanıcı arayüzü süreci.
- **`vmware-vmx.exe`** — her çalışan VM için bir adet: sanal makinenin "beyni". VMM'in (Virtual Machine Monitor) kullanıcı modu yarısı, sanal cihazların emülasyonu ve **konuğun RAM'inin sahibi**.
- **Çekirdek sürücüleri** (`vmmon` monitör sürücüsü, `vmci`, `vmnet` ağ sürücüleri) — VMware kurulumuyla gelir; saldırgan aracının bunlardan birini kurmasına/kullanmasına gerek yoktur.

Bu tasarım, VMware'in 1999'daki özgün "Hosted Virtual Machine" mimarisidir (Sugerman vd., USENIX 2000). Bugnion'ın IEEE Computer 2012 makalesi mimarinin özünü özetler:

> "The VMX and the kernel-resident driver together also provided the VMM with the host-physical addresses for pages of the virtual machine's guest-physical memory."
> *(VMX süreci ve çekirdek sürücüsü birlikte, VMM'e konuğun fiziksel bellek sayfalarının host-fiziksel adreslerini sağlar.)*

Yani: **konuğun "fiziksel" belleği, host belleğinde, VMX sürecine ait sayfalarda yaşar.** x86 sanallaştırmasındaki ring/VMCS katmanı, *yürütme* (execution) izolasyonu içindir; bellek *içeriği* host sürecindedir.

### 2.2 .vmem dosyası ve bellek desteklemesi (backing)

Windows hostlarda VMware, `mainMem.useNamedFile` parametresinin örtük varsayılanı gereği, VM çalışırken konuk RAM'ini **`.vmem` adlı dosyayla destekler** (memory-mapped backing file; askıya alma/snapshot için kullanılır). `vmware-vmx.exe` bu dosyayı süreç adres alanına eşler (map).

Pratik sonuç: **konuğun tüm fiziksel belleği, VMX sürecinin adres alanında, `.vmem` ile desteklenmiş, `PAGE_READWRITE`, `MEM_COMMIT` durumunda büyük ve düz bir bölge olarak durur.** Bu bölge bulunduğu anda, konuk fiziksel adresi (GPA) ile host sanal adresi (HVA) arasındaki çeviri **sabit bir ofsettir** — sayfa tablosu yürüyüşü bile gerekmez.

### 2.3 Güven modeli

Bu davranış bir hata değildir: VMware'in (ve tüm Type-2 hipervizörlerin) güven modelinde **host işletim sisteminin kullanıcısı, VM'in zaten sahibidir**. Aynı kullanıcı hesabında çalışan herhangi bir programın VM belleğini okuyabilmesi "by design"dır. Bu yüzden konudan hosta kaçışlar (guest-to-host escape) CVE olurken (Bölüm 10.3), host kullanıcısının kendi VM'ini okuması CVE değildir.

---

## 3. Erişim Zinciri: Adım Adım (Açık Kaynak Kodla Kanıt)

Aşağıdaki zincir, **LeechCore** kütüphanesinin `leechcore/device_vmware.c` dosyasından doğrudan doğrulanmıştır (Yazar: Ulf Frisk — PCILeech/MemProcFS ekosisteminin yazarı; kod başlığında "tested with vmware workstation 16.1.2", viki sayfasında "Tested on VMWare workstation **15.5 and above**" yazar).

### Adım 1 — VMX sürecini bul

```c
// DeviceVMWare_Open_List()
EnumProcesses(...);
// her PID için:
GetModuleFileNameEx(hProcess, NULL, wsz, MAX_PATH)
if (wcsstr(wsz, L"vmware-vmx.exe")) { /* VM adayı */ }
```

Host'taki tüm süreçler taranır, `vmware-vmx.exe` olanlar bulunur. (Birden fazla VM açıksa kullanıcıdan VM seçtirilir.)

### Adım 2 — Konuk bellek bölgesini bul

```c
// DeviceVMWare_Open_GetRange()
while (VirtualQueryEx(hProcess, (LPCVOID)va, &BI, sizeof(BI))) {
    // koşullar:
    // - RegionSize 16 MB (0x01000000) ile 1 TB arasında
    // - State == MEM_COMMIT, Protect == PAGE_READWRITE
    // - AllocationProtect == PAGE_READWRITE, BaseAddress == AllocationBase
    cch = GetMappedFileNameW(hProcess, BI.BaseAddress, wsz, ...);
    // eşlemenin arkasındaki dosyanın adı ".vmem" ile bitiyorsa -> KONUK RAM'I BULUNDU
    if (!_wcsicmp(L".vmem", wsz + cch - 5)) { ... }
}
```

VMX sürecinin adres alanı `VirtualQueryEx` ile gezilir; **`GetMappedFileNameW` ile eşlemenin `.vmem` dosyasına ait olduğu doğrulanır** — konuk RAM bölgesi kesin olarak teşhis edilir.

### Adım 3 — Süreci aç (usermode, sürücüsüz)

```c
// DeviceVMWare_Open()
DeviceVMWare_Open_GetSeDebugPrivilege();   // kod yorumu: "The debug privilege is
                                           // required to attach to vmware process."
dwDesiredAccess = fReadOnly ? PROCESS_VM_READ
                  : (PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION);
ctx->hProcess = OpenProcess(dwDesiredAccess, FALSE, dwPID);
```

**Not — yönetici hakkı:** LeechCore, VMX sürecine attach olabilmek için **SeDebugPrivilege (yükseltilmiş yönetici)** şart koşar. Teknik analiz: `vmware-vmx.exe` normalde VM'i başlatan kullanıcı hesabıyla çalıştığından, aynı kullanıcıdaki yükseltilmemiş bir araç da varsayılan DACL ile süreci açabilir; ancak VMX yükseltilmiş/farklı hesapta (örn. paylaşımlı VM servisi) çalışıyorsa yönetici + SeDebugPrivilege zorunlu hale gelir. Pratikte araçlar "her durumda çalışsın" diyerek admin istemektedir. **Buradaki kilit nokta şu: gereken şey yönetici yetkisidir, çekirdek sürücüsü değildir.** Aracın kendi `.sys`'ı yoktur; ring-3'ten `NtReadVirtualMemory`/`NtWriteVirtualMemory` sistem çağrılarıyla çalışır.

### Adım 4 — Fiziksel bellek eşlemesini kur (GPA -> HVA doğrusal)

```c
// DeviceVMWare_Open() — başarılı OpenProcess'tan sonra:
LcMemMap_AddRange(ctxLC, 0, min(0xc0000000, cbRegion), vaRegion);
if (cbRegion > 0xc0000000) {
    // account for vmware memory hole at 3-4GB
    LcMemMap_AddRange(ctxLC, 0x100000000, cbRegion - 0xc0000000,
                      vaRegion + 0xc0000000);
}
```

- Konuk fiziksel adres `0` → `.vmem` bölgesinin başı.
- Klasik **3–4 GB PCI bellek deliği** atlanır; 4 GB üstü bellek bölge başına +12 GB ofisle devam eder.
- Yorum satırı bile tekniğin ne kadar "bilinen ve kalıcı" olduğunu gösteriyor.

### Adım 5 — Oku / Yaz

```c
// DeviceVMWare_ReadScatter() — konuk FİZİKSEL adresi doğrudan host VA olarak kullanılır:
pMEM->f = ReadProcessMemory(ctx->hProcess, (LPCVOID)pMEM->qwA, pMEM->pb, pMEM->cb, NULL);

// DeviceVMWare_WriteScatter():
pMEM->f = WriteProcessMemory(ctx->hProcess, (LPVOID)pMEM->qwA, pMEM->pb, pMEM->cb, NULL);
```

Bu iki fonksiyonla **konuğun tüm fiziksel belleği** (çekirdek dahil) okunur ve yazılır — konuğa tek bir bayt kurmadan.

### Adım 6 — Üst katman: anlamlandırma (MemProcFS / Volatility)

Ham fiziksel erişim tek başına yetmez; konuğun *sanal* adreslerini çözmek ve yapıları tanımak gerekir:

- **DTB/CR3 taraması** → her sürecin `DirectoryTableBase`'i (sayfa tablosu kökü) bulunur.
- **4 düzey sayfa tablosu yürüyüşü** (PML4 → PDPT → PD → PT) → konuk sanal adresi konuk fizikseline çevrilir (KASLR'a rağmen).
- **`EPROCESS` zinciri** (`PsActiveProcessHead → ActiveProcessLinks`) → süreç listesi, PID'ler, isimler.
- **`EPROCESS → ObjectTable` (HANDLE_TABLE)** → süreçlerin açık handle'ları (Volatility 3 `windows/handles` eklentisi).
- **`KTHREAD`/`KPROCESS` yapıları** → thread bilgileri.

Bu aşamadaki tek zorluk, hedef Windows 10 derlemesine (build) göre değişen yapı ofsetleridir — tersine mühendislik bilgisidir, ayrıcalık değildir. MemProcFS bu ofsetleri büyük ölçüde otomatik çözer (PDB/sembol desteği).

---

## 4. "Kernel İşlemler" ve "Thread Açma" Gerçeği

### Yapılabilenler (veri düzlemi — doğrudan)

- Konuk çekirdek belleğini okumak: `ntoskrnl.exe`, SSDT, sistem yapıları, açık dosya/liste/network tabloları.
- Konuk kullanıcı süreçlerinin belleğini okuyup yazmak (oyun değerleri, şifrelenmiş oturum anahtarları vb.).
- Konuk çekirdek yapılarını değiştirmek: süreç token'ı, `EPROCESS` bayrakları (ör. süreç gizleme listelerinden koparma), kernel değişkenleri.
- Tüm bunlar **konuğun anti-cheat/EDR süreçleri dahil** kimseye görünmeden (konuk içinde hiçbir API çağrısı, handle, dosya, sürücü izi bırakmadan) yapılır.

### Yapılamayanlar / pahalı olanlar (yürütme düzlemi)

- **Konukta doğrudan fonksiyon çağıramazsınız.** `CreateRemoteThread` benzeri hazır mekanizma yoktur; konuğun kernel API'lerini çağırmak için kod çalıştırma gerekir.
- Kod çalıştırma için bilinen yollar (hepsi konuk belleğine yazma + tetikleme üzerine kurulu, analiz niteliğinde):
  1. Konuk kullanıcı sürecinin çalışabilir belleğine shellcode yazıp mevcut bir thread'in yürütmesini ele geçirmek (RIP/KCONTEXT yaması),
  2. Konuk çekirdeğinde user-mode APC kuyruğuna giriş eklemek (kernel yapı yaması),
  3. Bir fonksiyon işaretçisini yamalayıp konuğun kendi akışı içinde tetiklenmesini beklemek.
- Bunlar Windows derlemesine bağımlı, sürdürülmesi zor işlerdir. "Thread açma" iddiası *mümkündür* ama anlatıldığı gibi sıradan bir özellik değildir. (Bkz. Bölüm 7.2: GDB stub, register/breakpoint kontrolü isteyenler için VMware'in resmi cevabıdır.)

**Özet değerlendirme:** "usermode + kernel mod işlemler yapabiliyor" cümlesi, *veri erişimi* için doğru; *yürütme* için abartılıdır.

---

## 5. Ring Modeli: 0, 1, 2, 3 ve -1 (Terminoloji Düzeltmesi)

| Katman | Ne | Bu hikayedeki yeri |
|--------|----|--------------------|
| **Ring 3** | Kullanıcı modu | Host'taki saldırı/analiz aracı burada çalışır. **Tüm zincir buradan yönetilir.** |
| **Ring 2 / Ring 1** | x86'ın ara ayrıcalık halkaları | Modern Windows bunları **hiç kullanmaz** (yalnızca ring 0 ve 3). "Ring 1 düzeyi" ifadesi teknik karşılıksızdır. |
| **Ring 0** | Çekirdek modu | (a) Host çekirdeği: `ReadProcessMemory`'nin syscall hedefi — aracı çalıştırır ama araç yüklü değildir. (b) Konuk çekirdeği: **erişilen hedef**. Konuğun ring-0 *verisi* okunur/yazılır; ring-0 *kodu* çalıştırılmaz. |
| **VMX non-root** | VT-x altında konuğun çalıştığı mod (konuğun ring 0'sı dahil) | Konuğun kendi çekirdeği buradadır; izolasyon *yürütme* içindir. |
| **VMX root / "Ring -1"** | Hipervizör / VMM | VMware'in monitörü (vmmon + VMX) ve WHP modunda Microsoft Hipervizörü. Bu tekniğin **dışındadır** — bellek eşlemesine doğrudan erişilir, VMCS/EPT dokunulmaz. |

Topluluk dilindeki "host usermode'dan ring-0 etkisi" ifadesi şu gerçeği sıkıştırır: **ring 3'teki bir araç, hiçbir ayrıcalık yükseltmesi ve sürücü yüklemesi yapmadan, konuğun ring-0 verisi üzerinde okuma/yazma gücüne sahip olur.** Bu, sonucun etkisi bakımından doğru; süreç/mekanizma bakımından "ring 0'a geçti" anlamına gelmez.

---

## 6. "Hypervisor Katmanı" İddiası ve Windows 10'un Hipervizörü

Anlatıdaki "Windows'un Hypervisor katmanından istediğini görüntülüyor" ifadesi iki farklı gerçeği karıştırmaktadır:

### 6.1 Asıl mekanizma hipervizör kullanmaz

Bölüm 3'te gösterildiği gibi erişim, **VMX sürecinin kullanıcı belleğindeki düz eşlemeye** yapılır. Intel VT-x'in VMCS'i, EPT tabloları, `VMREAD`/`VMWRITE` komutları — hiçbiri bu zincirde rol oynamaz. Yani teknik olarak "hipervizör katmanını sömürmek" değil, **"hipervizörün korumadığı şeyi (bellek içeriğini) okumak"** söz konusudur.

### 6.2 Gerçek hipervizör arayüzleri de mevcuttur

- **VMware GDB Stub (resmi, agentsız):** VM'in `.vmx` dosyasına şu satır eklenir:
  ```
  debugStub.listen.guest64 = "TRUE"     # 64-bit konuk (32-bit için guest32)
  monitor.debugOnStartGuest64 = "TRUE"  # açılışta kırılma (opsiyonel)
  ```
  VM başladığında VMware monitörü bir GDB sunucusu açar (64-bit için varsayılan port **8864**). Host'tan `gdb` ile `target remote localhost:8864` yapıldığında konuğun **belleği ve yazmaçları** okunur/yazılır, breakpoint konur — konuğa hiçbir şey kurulmadan. Bu, "hipervizör katmanından görüntüleme" fikrine en yakın **resmi** mekanizmadır; ancak .vmx düzenlemesi gerektirdiği için gizli/deklanşlı senaryolara (hile) uygun değildir.
- **WHP modu:** Windows 10'da Hyper-V/VBS açıkken (ör. Çekirdek Yalıtımı), eski VMware kurulamazdı; **Workstation 15.5.5 (28 Mayıs 2020) ile birlikte Windows Hypervisor Platform (WHP) üzerinden Hyper-V'nin yanında çalışma desteği geldi.** Broadcom TechDocs bunu net yazar: *"If Hyper-V/WHP is deactivated, VMs are launched by using VMware's hypervisor"* — yani WHP modunda gerçek hipervizör Microsoft'unki, vmware-vmx ise onun kullanıcı modu istemcisidir. **Bu durumda bile konuk RAM'inin backing belleği VMX sürecinde kaldığı için bellek-okuma tekniği esasen değişmez** (analiz; LeechCore viki yalnızca "15.5+" der).

### 6.3 Karıştırılan üçüncü kavram: konuk içi hipervizör kötücül yazılımı

Cheat Engine'in deposundaki **DBVM** (DarkByte VM) gibi projeler, *fiziksel makinede* mini hipervizör kurarak ring-0 gizliliği sağlamaya yöneliktir. Bu, "host'tan VM okuma" konusuyla aynı ailedendir ama ayrı bir tekniktir; CE anlatısına karışması muhtemel bir başka kaynaktır.

---

## 7. Resmi / Alternatif Yollarla Karşılaştırma

| Yol | Konukta araç gerekir mi | Süreç listesi | Bellek R/W | Not |
|-----|------------------------|---------------|------------|-----|
| **vmrun / VIX API (resmi)** | **EVET — VMware Tools şart** ("all guest operations in vmrun require that VMware Tools be installed") | Evet (`listProcessesInGuest`, geçerli guest girişi ile) | Hayır (dosya kopyalama, komut çalıştırma vb. idari işlemler) | Agent-tabanlı, resmi yol. |
| **Snapshot/Askıya al → `.vmem` + `.vmss` → Volatility** | Hayır | Evet (offline) | Hayır (salt okuma analiz) | VM'in askıya alınması gerekir; "canlı" değil. Adli standart yöntem. |
| **GDB Stub (.vmx)** | Hayır | Dolaylı (bellek üzerinden) | Evet + yazmaç kontrolü | .vmx düzenlemesi gerekir; debug amaçlı. |
| **VMX süreç belleği (LeechCore/MemProcFS, vmread ailesi)** | **Hayır** | **Evet (canlı)** | **Evet (canlı, R/W)** | Bu raporun konusu. Sürpriz unsuru taşır; konukta iz bırakmaz. |

---

## 8. Araç ve Proje Envanteri (GitHub + Akademik)

### 8.1 Doğrudan bu tekniği uygulayanlar

| Araç | Ne yapar | Durum |
|------|----------|-------|
| **[LeechCore](https://github.com/ufrisk/LeechCore) — `device_vmware.c`** ([viki](https://github.com/ufrisk/LeechCore/wiki/Device_VMWare)) | Canlı VMware Workstation konuk belleğini host'tan **okuma/yazma** modunda, çok yüksek hızda toplar. VMware 15.5+ ile testli; admin/SeDebugPrivilege ister; TPM/SecureBoot VM'leri desteklemez. Kaynak kodu Bölüm 3'teki zinciri birebir gösterir. | Aktif (Ulf Frisk, 2022–2026) |
| **[MemProcFS](https://github.com/ufrisk/MemProcFS)** | Fiziksel belleği sanal dosya sistemi olarak sunar; LeechCore üstünde **canlı VM** çözümlemesi yapar: süreçler, modüller, handle'lar, adli eklentiler. C/C++/Python/C#/Rust/Java/Go API'leri. README: *"live memory in read-write mode from virtual machines"*. | Aktif |
| **[Volatility 3](https://github.com/volatilityfoundation/volatility3)** | Bellek dökümleri (`.vmem` dahil) üzerinden süreç listesi (`windows/pslist`), handle listesi (`windows/handles`) vb. — konuğa hiç dokunmadan. | Aktif |
| **33p/vmread](https://github.com/h33p/vmread)** | Aynı fikrin **QEMU/KVM** uyarlaması: "A library to read/write memory to Windows on KVM" (host süreci üzerinden konuk Windows belleği). | Arşivlenmiş (2020), 277+ yıldız; ekosistemi yaşıyor ([vmread-rs](https://github.com/h33p/vmread-rs), [ReClass.NET vmread eklentisi](https://github.com/logankonopatzke/reclass_vmread_plugin)) |
| **[LuaVMRead](https://github.com/middlefeng/LuaVMRead)** | Lua betik motoru + vmread yaklaşımı (betiklenebilir konuk bellek erişimi). | Yarım aktif |
| **[VmxHijack (can1357/vmware-rpc)](https://github.com/can1357/vmware-rpc)** | "Header-only VMWare Backdoor API & effortless **VMX patcher** for custom guest-to-host RPCs" — araştırmacıların VMX sürecini hosttan yamalayıp özel RPC kurduğunu gösterir; host→VMX müdahalesinin sınırını sergiler. | Aktif (109+ yıldız) |

### 8.2 Topluluk sahnesi (doğrulanma düzeyi: orta)

- **UnknownCheats tartışması:** "[Reading memory from VMware without any driver (technically)](https://www.unknowncheats.me/forum/anti-cheat-research/482071-reading-memory-vmware-driver-technically.html)" — başlığıyla bile iddianın birebir özeti; mesajlarda Cheat Engine ile VMX belleğinde konuk değişkeni bulunması anlatılır. (Site bot korumalı olduğundan içerik bu araştırmada snippet düzeyinde doğrulanabilmiştir.)
- **"vmread / vmreadgui" ailesi:** Oyun hilesi sahnesinde, `vmware-vmx` belleğini okuyup konuk süreç listesi sunan, **Cheat Engine arayüzüne benzeyen** araçlar "vmreadgui" adıyla bilinir. Bu repolardan bazıları (yazara VmwareHardenedLoader da ait olan hzqst'ın projeleri) **bu araştırma sırasında GitHub'da 404/kaldırılmış** durumdadır; kod topluluk fork'larında yaşamaktadır. Kullanıcının anlattığı "CE'ye tool inject edip konuk süreç listesi alma" görüntüsü, bu ailenin tipik davranışıdır.
- **Cheat Engine'in kendisi:** Yerleşik VMware-konuk desteği yoktur; ancak açık kaynak, Lua/DLL genişletilebilir (kullanım biçimi olarak CE'ye DLL enjekte etmek tutarlıdır) ve depoda fiziksel-makine hipervizörü **DBVM**'yi içerir ([cheat-engine/dbvm](https://github.com/cheat-engine/cheat-engine)).

### 8.3 Akademik temel

- **Garfinkel & Rosenblum, "A Virtual Machine Introspection Based Architecture for Intrusion Detection" (NDSS 2003)** — VMI (Virtual Machine Introspection) kavramının doğuşu: *sanal makinenin içine dokunmadan, hipervizör/host tarafından içeriğin çözümlenmesi.*
- **King & Chen, "Operating System Support for Virtual Machines" / SubVirt (IEEE S&P 2006)** — VMM tabanlı kökü sızma (VMBR) araştırması; güven sınırı tartışmasının temelleri.
- **Karkallis & Blasco, "VIC: Evasive Video Game Cheating via Virtual Machine Introspection" (arXiv:2502.12322, Şubat 2025)** — Hipervizör+introspection ile radar/wallhack/triggerbot hileleri; **Fortnite, BlackSquad, TF2** üzerinde **5 farklı anti-cheat**'e karşı **tespit edilemedi**; "cheating-as-a-service" olasılığına dikkat çeker. (VIC hipervizör-tabanlıdır; VMware-VMX yaklaşımı aynı fikrin Type-2 varyantıdır.)
- **Sugerman vd., "A Hosted Virtual Machine Architecture" (USENIX 2000)** ve **Bugnion vd., "Bringing Virtualization to the x86..." (IEEE Computer 2012)** — VMware'in hosted mimarisi ve "VMX süreci konuk-fiziksel belleği taşır" gerçeğinin birincil kaynakları.
- **LibVMI ([libvmi.com](https://libvmi.com))** — Xen/KVM için VMI kütüphanesi: "bir çalışan sanal makinenin düşük seviye detaylarını belleğini görüntüleyerek izleme" tanımının yerleşik hali.

---

## 9. Karşı Taraf: Anti-Cheat, VM Tespiti ve Kedi-Fare Oyunu

### 9.1 Neden tespit edilemiyor?

Konuk içindeki anti-cheat sürücüsü (EAC, BattlEye, Vanguard hepsi konukta ring-0 çalışır) görebildiği şeylerle sınırlıdır. Host'tan yapılan salt bellek okuması:

- konukta **hiçbir nesne/handle/sürücü/dosya/thread oluşturmaz**,
- konuğun hiçbir API'sini çağırmaz,
- konuk zamanlayıcısında gözle görülür bozulmaya yol açmaz.

Yani konuktan bakıldığında "dışarıdan biri belleğimi okuyor" kanıtı pratikte yoktur. Bu yüzden savunma, saldırıyı tespit etmek yerine **koşul ortamını yasaklamak** şeklinde evrilmiştir.

### 9.2 Endüstri yanıtı: VM yasakları

- **Riot Vanguard (Valorant) — resmi sayfa (VAN 9100):** *"This version of Vanguard does not allow running under virtual machines or unsupported virtualized environments."*
- **Easy Anti-Cheat / BattlEye:** Oyun geliştiricisinin seçimine bağlı olarak VM'ler engellenir (Hacker News'te eski bir özet: *"EAC can be configured to optionally block VMs"*). Pratik örnekler: Fortnite'un (EAC) VM'leri engellemesi, New World'ün (EAC) VM'de çalışmaması topluluk forumlarında geniş belge — amaç bot/hile ekonomisini kesmek.
- **VM tespit vektörleri:** CPUID hipervizör bit'i ve imzaları, VMware backdoor portu, `00:0C:29` MAC öneki, firmware/SMBIOS tablolarındaki "VMware" dizgileri, kayıt defteri/WMI artefaktları, zamanlama (RDTSC) anomalileri. Bu vektörleri test eden araç: **[pafish](https://github.com/a0rtega/pafish)** (3.9k+ yıldız) — "uses different techniques to detect virtual machines and malware analysis tools".
- **Anti-anti-VM (karşı karşı hamle):** **[VmwareHardenedLoader](https://github.com/hzqst/VmwareHardenedLoader)** (2.4k+ yıldız) — konuk Windows x64'te firmware tablolarını ve PCI cihaz kimliklerini yamalayarak VMware tespitini zorlaştırır ("anti anti-vm"); benzer amaçlı **[VMware-Hidden-Mode](https://github.com/at0m-b0mb/VMware-Hidden-Mode)** (VMX/VM gizleme yamaları).

Bu döngü — VM tabanlı hile → VM tespiti → anti-anti-VM — VIC makalesinin de ana bulgusu olan "yeni tespit paradigması" ihtiyacını doğurur.

---

## 10. Güvenlik Değerlendirmesi

### 10.1 Bu bir güvenlik açığı mı?

**Hayır.** VMware için bu, hosted hipervizör tanımı gereği beklenen davranıştır. ESXi gibi Type-1 (bare-metal) ürünlerde "her VMX süreci host kullanıcı alanında" modeli zaten yoktur; teknik Workstation/Fusion (Type-2) ailesine özgüdür.

### 10.2 Kim için gerçek risk?

- **Aynı host kullanıcısında çalışan kötücül yazılım**, kullanıcının VMware'ünde çalıştırdığı hassas oturumları (kurumsal VPN, bankacılık, şifre yöneticisi) konuğa hiç dokunmadan okuyabilir.
- Host EDR'leri için tespit imkanı vardır: bir sürecin `vmware-vmx.exe`'ye `PROCESS_VM_READ|PROCESS_VM_WRITE` ile açılması ve büyük hacimli `ReadProcessMemory` trafiği davranışsal bir sinyaldir.
- Azaltıcı önlemler: VM'i farklı/ayrı bir kullanıcı hesabında veya servis olarak çalıştırmak (yönetici düzeyindeki kötücül yazılımı durdurmaz), VM belleğini şifreli VM konfigürasyonuyla korumak (LeechCore viki: TPM/SecureBoot'lu VM'ler bu aygıtla desteklenmez), hassas işlemler için gerçek izolasyon (ayrı donanım).

### 10.3 Ters yön karışmasın: konuktan hosta kaçış

Anlatılan teknik **host → konuk** yönündedir ve tasarımdır. **Konuk → host** yönündeki ihlaller ise gerçek CVE'lerdir:

- **CVE-2017-4901** — Workstation 12.x/Fusion 8.x sürükle-bırak özelliğinde sınır dışı bellek erişimi; konuğun hostta kod çalıştırabilmesi.
- **CVE-2023-20870/20871** — Workstation 17'de Bluetooth cihaz paylaşımı işlevinde sınır dışı okuma; NCC Group bu zafiyetleri birleştirip **guest-to-host escape** zinciri geliştirdi.

Bu iki yön birbirine karıştırılmamalıdır: biri "okuma tasarımı", diğeri "kaçış zafiyeti".

---

## 11. Hukuki ve Etik Not

- Türkiye'de, izni olunan sistemler dışında bilişim sistemlerine erişim **TCK m.243/244** kapsamında suç oluşturabilir; bu rapor kendi laboratuvarınızda yapılacak güvenlik araştırması bağlamında kaleme alınmıştır ve yasal tavsiye değildir.
- Oyun ekosisteminde: bu teknikler anti-cheat kullanım koşullarını ihlal eder; tespit edildiğinde kalıcı yasakla (ban) sonuçlanır. Akademik literatür (VIC) bile bulgularını sorumlu ifşa (responsible disclosure) çerçevesinde sunmaktadır.
- Kullanıcı tarafından araştırma amacıyla paylaşılan GitHub Personal Access Token yalnızca bu araştırma sırasında GitHub REST API çağrılarında kullanılmış; rapora, çıktı dosyalarına veya hiçbir mesaja **yazılmamıştır**. Araştırma sonrası token'ın iptal edilmesi (revoke) güvenlik açısından önerilir.

---

## 12. Genel Sonuç

Kullanıcının aktardığı anlatı, **gerçek ve iyi belgelenmiş bir tekniğin, topluluk diliyle biraz eğriltilmiş anlatımıdır**:

1. **Doğru olan çekirdek:** Windows 10 host → `vmware-vmx.exe` (usermode) → `.vmem` destekli konuk RAM bölgesi → `ReadProcessMemory`/`WriteProcessMemory` → **konuğa hiçbir şey kurmadan, hostta da sürücü yüklemeden** konuğun tüm belleği (çekirdek dahil) okunabilir/yazılabilir. Süreç listesi ve handle'lar, konuk yapıları (EPROCESS/ObjectTable) çözümlenerek çıkarılır. LeechCore/MemProcFS bunu üretim kalitesinde yapar; VMware 15.5+ resmi destek aralığıdır.
2. **Yanlış/eksik aktarılanlar:** "Ring 0/ring 1" halkaları (doğrusu: host ring-3 → konuk ring-0 *verisi*), "hypervisor katmanından görüntüleme" (doğrusu: VMX süreç belleği; GDB stub ise ayrı ve resmi bir mekanizma), "thread açma" (doğrudan değil, yama gerektirir), "C/C++ şart" (dil bağımsızdır; asıl mesele Windows yapı ofsetleridir).
3. **Bağlam:** Teknik; agentless adli bilişimde meşru bir araç, oyun hileciliğinde anti-cheat'lerin konjektürel korkusu ve akademide VMI araştırma alanıdır. Anti-cheat endüstrisinin cevabı VM yasaklarıdır; VIC (2025) bu hilelerin güncel anti-cheat'lerce görülemediğini göstermektedir.

---

## 13. Kaynakça

**Tekniğin birincil kaynakları (kod + belge)**
1. LeechCore — Device_VMWare viki: https://github.com/ufrisk/LeechCore/wiki/Device_VMWare
2. LeechCore — `leechcore/device_vmware.c` kaynak kodu: https://github.com/ufrisk/LeechCore/blob/master/leechcore/device_vmware.c
3. MemProcFS: https://github.com/ufrisk/MemProcFS — VM entegrasyonu: https://github.com/ufrisk/MemProcFS/wiki/VM
4. Volatility 3: https://github.com/volatilityfoundation/volatility3
5. VMware snapshot (`.vmem`/`.vmss`) analizi: https://github.com/volatilityfoundation/volatility/wiki/VMware-Snapshot-File

**VMware mimarisi ve modları**
6. Sugerman vd., "A Hosted Virtual Machine Architecture" (USENIX 2000): https://www.usenix.org/legacyurl/hosted-virtual-machine-architecture
7. Bugnion vd., "Bringing Virtualization to the x86 Architecture with the Original VMware Workstation" (2012): https://www.cs.columbia.edu/~cdall/candidacy/pdf/Bugnion2012.pdf
8. VMware blogu — Workstation 15.5.5 Hyper-V/WHP desteği (28 Mayıs 2020): https://blogs.vmware.com/cloud-foundation/2020/05/28/vmware-workstation-now-supports-hyper-v-mode
9. Broadcom TechDocs — Hyper-V etkin hostta Workstation: https://techdocs.broadcom.com/us/en/vmware-cis/desktop-hypervisors/workstation-pro/26H1/using-vmware-workstation-pro/running-workstation-on-a-hyper-v-enabled-host.html
10. `.vmem` / `mainMem.useNamedFile` üzerine topluluk belgeleri: https://gist.github.com/extremecoders-re/cf8d829c108d58bfbb2e3c1f4121d7e1 ; https://virtualizationmaximus.wordpress.com/tag/mainmem-usenamedfile
11. Sürüm geçmişi (15.5.0 = 19.09.2019, build 14665864): https://www.virten.net/vmware/workstation-release-and-build-number-history
12. `.vmx` parametre listesi (debugStub dahil): https://gist.github.com/denji/4dc6d508550014582814ba2ed692b77f
13. GDB stub kullanımı: https://xakcop.com/post/vmw-kernel-debugging ; https://docs.hex-rays.com/archive/gdb_linux_vmware
14. vmrun'ın Tools gereksinimi: https://community.broadcom.com/vmware-cloud-foundation/communities/community-home/digestviewer/viewthread?GroupId=7171&MessageKey=5fbc251b-b1ff-4e88-b5db-23cc1d8c0eb4&CommunityKey=fb707ac3-9412-4fad-b7af-018f5da56d9f ; https://medium.com/@KentGruber/vmware-on-the-command-line-b9a28a5aa16c

**Topluluk araçları ve sahnesi**
15. h33p/vmread (KVM): https://github.com/h33p/vmread ; Rust bağları: https://github.com/h33p/vmread-rs
16. ReClass.NET vmread eklentisi: https://github.com/logankonopatzke/reclass_vmread_plugin
17. LuaVMRead: https://github.com/middlefeng/LuaVMRead
18. VmxHijack (VMX patcher / backdoor RPC): https://github.com/can1357/vmware-rpc
19. UnknownCheats — "Reading memory from VMware without any driver": https://www.unknowncheats.me/forum/anti-cheat-research/482071-reading-memory-vmware-driver-technically.html
20. Cheat Engine (DBVM dahil): https://github.com/cheat-engine/cheat-engine
21. VmwareHardenedLoader (anti anti-vm): https://github.com/hzqst/VmwareHardenedLoader
22. VMware-Hidden-Mode: https://github.com/at0m-b0mb/VMware-Hidden-Mode
23. pafish (VM tespit test aracı): https://github.com/a0rtega/pafish

**Akademik**
24. Karkallis & Blasco, "VIC: Evasive Video Game Cheating via Virtual Machine Introspection" (arXiv:2502.12322, 2025): https://arxiv.org/abs/2502.12322
25. Garfinkel & Rosenblum, VMI (NDSS 2003): https://www.researchgate.net/publication/2919800_A_Virtual_Machine_Introspection_Based_Architecture_for_Intrusion_Detection
26. King & Chen, "Operating System Support for Virtual Machines" (2003): https://web.eecs.umich.edu/~pmchen/Rio/papers/king03.pdf
27. LibVMI: https://libvmi.com

**Anti-cheat / VM yasakları**
28. Riot Games — VAN 9100 (Vanguard VM desteklemiyor): https://support.riotgames.com/en-us/riot/client/error-van-9100
29. BattlEye/EAC VM engelleme örnekleri: https://forums.unraid.net/topic/133384-blocked-by-battleye-for-virtual-machine ; https://forum.proxmox.com/threads/anti-cheat-kvm-settings.121249
30. EAC VM engellemesinin oyun bazında olduğunu gösteren tartışma: https://news.ycombinator.com/item?id=36279724

**Ters yön (konuktan hosta) CVE'ler**
31. CVE-2017-4901 (NVD): https://nvd.nist.gov/vuln/detail/cve-2017-4901
32. CVE-2023-20870 (NVD): https://nvd.nist.gov/vuln/detail/cve-2023-20870
33. NCC Group — Workstation guest-to-host escape: https://www.nccgroup.com/research/vmware-workstation-guest-to-host-escape-exploit-development
34. r0keb — VMware 17 guest-to-host exploit geliştirme günlüğü: https://r0keb.github.io/posts/VMware-Guest-To-Host

**Adli bilişim / `.vmem` analizi**
35. VMware blogu — sanallaştırılmış hostlarda bellek adli analizi: https://blogs.vmware.com/security/2021/03/memory-forensics-for-virtualized-hosts.html
36. `.vmem` + Volatility uygulamaları: https://angry-bender.github.io/blog/vmware_snapshots_volatility ; https://medium.com/@refat47/analyzing-vmem-files-like-a-pro-memory-forensics-with-volatility-3-642919edd0c2

---

*Rapor sonu. Bu belge, kullanıcının iletişimde aktardığı iddiaların teknik doğrulaması amacıyla, yalnızca kamuya açık kaynaklar kullanılarak hazırlanmıştır.*
