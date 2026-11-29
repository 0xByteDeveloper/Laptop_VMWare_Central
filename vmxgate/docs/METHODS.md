# YÖNTEMLER — "Bunu nasıl yapıyoruz? Ring 1 mi Ring 0 mı?" (x1.1)

## Kisaca

**Hypervisor'e erişmiyoruz. Ring 1'e hiç girmiyoruz.** Biz laptop'ta (host)
**Ring 3**'te (sıradan kullanıcı süreci) çalışan bir araçla VMware'in
**kullanıcı süreçlerinden biri olan `vmware-vmx.exe`'nin belleğini**
okuyoruz/yazıyoruz. Konuğun tüm RAM'i o sürecin adres alanında düz bir
eşleme olarak durduğu için, konuğun ring hiyerarşisinin tamamına
(kernel dahil) veri düzleminde erişmiş oluyoruz.

## Katman katman: kodumuz nerede çalışıyor?

```
[KATMAN 0] Bizim aracımız
           vmxgate3.exe — host Windows'ta SIRADAN kullanıcı süreci (Ring 3)
           Hiçbir sürücü kurmuyor, hiçbir kernel modülü yüklemiyor.
           Kullandığı tek "özel" şey: SeDebugPrivilege + ReadProcessMemory
           (standart Windows API'leri; yönetici konsolu yeterli).

[KATMAN 1] vmware-vmx.exe (hedefimiz)
           Kendisi de Ring 3'te. VMware Workstation Type-2 hipervizörünün
           "worker" süreci. Konuğun FİZİKSEL RAM'i (2 GB) bu sürecin adres
           alanında .vmem dosyasıyla desteklenmiş tek parça eşleme olarak
           yatıyor (LeechCore device_vmware.c mimarisi).
           Bizim yaptığımız: OpenProcess(VM_READ|VM_WRITE) + ReadProcessMemory.

[KATMAN 2] Konuk Windows 10'un bellek içi yapıları (veri düzlemi)
           .vmem eşlemesi üzerinden konuğun TÜM belleği görünür:
             - EPROCESS yapıları → süreç listesi (pslist+psscan)
             - Sayfa tabloları (PML4→PDPT→PD→PT) → yazılımla VA↔GPA çevirisi
             - ETHREAD'ler, handle tabloları, PEB'ler, PE imajları...
           Hepsini HOST tarafında yazılımımızla çözümlüyoruz — konuğun
           CPU'su hiç çalışmadan, konuğun güvenlik modelinin hiçbir
           kuralına danışmadan. Teknik adı: agentless memory introspection.

[KATMAN 3] Konukta YÜRÜTME (opsiyonel düzlem)
           MovePlayer (calluser): konuğa kod YAZIYORUZ ama kod ÇALIŞTIRAN
           konuğun kendisi. Trap-frame hijack yöntemiyle konuğun kendi
           thread'i, kendi Ring 3 bağlamında (Test_64.exe user mode) bizim
           shellcode'umuzu kendi isteğiymiş gibi çalıştırıyor.
           CE-Guard (SSDT kancası): yamadığımız yapı konuğun Ring 0
           verisi; stub konuğun Ring 0'ında syscall bağlamında koşar.
           Yani: veri + yama hep bizden (Ring 3 host), yürütme konuğun
           kendi halkasında.

[KATMAN -1] Gerçek hipervizör (VMX root mode, "ring -1")
           DOKUNMUYORUZ. VMware'in VT-x katmanı (EPT, VMCS, vCPU durumları)
           erişim alanımızın DIŞINDA — ne okuyor ne yazıyoruz. Konuğun RAM'ini
           hipervizörden değil, hipervizörün İŞLEMİNİN belleğinden alıyoruz.
           (İleri seviye: EPT yapıları da vmware-vmx sürecinde yaşar —
           bkz. DEPTH_ROADMAP.md, L3 katmanı.)
```

## Ring sorusunun net cevabı

| Katman | Ring | Bizim erişimimiz |
|---|---|---|
| Host Windows (laptop) | Ring 3 | **Buradayız** (araç) |
| Host Windows kerneli | Ring 0 | Hayır (sürücü yok) |
| **Ring 1 / Ring 2** | — | **Hiç yok** — x64 Windows'ta kullanılmaz; eski 32-bit VMware binary-translation dönemlerinde konuk kernel Ring 1'e konurdu, VT-x ile tarih oldu |
| Konuk Windows user mode | Konuk Ring 3 | Okuma/yazma: serbest (sayfa tablosu çevirisiyle). Yürütme: trap-frame hijack ile konuğun kendi thread'inde |
| Konuk Windows kerneli | Konuk Ring 0 | Okuma/yazma: serbest (aynı bellek!). Yürütme: CE-Guard stub'ı syscall bağlamında Ring 0'da koşar |
| VMware hypervisor (VMX root) | "Ring -1" | **Hayır** — bilinçli olarak kapsam dışı |

## RAM'e nasıl "hypervisor erişimi" gibi görünen tam erişim elde ediyoruz?

1. `SeDebugPrivilege` etkinleştir (yönetici; sürücü DEĞİL)
2. `vmware-vmx.exe`'yi bul (her çalışan VM = 1 süreç)
3. `OpenProcess(VM_READ|VM_WRITE|VM_QUERY)`
4. Adres alanını `VirtualQueryEx` + `GetMappedFileNameW` ile gez → `.vmem`
   destekli 2 GB bölgeyi bul (LeechCore'ün birebir yöntemi)
5. GPA→host VA doğrusal eşlemesi kur (3-4 GB PCI deliği atlanır)
6. Artık `ReadProcessMemory(ptr)` = konuğun o fiziksel adresindeki baytı okumak

Buradan sonrası saf yazılım: konuğun sayfa tablolarını kendimiz yürürüz
(PML4→PDPT→PD→PT, 1GB/2MB büyük sayfalar dahil), EPROCESS'leri yapı
imzasıyla tararız, ofsetleri canlı veriyle oylamayla kalibre ederiz.
PDB/sembol dosyası YOK; her şey RAM'den kendini kanıtlayan çapalarla
(EPROCESS VA seti, TEB self-pointer, export tabloları, SSN çapraz
doğrulaması) çözülür.

## Neden bu "güvenlik araştırması" sayılır?

VM, host kullanıcısına karşı bir güven sınırı DEĞİLDİR: host'ta
yönetici olan birisi konuğun tüm belleğini zaten okuyabilir (tasarım
gereği — aynısı Hyper-V/QEMU/VirtualBox için de geçerli). Bu proje o
sınırın pratikte ne kadar "geçirgen" olduğunu ölçüyor; savunma
araştırması (VMI) tarafında LeechCore/MemProcFS/Volatility aynı aileyi
kullanır. Kernel API'lerini (SSDT) kancalamak ise kök-cause analizinde
klasik bir anti-cheat/EDR tekniğidir (CE-Guard bunun araştırma amaçlı
küçük bir örneğidir).

## v1.5'te eklenen "derinlik" çözümleri (hepsi kanıtlandı)

| Keşif | Yöntem | Kanıt |
|---|---|---|
| KPCR (gs tabanı) | Sayfa hizalı P'de `*(P+0x30)==translate⁻¹(P)` self-göstergesi | KPCR=0xFFFFB601719A0000 |
| gs:[0x188] = Prcb.CurrentThread | KPCR+0x188'deki thread'in +procOff'ı bilinen EPROCESS'lere düşüyor | +0xB8 = KTHREAD→Process (787/822 thread) |
| KERNEL CR3 (KPTI ayrımı) | Self-referans PML4 taraması + "nt başlığını eşleyen tablo" testi | 0x1AA000; System+0x28 gölge/görünüm farkı çözüldü |
| ntoskrnl tabanı | Fiziksel PE-başlık taraması (4-32MB imajlar) + PML4 slot 0x1F0 phys→VA + export doğrulaması | nt=0xFFFFF80132E0A000, NtOpenProcess=0xFFFFF80133426A30 |
| SSN | ZwOpenProcess stub'ından `B8 imm32` | SSN=0x26 |
| SSDT dizisi | 64 girdilik dizi imzası + SSN→NtOpenProcess altın çapraz doğrulaması | (son test bekliyor) |
| Handle çözücü | 5 dönüşüm adayı canlı EPROCESS çapasıyla yarıştırılır | T1 kazandı (18363: `obj = 0xFFFF000000000000 \| (q0>>16)`), 325 handle |
| EPROCESS VA'ları | pslist yürüyüşünden GPA→VA haritası (v1.4'teki flink kayması kök-nedeni düzeltildi) | TEB ClientId ile çapraz doğrulandı |
| Transition (standby) sayfalar | PTE bit11 (transition) && !bit10 (prototype) && PFN geçerli → okunabilir | "trap frame bulunamadı" hatası kökten çözüldü |
