# DERİNLİK YOL HARİTASI — daha neler yapabiliriz? (x5 / x5.1)

## Şu an neredeyiz? (v1.5)

Düzlem başına kanıtlanmış kabiliyetler:

```
DÜZLEM 1 — VERİ (konuk belleğini okuma/yazma)  [TAM]
  pslist+psscan, thread listesi, handle tabloları, PEB/imaj yolu/komut
  satırı, PE section/export/import, VA-uzay haritası + serbest bellek,
  desen/dize/değer araması, fiziksel okuma/yazma, transition sayfalar

DÜZLEM 2 — KONUK USER-MODE YÜRÜTME              [TAM]
  calluser: thread açmadan konuk sürecinde fonksiyon çağrısı
  (MovePlayer 8/8, WinExec, MessageBoxW kanıtlandı)

DÜZLEM 3 — KONUK KERNEL YAPILARI + YAMA         [v1.5]
  KPCR/CR3/nt/SSDT keşfi (kanıtlandı), CE-Guard SSDT kancası,
  kernel code-cave'e stub yazımı
```

## Derine indikçe ne kazanılıyor? (x5.1)

| Katman | Ne gerekiyor | Ne kazanırsın | Zorluk |
|---|---|---|---|
| **L0 — şimdiki** (host Ring 3 + .vmem) | — | Yukarıdaki her şey | ✅ yapıldı |
| **L1 — Konuk ring-3 kalıcılığı** | Code-cave'e daha büyük payload; APC/exception zinciri | Konukta "görünmez" modül gibi davranan kod; oyun içinde fonksiyon kancası (inline hook); anti-debug atlatma | Orta |
| **L2 — Konuk ring-0 kalıcılığı** | Konuğa sürücü imajı yazma + yükleme zinciri (ör. meşru sürücünün imzasını taklit eden .sys'i belleğe koy + PsSetLoadImageNotifyRoutine'ı tetikle) | Gerçek kernel sürücüsü: ObRegisterCallbacks (handle filtreleme), PsSetCreateProcessNotifyRoutine (süreç oluşturma izleme), kendi syscall hook'ların, DKOM ile süreç gizleme | Orta-yüksek |
| **L3 — Hipervizör katmanı (VMX root / EPT)** | EPT yapılarını vmware-vmx belleğinde bulmak (aynı süreçte yaşıyorlar!) ve değiştirmek | **EPT kancaları**: SSDT/PTE'ye dokunmadan sayfa düzeyinde yönlendirme — konuk kernel bizim değişikliklerimizi HİÇ göremez (hash/patch taramalarına karşı dirençli); gizli bellek bölgeleri (konuğun fiziksel bellek taramalarından kaçan sayfalar); invisible breakpoints (EPT watchpoint) | Yüksek |
| **L4 — VMware uygulama katmanı** | VMware backdoor portu (I/O 0x5658), RPCI kanalları, vmrun VIX API | Konuğa "resmi" kanaldan komut (tools kuruluymuş gibi), guest→host dosya transferi, ekran/klavye enjeksiyonu, snapshot manipülasyonu | Orta |
| **L5 — Donanım/nested sanallaştırma** | Nested hypervisor (kendi VT-x katmanını konuğa enjekte) | Konuğun tüm ring'lerini kuşatma; VBS/HVCI'lı konukları bile çözümleme; anti-cheat VM tespitlerine karşı araştırma | Çok yüksek |

## Somut "daha neler yapabiliriz" listesi (x5 — öncelik sırasıyla)

1. **Süreç oluşturma monitörü (EDR-gözlüğü)**: host'tan poll ederek yeni
   EPROCESS'leri yakala (pslist diff). Konukta hiçbir iz yok. + Yeni süreç
   açılışında imaj yolunu PEB'den oku → "konuğun kendi Task Manager'ından
   önce görürsün".
2. **Süreç gizleme (DKOM)**: ActiveProcessLinks'ten EPROCESS'i çöz — konuğun
   Task Manager/process listeleri o süreci artık göremez (araştırma:
   anti-cheat'lerin DKOM tespiti nasıl çalışır).
3. **Handle tabanlı anti-cheat simülasyonu**: CE-Guard'ı genişlet —
   ObRegisterCallbacks benzeri davranış: hedef oyuna açılan
   PROCESS_VM_READ handle'larını isim/başvuran filtresiyle reddet.
4. **RAM diff/snapshot analizi**: iki askı görüntüsü arasındaki farkı
   hesapla ("bu 10 saniyede konukta ne değişti") — adli bilişim tekniği.
5. **EPT kanca araştırması (L3)**: vmware-vmx'te EPT PTE'lerini bul,
   oyuna ait bir sayfayı gizli kopyaya yönlendir — konuk kernel
   taramalarına karşı görünmez oyun-memory patch (VIC makalesi bu
   tekniği oyun hilesi bağlamında inceliyor; biz savunma yönünde
   modelliyoruz).
6. **Konuk dosya sistemi yazma** (write düzlemini NTFS metadata'ya taşı),
   registry hive çözümleme, LSASS yerine **kendi süreçlerimizin**
   güvenlik araştırması.
7. **Multi-VM**: birden çok vmware-vmx'yi aynı anda bağla, süreç
   listelerini korele et.

## Sınırlar ve etik çerçeve

- Tüm deneyler kendi sahibi olduğumuz laboratuvarda (tek kullanıcılı
  kişisel makine + klon VM). LSASS/parola sökümü gibi saldırı
  senaryoları bilinçli olarak kapsam dışıdır.
- Host EDR'ı `vmware-vmx.exe`'yi PROCESS_VM_READ|WRITE ile açan bir süreç
  GÖREBİLİR — "görünmezlik" iddiası yok (bkz. README Etik not).
- Anti-cheat endüstrisinin yanıtı tespit değil yasak yönünde (Vanguard
  VM reddi, EAC/BattlEye VM yasağı); bu proje o sınırın HER İKİ
  tarafını anlamak için.
