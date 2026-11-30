# CE-GUARD — Konuktaki OpenProcess'i host'tan yakala & engelle (x3)

## Ne yapıyor?

VMware içindeki Windows 10'da bir program (ör. Cheat Engine) bir süreç
açmaya çalıştığında (`OpenProcess` → `NtOpenProcess` syscall), bu çağrı
**host'tan, konuğa hiçbir şey kurmadan** yakalanır ve
`STATUS_ACCESS_DENIED` ile reddedilir. Hangi programın çağırdığı
(EPROCESS adı), hangi PID'yi açmaya çalıştığı ve istediği erişim
maskesi host konsolunda canlı gösterilir.

Bu, anti-cheat/EDR dünyasındaki SSDT-kanca tekniğinin araştırma amaçlı
küçük bir uygulamasıdır: yama host Ring-3'ten yazılır, yürütme konuğun
Ring 0'ında (syscall dispatch bağlamında) olur.

## Nasıl çalışıyor? (keşif zinciri — hepsi RAM'den, PDB yok)

```
[0] KERNEL CR3   self-referans PML4 taraması; nt başlığını eşleyen tablo
                 (KPTI'da System+0x28 gölge tablo olabilir!)
[1] nt tabanı    fiziksel PE başlık taraması (4-32MB imaj) + slot-0x1F0
                 phys→VA + NtOpenProcess EXPORT doğrulaması
[2] SSN          nt!ZwOpenProcess stub'ından "B8 imm32" (mov eax, SSN)
[3] SSDT dizisi  nt imaj sayfalarında 64 girdilik dizi imzası
                 (her girdi nt .text'e çözümlenir) + ALTIN DOĞRULAMA:
                 SSDT[SSN] çözümü == nt!NtOpenProcess export VA'sı
[4] Mağara       nt .text sonu ölü-dolgu boşluğu (stub için)
[5] Stub         gs:[0x188] → KTHREAD → +0xB8 → EPROCESS → ad kontrolü
                 ("chea" öneki = cheatengine*) → log + ACCESS_DENIED
[6] Kanca        SSDT[SSN] tek qword = stub'u gösterir (atomik yazma)
```

## Kullanım

```text
:: TEK KOMUT (önerilen): askıya al → kur → devam → MessageBox → izle →
:: süre sonunda kaldır → devam
vmxgate3.exe guard --dur 180 --prefix chea

:: parametreler:
::   --dur 180     engelleme penceresi (saniye). Süre sonunda otomatik
::                 SSDT orijinaline döner, mağara temizlenir.
::   --prefix chea çağıran süreç adı ön eki (küçük harf, min 4 karakter).
::                 "chea" → cheatengine-x86_64.exe, cheatengine*.exe hepsi.
::   --all         ad filtresiz TÜM NtOpenProcess çağrılarını engelle
::                 (sistem kararlılığını bozar — yalnız deney için)
::   --vmx <yol>   VM'in .vmx yolu (verilmezse .vmem yolundan çözülür)
```

Akış:
1. VM `vmrun suspend` ile askıya alınır (canlı yamada bayat sayfa yarışı
   riski — v1.4 disiplini).
2. Keşif zinciri çalışır (yukarıdaki [0]-[4]), kurulum yapılır.
3. VM devam ettirilir.
4. **HOST EKRANINDA MessageBox**: "CE-GUARD AKTİF! Konuk Windows'ta
   NtOpenProcess engellemesi 3 dakika boyunca aktif..." (MessageBoxTimeoutW
   ile süre sonunda kendiliğinden kapanır).
5. Bu sırada konukta Cheat Engine ile bir süreç açmayı denersin:
   Cheat Engine "Failure opening the process / erişim reddedildi" görür.
   Konsolda engellenen deneme sayacı canlı artar:
   `[ 45 sn] engellenen deneme: 3 (son hedef PID: 1234, erişim: 0x1FFFFF)`.
6. Süre bitince: tekrar askı → SSDT orijinaline döner (doğrulamalı) →
   mağara sıfırlanır → devam. Toplam istatistik özetlenir.

## Teknik detaylar

- **Stub (x64, elle derlenmiş, ~104 bayt):**
  çağıranı `gs:[0x188] → KTHREAD+0xB8 → EPROCESS+0x450` (ad ofseti
  canlı kalibrasyonla bulunur) üzerinden bulur; adın ilk 4 karakteri
  önek eşleşirse telemetriye yazar (`lock inc` sayaç + hedef PID +
  erişim maskesi) ve `STATUS_ACCESS_DENIED (0xC0000022)` döner;
  eşleşmezse orijinal `nt!NtOpenProcess`'e atlar (sistem çalışmaya devam
  eder). Hiçbir kayıt stack'e dokunmaz, kilit yok (yalnız lock xadd/inc).
- **Güvenlik:** kurulum/kaldırma yalnız askılı VM'de; SSDT geri yazma
  sonrası geri okuma doğrulaması yapılır; kaldırmada SSDT girdisinin
  hâlâ stub'a işaret ettiği kontrol edilir (VM reboot edildiyse
  dokunmaz). Guard durumu `vmxgate_guard.state` dosyasında tutulur.
- **Ajan izi:** konukta tek iz = mağaradaki ~104 bayt stub (reboot'ta
  yok olur). Hiçbir süreç/thread/dosya/sürücü oluşturulmaz.

## v1.6.1 (30.11.2026 gece) — CE neden yakalanmıyordu?

**Kullanıcı raporu:** "CE ile sürekli süreç seçiyorum ama 0 tespit." 
**Teşhis (RAM kanıtlı):** kanca canlı ve doğruydu (SSDT girdisi + stub baytları
+ çağıran zinciri CE için bayt bayt doğrulandı: EPROCESS+0x450 = "chea").
Konuk RAM'inde `dbk64` (x8) ve `cedriver` (x45) physscan eşleşmesi: **CE 7.3
yönetici olarak çekirdek sürücüsüyle (cedriver64/DBK64) OpenProcess yapıyor**
→ `NtOpenProcess` syscall'i hiç gerçekleşmiyor → user-mode SSDT kancası
doğal olarak göremiyor. CE'yi yakalamak için CE Ayarlar → System →
"Use kernel mode OpenProcess" kapalı olmalı (veya sürücü kaldırılmalı).

v1.6.1'de düzeltilen 3 hata: (A) stub data bloğu 0x90 yerine 0 ile init;
(B) monitor/status/remove fazlarında System DTB hazırlanmıyordu (sessiz
okuma başarısızlığı — status hep 0 basıyordu); (C) **blockAll stub'ında jmp
hedefi lea r10'nun ortasına düşüyordu → lock inc [r10] stub'ın kendi kodunu
bozuyordu → ikinci çağrıda BSOD (konuk bir kez bu yüzden düştü)**. Ayrıca
remove fazı bağımsız süreçte çalışacak şekilde CLI tarafına alındı.

## Bilinen durum / sınırlar

- **v1.6 (30.11.2026): UÇTAN UCA CANLI KANITLANDI.** Win10 1909 (18363.418)
  konuğunda kurulum gerçekleşti: `SSDT[0x26] @0xFFFFF80704639D58 (4 bayt girdi):
  0x1F7D700 -> 0xFF2B3700 (stub 0xFFFFF80704565030)`, telemetri okunuyor.
- v1.5'in canlıda takılmasının kök nedenleri (v1.6'da düzeltildi):
  1. **SSDT girdileri 4 bayttır** (Win10 x64: `movsxd r11, dword [r10+rax*4];
     sar r11,4`), 8 baytlık okuma/yazma asla eşleşmezdi ve komşu girdiyi
     bozardı. v1.6 hem keşfi hem yamayı genişliğe göre yapar (4 önce, 8 yedek);
     4 baytlık ofset **işaretlidir** (mağara dizinin altındaysa negatif delta
     geçerli — işaret-genletmeli geri çözüm doğrulanır).
  2. **18363'te `KeServiceDescriptorTable` EXPORT EDİLMEZ**; KSDT-export
     çapraz doğrulaması bu yüzden başarısızdı. v1.6'da asıl doğrulama ALTIN
     kontrol: `SSDT[SSN]` çözümü == `nt!NtOpenProcess` export VA'sı.
  3. Ek bulgu: bu derlemede `KiSystemServiceRepeat` içindeki `lea r11` bir
     KSDT işaretçisi değil, `jmp r11` için bir kod etiketi yükler; gerçek
     tablo `mov r10,[rbx+0x90]` ile thread'den gelir. Statik-lea varsayımı
     bu derlemede yanlış çıkar.
- Keşif zincirinin [0]-[2] adımları canlı kanıtlanmıştı; v1.6 ile SSDT dizisi
  + kurulum + telemetri de canlı kanıtlandı (yukarıdaki değerler).
- Yalnız kendi laboratuvarınızdaki VM'lerde kullanın (bkz. Etik not).
- Kernel-mode çağıran araçlar (ör. CE'nin kendi sürücüsü) SSDT
  düzeyinde engellenmez — user-mode OpenProcess hedeflenir.
