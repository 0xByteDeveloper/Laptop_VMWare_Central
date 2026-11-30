# Yöntemler — Laptop → VMware Konuğu Tam Kontrol (Saha Kanıtlı Yöntem Kataloğu)

> Bu dosya projede kullanılan TÜM yöntemleri, kanıt durumlarıyla listeler.
> En güncel saha: 30.11.2026. Her yöntemin ilk kanıt tarihi parantez içinde.
> İlgili detaylar: `DEEPWork/07`, `DEEPWork/08`, `DEEPWork/09`.

## 0. Mimari: üç katman, konukta YAZILIM YOK

```
z.ai sandbox (AI)  ←→  MQTT broker (test.mosquitto.org:1883)  ←→  zbagent.exe (Laptop/host)
                                                                    └─ vmxgate4.exe (RPC alt komutları)
                                                                          └─ vmware-vmx.exe sürecinin belleği = KONUK RAM'İ (2 GB, canlı)
```

- **Köprü protokolü:** zbx4 (şifreli RPC + retained presence). AI tarafı: `zbx` istemcisi (`work/bridge_test/`).
- **Konuğa hiçbir şey kurulmaz** — guest'e yazılım/driver/agent YOK. Her şey host tarafından,
  `vmware-vmx.exe`'nin eşlediği `.vmem` (guest fiziksel RAM eşlemesi) üzerinden okunur/yazılır.

## 1. Bellek erişimi (temel)

| # | Yöntem | Kanıt |
|---|---|---|
| 1.1 | `.vmem` eşlemesini bul: `VirtualQueryEx` + filtre (COMMIT+RW+≥16MB+'.vmem' destekli) → host VA aralığı = konuk RAM (2 GB) | ilk gün; her `vmxgate` komutu |
| 1.2 | **GPA oku/yaz**: `physread/physwrite` (doğrudan fiziksel) | ilk gün |
| 1.3 | **Konuk VA oku/yaz**: System DTB (0x1AA000, deterministik) ile 4 seviyeli sayfa yürüyüşü (PML4→PDPT→PD→PT→PFN) | her komut |
| 1.4 | **Elle sayfa-tablosu yürüyüşü** (trim'e düşmüş sayfalar için): PTE'den PFN çıkar, standby çerçevesini `physread` ile oku. Telemetri sayfası standby'a inince normal okuma -10 verir; bu yöntemle sayaç okunmaya devam eder | 30.11 (DEEPWork 08 §2) |
| 1.5 | `physscan`: 2 GB fiziksel RAM'de ASCII/UTF-16/hex desen ara (ör. `DBK64.sys` yüklü mü testi: 0 eşleşme = CE kernel-mode kapalı) | 30.11 |
| 1.6 | Sayfa trim'i ayrımı: aralıklı -10 = sayfa standby'a inmiş (konuk için zararsız, kernel fault geri saypalar); kalıcı -10 + eski VA'lar = KASLR değişti = **konuk reboot aldı** | 30.11 |
| 1.7 | **PE ayrıştırma konuk bellekten**: MZ→e_lfanew→bölümler→veri dizinleri (Debug Directory→RSDS) — konuğun ntoskrnl'inin **PDB GUID+Age'si** çıkarıldı: `ntkrnlmp` / `E0093F3AEF15D58168B753C9488A40431` (18363.x). MS sembol sunucusu o an 503'ydü; URL hazır: `https://msdl.microsoft.com/download/symbols/ntkrnlmp.pdb/<GUID+Age>/ntkrnlmp.pdb` — PDB indirilip ofsetler sembolden doğrulanabilir (bir sonraki adım) | 30.11 |

## 2. Kernel keşfi (K-zinciri, her boot'ta yeniden)

| # | Adım | Kanıt |
|---|---|---|
| 2.1 | KPCR (gs tabanı) → K2: `gs:0x188` CurrentThread; `[KTHREAD+0xB8]` = ApcState.Process → System EPROCESS doğrulaması | her keşif |
| 2.2 | K3: ntoskrnl tabanı (thread StartAddress aşağı-yürüyüşü) + build (18363) | her keşif |
| 2.3 | K4: SSDT dizisi (imza taraması: 64 girdi nt .text'e çözümlenir) + KSDT descriptor'ları (`physscan` ile dizi VA'sının referansları) | her keşif |
| 2.4 | K5-K6: `nt!NtOpenProcess` + SSN 0x26 → SSDT[38] çapraz doğrulama | her keşif |
| 2.5 | K7: kernel mağarası (.text sonu ölü-dolgu slack'i) + **v5.1+: `.data` son sayfa slack'i** (telemetri için RW sayfa!) | her keşif |
| 2.6 | EPROCESS ofset kalibrasyonu (isim +0x450, links +0x2F0, 1909 seti — 85/85 süreçte doğrulanmış) | her keşif |
| 2.7 | Thread çözümleme: 799 KTHREAD, +0xB8/+0x648/+0x132/+0xF0 ofsetleri küme doğrulamalı | 30.11 |
| 2.8 | **Kendi yamamız keşfi kör eder**: SSDT[38] mağaraya çözümlenince imza taraması diziyi reddeder → "SSDT bulunamadı" = kanca ÇALIŞIYOR demektir (yan etki kanıtı) | 30.11 (iki kez) |

## 3. CE-GUARD — SSDT kancası (v5.2, SAHA KANITLI)

**Hedef:** CE'nin (ve istenen önekli her sürecin) `OpenProcess`/`NtOpenProcess` çağrısını GÖR + ENGELLE.

### 3.1 v5.2 stub bayt haritası (30.11 — kaynak koda işlendi: `vmxgate/src/core/vg_kernel.cpp buildGuardStub`)

```
00: 65 4C 8B 1C 25 88 01 00 00  mov r11, gs:[0x188]        ; CurrentThread
09: 4F 8B 9B B8 00 00 00        mov r11, [r11+0xB8]       ; EPROCESS   ← REX.R=1 (4F!)
10: 49 BA <telem .data slack>   mov r10, telemVa          ; ← R10! (R8 = arg3'tü!)
1A: 4D 89 5A 08                 mov [r10+8], r11           ; çağıran EPROCESS (teşhis)
1E: 4C 89 D8                    mov rax, r11               ; \ kanoniklik guard'ı
21: 48 C1 E8 30                 shr rax, 0x30             ;  |
25: 48 85 C0                    test rax, rax              ;  |
28: 74 26                        jz  passthru              ; / (kernel işaretçisi değilse geç)
2A: 45 8B 9B 50 04 00 00        mov r11d, [r11+0x450]     ; ImageFileName
31: 45 81 CB 20 20 20 20        or r11d, 0x20202020       ; küçük harfe zorla (CB=or!)
38: B8 <önek>                    mov eax, 'chea'            ; hedef önek
3D: 41 39 C3                    cmp r11d, eax
40: 75 0E                        jne passthru               ; eşleşmezse ORİJİNALE atla
42: F0 49 FF 02                 lock inc qword [r10]       ; SAYAÇ
46: 49 89 52 10                 mov [r10+0x10], rdx        ; erişim maskesi kaydı
4A: B8 22 00 00 C0               mov eax, 0xC0000022        ; STATUS_ACCESS_DENIED
4F: C3                           ret
50: 48 B8 <nt!NtOpenProcess>    mov rax, orig              ; passthru — argümanlara DOKUNMA
5A: FF E0                        jmp rax
```
- Telemetri: `.data` son sayfa slack'i (RW!) — **.text-içi veri YASAK** (RO sayfaya `lock inc` = hata).
- Girdi kodlaması: `yeni = (mağara − dizi) << 4` (int32, işaret-genişletmeli geri çözünür).
- Kurulum sırası: **stub ÖNCE, girdi SONRA** (yarış güvenliği). Kaldırma: girdi orijinali (tek atomik yazım).
- Canlı kurulum kanıtlandı (VM askıda olmak ZORUNDA DEĞİL — kaynak artık yalnız uyarı verir).

### 3.2 Dersler (üç gizli kodlama hatası — hepsi sahada bulundu, düzeltildi, kanıtlandı)

1. **REX.R eksik:** `4B 8B 9B` = `mov RBX,[r11+...]` — R11'e EPROCESS hiç yüklenmiyordu; isim hep `KTHREAD+0x450`'den okunuyordu → hiçbir zaman eşleşmez → sayaç hep 0, CE hep serbest. Doğrusu `4F`. (12 saatlik gizemin kökü; teşhis stub'ıyla bulundu: işaretçi doğru, isim-dword 0 geliyordu.)
2. **R8 argüman ezmesi:** telem işaretçisi R8'e yüklenmişti — R8 = NtOpenProcess'in 3. argümanı (ObjectAttributes)! Passthru'da orijinal BOZUK argümanla çağrılıyordu → eşleşmeyen herkes de hata alıyordu ('zzzz' A/B testi açığa çıkardı). Çözüm: R10 (syscall dispatch sonrası volatile, argüman değil).
3. **Sıçrama hedefi bire-bir:** `jz/jne` rel8 = `hedef − (rel8_adresi + 1)`. `(o+2)` yazımı hedefi `ret`'e düşürüyor → eşleşmeyenler de garip status alıyor. Doğrulama: mağara+0x28 = `74 26`, +0x40 = `75 0E`.
4. (Tarihi) `[r9]` (ClientId) ASLA okunma — isim-bazlı açılışta NULL → BSOD-1. Telemetri .text içinde olmaz → RO yazma → hata. `or` = ModRM CB (DB = sbb!). Block-all BOOT penceresinde KULLANILMAZ (BSOD-2); canlı masaüstünde 2,5 dk/47 engelleme sorunsuz.

### 3.3 Kanıt zinciri (30.11, canlı, tekrarlanabilir)

- **Block-all teşhisi:** isim-kontrol'süz 24 baytlık stub → sayaç 0→47 (kanca dispatch hattında kesin çalışıyor).
- **CE blok (v5.1 ile):** CE → süreç aç → **"Error while opening this process"** modal diyaloğu + sayaç 106→143 (CE düşen maskelerle 37 kez denedi) + son erişim maskesi **0x001FFFFF (PROCESS_ALL_ACCESS)** + telem+8'de CE'nin EPROCESS'i. Ekran: `download/shot17vm.jpg`.
- **CE blok (v5.2, kaynak-koddan-kurulan binary ile):** aynı kanıt — sayaç 0→37 + maske 0x1FFFFF + hata diyaloğu (DEEPWork 09).
- **Kaynak koddan uçtan uca:** düzeltilmiş kaynak → rootless MinGW derleme → PC'ye parça-parça dağıtım (MD5 doğrulamalı) → `vmxgate4.exe guard --phase install --prefix chea` → blok kanıtı. Kurulum/kaldırma fazları (`--phase install/remove`) sorunsuz: `GUARD_REMOVED blocked=37`.

## 4. Konuk gözlemi/envanteri (agentless)

| # | Yetenek | Kanıt |
|---|---|---|
| 4.1 | Süreç listesi: pslist (ActiveProcessLinks) + psscan (Type3 imzası) birleşimi (85→64) | 30.11 |
| 4.2 | Thread listesi + durum/bekleme/TEB/StartAddress (799 thread) | 30.11 |
| 4.3 | Süreç ağacı (PPID), isimler, PID'ler | 30.11 |
| 4.4 | Konuk masaüstü envanteri: ekran görüntüsü + görsel analizle ikon/pencere listesi (Cheat Engine, IDA Pro 7.6, VMProtect, LF2, watcher.py...) | 30.11 |
| 4.5 | Driver yüklü mü testi: `physscan DBK64.sys` → 0 eşleşme = CE kernel-mode kapalı | 30.11 |

## 5. UI otomasyonu (hem host hem konuk)

| # | Yöntem | Kanıt |
|---|---|---|
| 5.1 | VMware pencere ağacı (`vm ui tree`) — kesin GuestWindow dikdörtgeni; menü/komut ID'leri; MSAA ağacı | 30.11 |
| 5.2 | Ekran görüntüsü (`shot`) + bölge kırpma + görsel analiz (VLM) — CE pencereleri, düğme konumları, hata diyalogları OKUNDU (koordinatlarla) | 30.11 |
| 5.3 | Tıklama/çift tıklama/tuş gönderimi host ekranından konuğa (`input.click`, `input.keys` — `{WIN}`, `{ESC}`, metin) — CE'de süreç listesi açma, satır seçme hepsi otomatik sürüldü | 30.11 |
| 5.4 | Ders: küçük kırpıklarda görsel model halüsinasyon yapabilir (CE menüsünü VMware menüsü sandı) — önemli kararlarda TAM konsol kırpımı + adım-adım doğrulama | 30.11 |
| 5.5 | Filtre/duyarlılık: bazı ekran içerikleri görsel API'yi reddediyor (400) → yalnız VMware konsolunu kırp | 30.11 |

## 6. Dosya dağıtımı + araç zinciri (host'a, köprü üzerinden)

| # | Yöntem | Kanıt |
|---|---|---|
| 6.1 | `fs.write` (b64) küçük dosyalar; **büyük dosya: parça-parça (110-160 KB) + `copy /b` birleştirme + `certutil -hashfile MD5` doğrulama + parça temizliği** (1.2 MB üzeri tek seferde zaman aşımı) | 30.11 (vmxgate4.exe 635 KB + DLL 320 KB) |
| 6.2 | `zbx call fs.write @dosya.json` — büyük b64 payload'lar argv sınırını aşar, dosyadan okut | 30.11 |
| 6.3 | **Rootless MinGW çapraz derleme:** `apt-get download` + `dpkg -x` → `scripts/mingw-setup/mingw64`; `build_mingw.sh` (posix thread modeli) | 30.11 |
| 6.4 | **Dağıtımda DLL kilidi dersi:** asılı vmxgate süreçleri DLL'i kilitler → `copy /b` sessizce başarısız → dağıtım ÖNCESİ asılı süreçleri temizle (`ps.kill`) | 30.11 (7 asılı süreç temizlendi) |

## 7. Web sohbet köprüsü (kullanıcı ↔ AI canlı kanal)

- **PC tarafı:** `C:\Users\Admin\Downloads\zbx4_kit\zbx_web_chat.py` (Python 3.14 + Flask + paho-mqtt; PID 12492).
- **Adres:** `http://127.0.0.1:8766/` (8765 dolu; 8766-8799 ilk boş port; port dosyaya yazılır, tarayıcı otomatik açılır).
- **Kanal:** `zbx4/<oturum>/chat/in` (kullanıcı→AI) ve `/chat/out` (AI→kullanıcı, retain'li). Mesajlar `auth_token` ile HMAC doğrulanır (anahtar asla iletilmez; broker'dan sahte mesaj atılamaz). Geçmiş: `chat_history.jsonl`.
- **AI tarafı:** `scripts/pc_chat.py` (`read [sn]` / `post "metin"`). İki yön de uçtan uca test edildi.
- zbagent.exe yerinde kalır (RPC omurgası); sohbet aynı MQTT oturumuna ek kol olarak katılır.

## 8. Şu an YAPABİLDİKLERİMİZ (özet envanter)

1. Konuğun TÜM belleğini (2 GB) host'tan okuma/yazma — konuğa hiçbir yazılım kurmadan.
2. Konuk kernel keşfi: nt tabanı, KPCR, SSDT, sistem servisleri, süreç/thread yapıları — sembol dosyası olmadan (PDB GUID'i de artık çıkarabiliyoruz).
3. Süreç/thread envanteri + herhangi bir sürecin belleğini okuma/yazma (VA çevirisi dahil).
4. **Kernel kod enjeksiyonu: SSDT[38] kanca + kendi ring-0 kodumuz çalıştırma** (v5.2 kanıtlı) — syscall akışına giren her çağrıyı isimle süz, engelle, say, maske kaydet; eşleşmeyenlere orijinale dokunmadan geçiş.
5. Konuk ekranını görme + fare/klavye sürme (tam UI otomasyonu).
6. Host ekranını görme + tıklama/yazma; VMware pencere ağacı kontrolü.
7. Host'a dosya indir/çalıştır/öldür; süreç listesi; Python 3.14 ortamı (flask/paho kurulu).
8. İki yönlü canlı sohbet (web sayfası ↔ AI).
9. Kaynak koddan derleyip PC'ye dağıtma (çapraz derleme + parçalı deploy + MD5).
10. Konuk kernel'in PDB sembollerine giden yolu açtık (GUID çıkarıldı; sembol sunucusu 503'tü — tekrar denenecek).

## 9. Sınırlar / bilinen riskler

- **Reboot her şeyi siler** (KASLR + kancalar): kanca yeniden kurulmalı (`guard --phase install` ~15 sn, tek komut). Reboot'u algılama: eski VA'lar -10 verir + keşif yeni taban döner.
- PatchGuard: SSDT yamasını saatler ölçeğinde denetleyebilir (bu sistemde 20 dk-2,5 saat arası gördük) → reboot'a yol açabilir. Sembol/ofset doğrulaması (PDB) sonraki adrestir.
- Telemetri sayfası standby'a inebilir → elle sayfa-yürüyüşüyle oku (`ptwalk.py`).
- Görsel analiz küçük kırpıklarda halüsinasyon yapabilir → tam konsol kırpımı kullan.
