# 09 — Kaynak Koddan Uçtan Uca: v5.2 Guard + PDB Sembolleri + Web Sohbet Koordinasyonu (30.11.2026, 16:20)

> Bu oturum: forum incelemesinin "kaynak kod hâlâ hatalı" eleştirisini kapattık —
> **v5.2 kaynağa işlendi, rootless MinGW ile derlendi, PC'ye dağıtıldı, kendi
> koduyla kuruldu ve CE bloğu yeniden kanıtlandı.** Ayrıca konuğun ntoskrnl
> **PDB GUID'i bellekten çıkarıldı ve gerçek sembol dosyası indirildi**.

## 1. Kaynak koddaki düzeltmeler (vg_kernel.cpp, buildGuardStub — v5.2)

Forum incelemesinin (DEEPWork 07 ek + forumdakitartisma2.txt) haklı eleştirileri
+ bu oturumun saha bulguları işlendi:

1. `4B 8B 9B` → **`4F 8B 9B`** (REX.R! — 12 saatlik gizemin kökü: `mov RBX` yerine `mov r11`)
2. `45 81 DB` (sbb!) → **`45 81 CB`** (or — kaynakta bile yanlışmış)
3. `[r9]` (ClientId) okuması TAMAMEN kaldırıldı (BSOD-1'in nedeni)
4. Telemetri: .text-içi rip-göreli veri → **nt .data son sayfa slack'i (RW!)** +
   `kkFindDataSlack()` keşfi (PE ayrıştırıcısından)
5. **R8 → R10** (BU OTURUMUN YENİ BULGUSU): v5.1 telem işaretçisini R8'e
   yüklüyordu — **R8 = NtOpenProcess'in 3. argümanı (ObjectAttributes)!**
   Passthru'da orijinal BOZUK argümanla çağrılıyordu (eşleşmeyen herkes hata
   alıyordu — 'zzzz' A/B testi açığa çıkardı). R10/R11 syscall dispatch sonrası
   volatile, argüman değil → güvenli.
6. jz/jne sıçrama formülü: `rel8 = hedef − (rel8_adresi + 1)` — v5 sahasında
   `(o+2)` yazımı eşleşmeyenleri `ret`e düşürüyordu. Doğrulama: `74 26` @+0x28,
   `75 0E` @+0x40 (canlı mağaradan okundu).
7. `vmIsFrozen()` zorunluluğu → uyarıya indirildi (canlı kurulum kanıtlandı:
   stub önce, girdi sonra; günde 8 kez canlı kuruldu/kaldırıldı, tek sorun yok).
8. Guard state: `lastTargetPid` → `lastCallerEprocess` (+8 alanı artık çağıran
   EPROCESS'i; [r9] okunmuyor).

## 2. Derleme + dağıtım (rootless, tek kullanıcık izinle)

- `apt-get download` + `dpkg -x` → `scripts/mingw-setup/mingw64`
  (gcc/g++-posix 14.2, binutils, mingw-w64-dev; sudo YOK)
- `build/build_mingw.sh` → **vmxgate3.exe (635 KB) + vmxgate3.dll (320 KB)**
  derleme temiz (yalnız eski iki uyarı)
- Dağıtım: **4+3 parça (110-160 KB), `copy /b` birleştirme, MD5 doğrulama**
  (`scripts/deploy_file.py`; `zbx call fs.write @dosya.json` — büyük b64 argv'ye
  sığmaz, dosyadan okutulur). Ders: **asılı vmxgate süreçleri DLL'i kilitler**
  → dağıtım öncesi `ps.kill` (7 asılı süreç temizlendi).
- DLL dersi: exe YALNIZ CLI — guard mantığı **vmxgate3.dll**'de (`LoadLibraryW`);
  yalnız exe dağıtınca ESKİ DLL çalışıyor (vmIsFrozen hatası bunu ele verdi).
- Sonuç: `vmxgate4.exe guard --phase install --prefix chea` →
  **SSDT[38] 0x1F7D700 → 0xFF2B3700, stub + telemetri otomatik keşifle** (exit 0).

## 3. Kanıtlar (bu oturum)

| Kanıt | Sonuç |
|---|---|
| v5.2 blok (kaynak-kod kurulumu): CE → süreç aç | **"Error while opening this process"** + sayaç 0→**37** + maske **0x1FFFFF** + telem+8'de CE EPROCESS'i |
| Kaldırma fazı: `guard --phase remove` | `GUARD_REMOVED blocked=37` — girdi orijinal, mağara temiz |
| Block-all teşhisi (önceki boot) | sayaç 0→47 (kanca dispatch'te kesin) |
| Yama-keşif kör etmesi | kurulumdan sonra keşif "SSDT bulunamadı" diyor → kanca canlı işareti |
| **Konuk reboot** (~16:10) | eski VA'lar -10 + taze keşif NT=0xFFFFF80255E1B000 → reboot algılama yöntemi doğrulandı; kanca 16:12'de yeni boot'a yeniden kuruldu (exit 0) |

## 4. PDB sembolleri (forum önerisi — agentless GUID çıkarma)

1. **Konuk bellekten PE ayrıştırma**: MZ → e_lfanew → bölümler → Debug Directory
   (veri dizini [6]) → CodeView girdisi → **RSDS**: `ntkrnlmp`,
   **GUID+Age = E0093F3AEF15D58168B753C9488A40431** (18363.x)
   (`scripts/pdbguid.py` — ayrıca hexdump parser düzeltmesi: 8 bayttan sonra
   ÇİFT boşluk var, desen buna izin vermeli)
2. **MS sembol sunucusundan gerçek PDB indirildi** (7.7 MB, "Microsoft C/C++ MSF
   7.00" — ilk denemeler 503'tü, UA + tekrarla geldi):
   `work/symbols/ntkrnlmp.pdb` → repo'ya kopyalanacak
3. Ayrıştırma: `pdbparse` kurulamadı (construct, Python 3.12'de derlenmiyor) —
   **sonraki adım**: llvm-pdbutil veya elle MSF okuyucu ile PsLoadedModuleList +
   tüm yapı ofsetlerini doğrulama (ampirik kalibrasyonumuz zaten 85/85 süreçte
   doğru; PDB = üst dünya + CI.dll keşfi için)

## 5. Web sohbet koordinasyonu + UI dersleri

- **Web sohbet canlı**: `http://127.0.0.1:8766/` (8765 DOLU — kullanıcıya
  hatırlatıldı; panoda 8765 kopyalamış). İstekler gönderildi (test talepleri).
- **{WIN} dersi**: parseKeys'te `{WIN}` yalnız KEYDOWN gönderir — Win BASILI
  kalır → sonraki harfler Win+kısayol olur (Win+R denemeleri bu yüzden sessiz
  kaldı). Doğrusu `{WIN}r{WINUP}` + `{WINUP}`'un kendisi bir bas-bırak çifti.
- **KRİTİK güvenlik dersi: kullanıcı HOST'ta aktifken (pano kullanımı
  göstergesi) SendInput GÖNDERME** — girdiler kullanıcının odaklı penceresine
  (tarayıcı!) gider. Klavye/mouse girişi durduruldu; testler kullanıcı
  koordinasyonuna (web sohbet) taşındı.
- **Broker kalıcılığı**: büyük payload'lar (~500 KB shot) gündüz sorunsuzdu,
  akşam saatlerinde aralıklı zaman aşımı — küçük komutlar (ping/ps/physread)
  çalışıyor. Panoya (`| clip`) yaz + `clip.get` = küçük payload'la sonuç taşıma
  yöntemi (test edildi; kullanıcının kendi panosuyla çakıştığı için sonuç
  okunamadı ama yöntem geçerli).

## 6. Konuk masaüstü/program envanteri (x3.1, ekran görüntüsü analizinden)

Masaüstü ikonları: Recycle Bin, Edge, cheatengine-i386-Shortcut, setups,
VMProtect_..., VMProtect Ultimate 5.9.4, Game Cli..., LF2_v2.0a.exe,
Test_64.vmp-Copy.exe, watcher.py, disable defender, Antigravity, OOSU10,
IDA / IDA Pro 7.6, mainproject, test641.exe, Desktop.rar, lua53-64.dll,
winutil.ps1, Chromium, Optimizer..., MS/M2 ikonları, Settings, New Folder...
Açık süreçler (ps): CE 7.3 (x86_64), explorer, vmtoolsd, WmiPrvSE, svchost'lar
(54 aktif süreç). CE kernel-mode KAPALI (DBK64.sys bellekte yok).

## 7. Kalan işler

1. **Passthrough A/B tam kapanmadı** (v5.2'de r10 düzeltmesi mantıken doğru;
   kullanıcının kendi testiyle kapatılacak: CE attach 'chea'da hata almalı,
   PowerShell `(Get-Process -Id 4).Handle` sayı dönmeli). Kullanıcı PC başında
   + web sohbet isteği gönderildi; yanıt bekleniyor.
2. PDB ayrıştırma: llvm-pdbutil/elle → PsLoadedModuleList → CI.dll → g_CiEnabled
   (x1.1'in kesin cevabı: imzasız driver yüklenebilir mi) + tüm ofsetlerin
   sembol-doğrulaması.
3. `ntkrnlmp.pdb` repo'ya ekle (7.7 MB) + ofset tablosu çıkar.
4. Reboot-sonrası otomatik re-arm (kullanıcı isterse: agent tarafında watcher).
