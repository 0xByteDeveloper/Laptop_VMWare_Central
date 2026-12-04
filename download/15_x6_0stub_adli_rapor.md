# x6 "SÜREÇ BİLE ÇEKMİYOR" → "0 STUB" Uzaktan Adli Raporu (02.12, v2.7 → v2.9.3)

## Bugün uzaktan (zbx4 MQTT köprüsüyle) çözülen 3 katman

### Katman 1 — "süreç bile çekmiyor" (v2.7 ile ÇÖZÜLDÜ ✓)
- **Kök:** Dünkü vmx çöküşü yetim .vmem'ler bıraktı (`Clone of Admib-d195f1ed.vmem` + uuid.bios adlı
  `564d3ff8-....vmem`). Kontrolcünün VM durunca otomatik DOSYA modu o .vmem'i RW eşleme ile açık
  tuttu → VM açılışında VMware paging file'ı oluşturamadı: vmware-0.log kanıtı
  `[msg.mainMemWin32.createFileNamed] Could not create paging file (...) being used by another process`
  → `MainMem: Opened paging file, 'UNNAMED'` → anonim bellek → motor .vmem bölgesi bulamadı.
- **Onarım (uzaktan yapıldı):** UI kapat → yetim .vmem'ler sil (Snapshot1 HARİÇ) → VM temiz çevir →
  yeni .vmem oluştu → `baglanti: canli` + 59 süreç 0.3 sn.
- **Kod:** v2.7 `uiEngineDetach()` — vmrun güç fiilinden önce .vmem tutamacı bırakılır.

### Katman 2 — SSN taraması 0 stub, 17 okuma hatası (v2.8 ile KISMEN)
- 64KB'lık tek `vgReadVirt` çağrıları düşüyordu → `rdVPages()` (tek sayfayı aşmayan parçalar).
- Sonuç: hata sayısı 17 → 143 sayfa düzeyine indi (asıl kök göründü).

### Katman 3 — GERÇEK KÖK: konuk sayfaları PTE=0 (v2.9/v2.9.2/v2.9.3)
- **Kanıt (uzak nokta testleri + PTE ham dökümü):**
  - `0x7FFE0000` (KUSER_SHARED_DATA) OK; ntdll BASE sayfası **MZ OK**;
    **bitişik** .text sayfası FAIL.
  - `[tani text-bas] PML4E=0A0000004634D867(1) PDPT=0A0000003EFD8867(1) PD=0A00000047E59867(1,PS=0) PTE=0000000000000000`
  - Yani 4 seviye yürüyüş sağlam; .text sayfasının PTE'si **ham 0 = demand-zero: süreç o sayfaya
    hiç dokunmamış** (veri RAM'de yok — okunmaz). Başlık sayfasının PTE'si `0x8100000005687005` = geçerli.
- **Motorun yürüyüşü P=1 ister**; geçiş (T=1) ve prototip sayfaları reddediyor → v2.9 kendi
  `awVa2Gpa` yürüyüşü + `rdV/wrV` motor-önce/yedek-sonra.
- **v2.9.2:** (a) SSN taraması hedef 0 stub verirse **sistem süreci dtb'leriyle** (csrss/lsass/...)
  AYNI .text VA aralığını yeniden tarar (ntdll bazı boot başına sabit — stub sayfaları sistem
  süreçlerinde daima eşili); (b) `hjRun` STACK CAVE yedeği (bölüm sonu mağaraları PTE=0 olursa
  kodu RSP-0x800, veriyi RSP-0x400 altına yazar, probe ile resident doğrular).
- **v2.9.3 (son):** çok-dtb aday probe'u `.text` başına değil **KUSER_SHARED_DATA'ya (0x7FFE0000)**
  yapılır — önceki probe .text'in PTE=0'lık sayfasını okuduğu için hiç aday seçilemiyordu
  (18:26 koşusunda "yeniden taraniyor" satırı hiç düşmedi — kök bu).

## Son koşum (18:32, v2.9.3 DAĞITILDI + TEST EDİLDİ)
- `[x6] ntdll.dll .text yeniden taraniyor: csrss.exe dtb 0xB149000 (hedef .text PTE=0)` ✓ probe düzeltmesi çalıştı
- ANCAK csrss da `0 desen, 110 okuma hatasi` verdi → SSN hâlâ 0, `VirtualAlloc hijack rc=1`.
- **Yeni bulgu:** stub bloğu csrss'de de düşüyor → sorun süreç-seçimi değil; konukta bellek baskısı
  altında stub sayfaları geçiş/pagefile durumunda olabilir. Sonraki adımlar (bir sonraki oturum):
  1. `awPteDiagLog`'u csrss dtb'siyle text-bas + BİR STUB VA'sı (textStart+0x9F000 civarı) için çağır
     (PTE'yi ham gör: P=0 T=0 mı, pagefile mı, yoksa gerçek 0 mı).
  2. Yeniden deneme döngüsü İLK aday 0 verirse SONRAKİ adayları da densin (şu an csrss'de duruyor —
     dwm/winlogon/lsass sırayla denensin; kod `found=true` sonrası pası kapatıyor).
  3. Pratik yaklaşımlar: konukta Test_64 yerine ağır syscall yapan bir işlem başlatmak (PowerShell
     döngüsü, not defteri açmak) ya da VM'i 2GB yerine daha rahat bellekle koşmak.

## ÇÖZÜM (02.12 20:00, v2.9.6 — kök bulundu ve sahada kanıtlandı)

**18363 (1909) stub yerleşimi** (csrss'den ham bayt dökümü, 0x7FFB2BABC0B0):
```
4C 8B D1                  mov r10,rcx
B8 <SSN:4B>               mov eax, SSN
F6 04 25 08 03 FE 7F 01   test byte [0x7FFE0308], 1     ← KVAS testi (1903+ EKLENDİ!)
75 03                     jne +3
0F 05                     syscall                        ← +18'de (eski desen +8'de arıyordu!)
C3                        ret
CD 2E  C3                 int 2Eh; ret                   ← KVAS yolundaki alternatif giriş
```
Eski desen `0F 05`'i SSN'den hemen sonra (+8) arıyordu → **1903-öncesi format** → 18363'te
**imkânsız 0 eşleşme** (her süreçte, sayfa durumundan bağımsız — günün "PTE=0/geçiş" bulguları
gerçek ama İKİNCİL'di). Düzeltme: `0F 05 C3` +8..+20 penceresinde.

**Saha kanıtı (19:52/19:56):** `[x6] SSN haritasi: 463 syscall stub` — Test_64, csrss VE dwm
dtb'leriyle doluyor. Aynı koşuda dwm'de **13 syscall-doğrulanmış KTRAP frame** bulundu
(`b=0F 05`, ntdll/win32u) ve **hijack tur-1 uçtan uca koştu** (frame yaması + resume + sonuç okuma).

**Kalan iki nokta (v2.9.10'da tanıları hazır):**
1. `VirtualAlloc = 0x0` (dwm, 19:56): seçilen thread muhtemelen uyanmadı (sonsuz park).
   v2.9.10 **uyandı-denetimi** ekler: resume sonrası ripSlot okunur — "HIÇ UYANMADI" ise
   frame seçimi isim çözümlemesiyle uyanır parklara (tier-0) yönelir; "uyandı" ise shellcode hattı incelenir.
2. **Test_64 çökmüş/askıda:** tek frame'i `rip-2 = CC CC` (int3 istisnası). Konukta
   Test_64 **kapatılıp yeniden açılmalı** (taze süreç = temiz syscall parkı).
3. Motor (vmxgate3, kapalı-kaynak) **UI yeniden başlatınca dtb yakalaması flaky**: 20:02/20:07'de
   süreç taraması OK ama dwm kullanıcı-uzayı okumaları düştü (19:52 yakalaması iyiydi).
   Çare: UI'yi kapat-aç (yakalama düzelene dek; 19:52 oturumu kanıt: iyi yakalamayla her şey koşuyor).

## Kullanıcının 5 dakikalık elle testi (v2.9.10 ile)
1. `ControlManager_v2.9.10_paket.zip` içeriğini UI kapalıyken `C:\ZaiBridgeFolder\ControlManager` üzerine çıkar.
2. Konukta **Test_64'ü kapat, yeniden aç** (eski örneği int3'te asılı).
3. UI'yi başlat → x2'den Test_64'ü seç → x6 → Yol 2 → KUR.
4. Beklenen: `SSN haritasi: 463 stub` → `[hj5] SECIM: ... name='NtDelayExecution/MsgWait...'` →
   `VirtualAlloc = 0x7FF...` (0x0 DEĞİL) → `x6 YOL 2 KURULDU` → canlı akışta satırlar.
5. Okumalar tümüyle düşerse (motor yakalaması flaky): UI'yi bir kez kapat-aç, tekrar KUR.

## Bugünkü uzak tanı zinciri (özet)
- `/api/g/read` nokta testleri (KUSER/MZ/.text) + PTE ham dökümü (`awPteDiagLog`)
- AOB tarayıcı `mod:` filtresiyle `4C 8B D1 B8` taraması → 469 isabet → stub bloğu .text+0x9B000
- Stub'ın 48 baytı okundu → KVAS testi keşfedildi → desen düzeltildi
- `[hj5]` tanı aynaları (KTRAP tarama/aday/SECIM) + uyandı-denetimi

## Uzak kontrol (hâlâ açık)
- zbx4 köprüsü: `python3 /home/z/my-project/scripts/zbxctl4.py sh "..."` (MQTT, session
  1d252ea8be30) — ntfy günlük kotası dolu.
- Uzaktan dağıtım: `python3 /home/z/my-project/scripts/deploy_v292.py` (parça-parça + MD5 +
  boyut doğrulamalı, devam ettirilebilir; kaynak yolunu bin/ControlManagerUI.exe'e çevir).
- Log okuma: `readring.py` (UI /api/log halkası → tmp dosya → fs.read) veya `readlog.py`.
- NOT: 18:38'de vmrun suspend bir kez asıldı (vmx teardown kilitlendi; vmrun öldürüldü, op
  v2.6 güvenlik kuralıyla kendini iptal etti, VM checkpoint'ten sorunsuz devam etti — prosedür
  sağlam; olursa aynı kurtarma yeterli).

## FİNAL DURUM (02.12 20:45, v2.9.14) — zincir tek halka kala tamam

**Kanıtlanmış çalışan halkalar (explorer.exe hedefi, 20:27-20:45 sahaları):**
1. SSN haritası: **463 stub** (KVAS desen düzeltmesi)
2. KTRAP taraması: 2048 MB, **33-35 doğrulanmış frame** (`b=0F 05`, ntdll/win32u)
3. Seçim + isim çözümü: `NtUserMsgWaitForMultipleObjectsEx` / `NtUserPeekMessage` (tier-0)
4. Hijack tur-1: frame yaması + uyanma (`uyandi-denetimi: slot degisti`)
5. Shellcode koşuyor: `marker=0x600DCAFE (SHELLCODE KOSTU)`
6. **VirtualAlloc gerçek sayfa döndürüyor: 0x2890000 / 0x28A0000 / 0x28B0000**
   (v2.9.12 demand-zero dokunuşu: çağrı sonrası `[rax]=1` → konukta materialize)
7. Hijack tur-2 (NtSetInformationProcess) tamamlanıyor: `[9] TRAP FRAME YAMASI ... OK`

**Tek kopuk halka — sayfaya hdr+stub yazımı:**
- 20:33/20:39: "sayfa yazilamadi" AMA canlı okumada sayfada **'CAMW2'+stubVa var** →
  motorun dosya-modu görünümü taze materialize sayfayı göremiyor (PTE önbelleği bayat)
- v2.9.14: kısa canlı pencerede yazma denendi → **`vgInit cagrilmamis`** (motor,
  awResumeCycle sonrası live-init tamamlanmadan yazdık) → yazım düştü
- **SONRAKİ DERS (v2.9.15):** canlı pencerede yazmadan ÖNCE motorun live-init'i
  bitmesini bekle/doğrula (vgInit sonrası kısa bekleme + tek vgReadVirt denemesiyle
  motor hazır denetimi; hazır değilse ~1 sn bekle, tekrar dene)

**Hedef notları:** dwm örnekleri UAC/masaüstü geçişlerinde ölür (pid 988→2416→3872) —
**explorer.exe (pid 3300) kararlı hedef**. Test_64 çökmüş (int3) — yeniden başlatılmalı.
UI restart sonrası ilk op kötü yakalamaya denk gelebilir — UI'yi kapat-aç, tekrar dene.

## Dosyalar
- ControlManager_v2.9.14_paket.zip — en güncel (canlı-pencere yazımı; motor-init dersiyle)
- Repo 377476e push'lu — tüm kaynak + tam adli zincir commit mesajlarında

## ControlManagerPRO (02.12 22:00-22:30) — UI'siz/OP'süz araç SAHADA ÇALIŞIYOR

Kullanıcı istemi: "OP olayını kaldır — OP olmadan API takibi; UI ve HTML olmadan
ControlManagerPRO; full kontrol sende." → `ControlManagerPRO.cpp` (tek çeviri
birimi: ControlManagerUI.cpp'in tüm v2.9.x sertleştirilmiş motoru + konsol main).

**Komutlar:** `vm ps kinfo mods read pread write aob ssncache install poll watch
call remove`. Kurulum TEK askı penceresi; **okuma TAMAMEN CANLI (askı YOK)**.
PC'ye yükleme: takas/RESTART YOK (yeni dosya: `C:\ZaiBridgeFolder\ControlManager\
ControlManagerPRO.exe`), arka planda `Start-Process` + `pro_out.txt/pro_err.txt`.

**Saha kanıtları (explorer pid 3300):**
- 21:28 `pro install 3300` — TAM KURULUM: 463 SSN + 34-35 doğrulanmış frame +
  `NtUserMsgWaitForMultipleObjectsEx` parkı + `marker=0x600DCAFE (SHELLCODE KOSTU)`
  + `VirtualAlloc=0x2AC0000` + `hdr=OK stub=OK` CANLI doğrulama +
  `KPROCESS+0x2D0=0x2981000` (pread fiziksel kanıt) + pro_state.txt yazıldı.
- 21:32 `pro read 3300 2980000` — sayfa CANLI okunuyor: `CAMW2`+stubVa+ringVa ✓.

**Bugün düzeltilen GERÇEK motor/ürün hataları:**
1. `awBuildSsnMap` aday pas'ları bölüm çözümünü HİÇ yapamıyordu (`pass==0` koşulu
   hedef dtb'yle bir kez; hedefin header sayfası guest-pagefile'a kıpılınca tüm
   kurtarma pas'ları sessizce boşa düşüyordu) → her pas'ta o pasın dtb'siyle çöz (v2.9.21).
2. Paylaşımlı ntdll sayfaları: csrss'in çalışma kümesinde SICAK, explorer'ın
   görüntüsünde PAGEFILE — export/v2pOK çoklu-dtb yedeği.
3. Motor yanlış-negatif yazımı: .vmem'e YAZAR ama hata döner → resume sonrası
   CANLI doğrula; canlı yazım imkânsız (motor canlı modu read-only).
4. Demand-zero çift-dokunuş (+0x1000 stub sayfası), motor-hazır-bekleme (vgInit
   yarışı), hata yollarında resume (VM askıda kalmasın).

**KALAN (dürüst):**
1. **writeIdx=0** — callback TETİKLENMİYOR: KPROCESS+0x2D0 işaretçisi fiziksel
   olarak yerinde ama kernel ek bayrak/doğru ofset istiyor (muhtemelen +0x2D0
   18363'te yanlış alan). **Çözüm tarifi (install2 — kodlanmadı):** hedefin
   thread'i HİÇ gerekmez — explorer (kendinden uyanan) üzerinden 6 tur:
   probe/cave → `OpenProcess(0x1FFFFF,0,hedef)` → `VirtualAllocEx(64K RWX)`
   → `WriteProcessMemory` (sayfa parçaları) → **`NtSetInformationProcess(hedef-
   handle, 0x28, {Version=0,Reserved=0,Callback=stub}, 16)`** — kernel doğru
   ofset+bayrağı kendisi kurar (awEmitDualCall 5-6 arg destekli; caveForce ile
   aynı mağara; WPM demand-zero'yu kernel içinde çözer).
2. Test_64 (pid 2868) hijack edilemez durumda: tek frame'i kendi kodunda
   `rip-2=00 00` (syscall parkı yok). Konsol uygulamaları için keybd_event
   uyandırma halkası eklendi (odak penceresi şart) — install2 bunu tamamen gereksiz kılar.
3. Explorer'ın parklı thread yığın sayfaları da kıpılınca frame taraması 0 aday
   — taze hedef veya install2 gerekir.

**Dosyalar:** `ControlManagerPRO_v2.9.25_paket.zip` (PRO+UI+CLI+vmxgate3) ·
repo `6b6b546` push'lu · scripts/: build_pro.sh deploy_pro.py pro_out.py pro_fix.py

## 03.12 oturumu — install2 (hedef thread GEREKMEZ) + mekanizma kanıtı

**Kodlanan:** `pro install2 <pid>` — kurulumun TAMAMI API üzerinden, kendinden-uyanan
yardımcı süreç (sihost/explorer) hijack'iyle 6 tur: probe/mağara → `OpenProcess(0x1FFFFF,0,hedef)`
→ `VirtualAllocEx(64K RWX hedefte)` → `WriteProcessMemory`(sayfa parçaları) →
`NtSetInformationProcess(handle, 0x28, {0,0,stub}, 16/24/8)` — kernel doğru ofset+bayrağı
kendisi kurar. Konsol/meşgul/çökmüş hedef fark etmez. + `pro launch <pid> <exe>` (WinExec).

**SAHA KANITLARI:**
1. **turB (06:41): OpenProcess handle = 0x1408** — probe→mağara→hijack→uyan→API çağrısı→
   sonuç okuma ZİNCİRİ uçtan uca ÇALIŞIYOR.
2. **pro launch (07:02): WinExec(mspaint)=33 BAŞARILI — mspaint konukta BAŞLATILDI +
   ÇALIŞIYOR (pid 3516)** — "arkaplanda program başlatma" (full kontrol) kanıtlandı.

**Saha dersleri (hepsi koda işlendi):**
- **ACG bulgusu:** explorer'da `VirtualAllocEx(RWX)=NULL` — ProcessDynamicCodePolicy
  (yeni yürütülebilir sayfa engelli). Mevcut .text-mağara hijack'i ACG'den etkilenmez;
  ACG'li hedeflere kurulum için stub mevcut RX sayfaya (ntdll .text sonu gevşetme
  mağarası) .vmem düzeyinde yazılmalı (sonraki adım).
- **Uyanma flaky:** girdi-bekleyen GetMessage parkları 8 sn'de uyanmaz → her tur
  3 deneme taze-frame yeniden seçim (timer/DelayExecution parkları ms'lerde uyanır).
- Sihir ön-doldurma (0x600DF00D): "koşmadı" ≠ "koştu+NULL" ayrımı (WPM BOOL=1 kesin kontrol).
- hj7 doğrulama yürüyüşçü yedeği (bayat motor önbelleği yanlış-negatifi); pro_vmx.txt
  kalıcı VM yolu + askıda kalınca otomatik devam; yardımcı sırası sihost önce.
- Sandbox yenilenmesi: mingw başlıkları debs'ten geri çıkarıldı; repo GitHub'dan
  (FETCH_HEAD) geri yüklendi; paho-mqtt yeniden kuruldu.

**KALAN (dürüst):** install2 mspaint (pid 3516) koşarken oturum kapandı — sonucu
`C:\ZaiBridgeFolder\ControlManager\pro_out.txt`'ten oku; başarılıysa `pro poll`/`pro watch`
ile canlı API akışı. Explorer→mspaint OpenProcess NULL tuhaflığı: sihost yardımcısıyla
yeniden dene (v2.9.34'te varsayılan). Push: GitHub dalı `main-v2934` (ana tarih
`main`'de korunuyor).

## 03.12 oturum 2 — zincir turE'ye kadar SAHADA KANITLI + SeDebug bulgusu

**Zincirin saha durumu (mspaint pid 5036 hedefi, v2.9.37 koşusu):**
```
turB: OpenProcess handle = ...               ✓ (önceki kanıt)
turC: VirtualAllocEx sayfa = 0x219CFF50000  ✓ — 64K RWX SAYFA HEDEFTERE AÇILDI
      (mspaint ACG'siz — explorer'daki ACG engeli yok)
      sayfa icerigi: stub 80 B (hdr/stub/ring VA'ları) ✓
      magara yazimi: hdr=OK stub=OK info=OK ✓
turD: WPM(hdr) sonuc = 1                     ✓ — WriteProcessMemory BAŞARILI (BOOL=1)
turE: WPM(stub) ✓ (geçti)
turF[1]: NtSIP(16B) NTSTATUS=0xC0000061 — STATUS_PRIVILEGE_NOT_HELD ← TANI
turF[2]: NtSIP(24B) NTSTATUS=0xC0000004 — INFO_LENGTH_MISMATCH (16B düzenin DOĞRU olduğunu kanıtlar)
```
**Sonuç:** kurulum zincirinin TAMAMI çalışıyor; tek eksik **SeDebugPrivilege**
(başka sürece instrumentation callback kurmak için yardımcı token'ında
etkinleştirilmeli — kernel NtSIP reddi 0xC0000061).

**v2.9.38 düzeltmesi (kodlandı, derlendi, PC'de):** turF artık 3-çağrılı
shellcode: `OpenProcessToken((HANDLE)-1, TOKEN_ADJUST_PRIVILEGES)` →
`AdjustTokenPrivileges({SeDebugPrivilege, LUID=20, SE_PRIVILEGE_ENABLED})` →
`NtSIP(handle, 0x28, 16B-bilgi, 16)`. LUID sistem sabiti olduğundan
LookupPrivilegeValue gerekmedi. TOKEN_PRIVILEGES yapısı mağara +0x70'e
turD penceresinde yazılıyor.

**Bu oturumun saha dersleri (koda işlendi):**
- v2.9.36: **tamponsuz stdout** — yönlendirilen çıktıda "123 baytta takıldı"
  yanılsaması: akış ASLINDA KOŞUYOR (bugünün en pahalı yanılgısı — iki koşuyu
  boşuna öldürdüm). `setvbuf(stdout/stderr, _IONBF)`.
- v2.9.37: suspend 3-deneme — resume'un hemen ardından vmrun suspend
  "Unknown error" VEREBİLİR (vmx resume tasfiyesi bitmemiş) ama VM YAŞAR;
  8-12 sn bekleyip tekrar deneyince geçiyor.
- v2.9.35: frame kuruması da yeniden denenebilir (parklı thread yığıtları
  soğur; konuk 5 sn koşturulunca zamanlayıcılar yığıtlarına dokunup taze
  frame üretir).
- **VM kurtarma reçetesi:** `.vmss`+`.vmem` checkpoint ÇİFTİDİR — biri tek
  başına silinirse vmx her start'ta "resume operation to fail" ile ÖLÜR
  (bugün d195f1ed çiftini bozduk: 5+ boot denemesi çöktü). Çözüm: yetim
  ikiliyi birlikte sil + `revertToSnapshot 'zbx-memscan'` + temiz disk boot
  (tools 'running' + 463 SSN ✓). Not: Snapshot1.vmem önceki genel
  `*.vmem` silmemde yanlışlıkla gitti — zbx-memscan anlık görüntüsü sağlam
  ve temiz disk boot çalışıyor.

**KALAN (dürüst, sırayla):**
1. Taze dünyada export çözümü yeniden üretilebilir şekilde düşüyor
   ("exportlar cozulemedi" — SSN'in csrss-dtb yedeği EAT okumalarında YOK).
   Sonraki oturum: proFindExportAny'ye SSN'deki gibi çoklu-dtb EAT yedeği +
   hangi export'un düştüğünü yazan tanı.
2. Sonra install2 mspaint → SeDebug'li turF → NTSTATUS=0 bekleniyor →
   writeIdx kanıtı + pro poll/watch canlı satırlar.
- GitHub push: token süresi dolmuş — v2.9.38 YEREL commit'te (git log en üst);
  yeni token ile `git push <url> HEAD:main` yapılmalı.

## 03.12 oturum 3 — VMware API çürümesi teşhisi + tam otonom kurulum zinciri (v2.9.39→45)

**Bu oturumun ana bulgusu — VMware API güç-durumu çürümesi:**
```
BELİRTİ: vmrun list "çalışıyor" der + vmx canlı + motor okur
         AMA suspend/stop "not powered on" — 5 deneme × 25/45 sn beklemeyle bile
KÖK NEDEN: hard-kill edilmiş vmrun/vmx'lerden kalan BAYAT .lck kilit dizinleri
         + VMwareHostd servis durum çürümesi (09:56'daki asılı suspend'ten beri)
TEDAVİ (kanıtlandı): tüm VMware süreçlerini öldür + *.lck dizinlerini sil
         + checkpoint çiftini (.vmss+.vmem, Snapshot* hariç) sil
         + VMwareHostd & NAT servislerini yeniden başlat + start → askı ÇALIŞIR
```
**Kodda otomatikleştirilen (v2.9.42/45):** vmrunExec'e 50 sn PeekNamedPipe zaman
aşımı; `awRecoverDeadVm` (stop hard → vmx taskkill → checkpoint temizliği →
start → 150 sn boot bekleme); "not powered on" tekrarlanınca (vmx canlı olsa
bile) kurtarma tetiklenir; `install2 <pid|isim.exe>` isim modu + 3-tekrar
döngüsü + hedef listede yoksa explorer'dan proLaunch ile kendisi başlatır.
**Aday döngüsü (v2.9.40/41):** sihost→explorer(lar)→dwm her aday kendi
modül/SSN/tur0/turB'siyle denenir (g_nProcs suspend döngüsünde sıfırlanıyor —
adaylar ÖNCE yerel listeye toplanmalı). Saha: sihost→mspaint handle NULL →
explorer 3244'e geçiş ✓ tur0 magara OK ✓.

**Kalan:** install2 mspaint zincirinin turB-turF tamamlanması (aday döngüsü
çalışır durumda; SeDebug'lu turF v2.9.38'den beri hazır) → NTSTATUS=0 →
writeIdx kanıtı → pro watch canlı satırlar. GitHub push: yeni token'la
main-v2938 dalına itilemedi ("failed to push some refs" — yerel commit + zip
güvenli).

## 03.12 oturum 4 — Askı-protokolü TAM ÇÖZÜM (v2.9.46→51) + otonom zincir saha kanıtları

**Askı zincirinin tam kök-neden haritası (hepsi kodlandı + kanıtlandı):**
```
(1) vmrunExec SONSUZ asilma      → v2.9.42: 50 sn PeekNamedPipe zaman aşımı (kanıt: VMRUN-TIMEOUT-50s satırı)
(2) Zaman aşımı-öldürme API'yi ÇÜRÜTÜR → "not powered on" (vmx canlı + liste görür!) —
                                  → v2.9.46/49 kurtarma: PowerShell vmware* JOKER kill (destek
                                    süreçleri .vmem TUTUYOR — 4 adlandırılmış taskkill yetmez!)
                                    + .lck dizinleri rd /s /q + net stop/start VMwareHostd
                                    + checkpoint del /f 3-tur + kalan-sayım (KANIT: "kalan: 0")
(3) Canlı motor vmx tutamacı     → v2.9.50: uiEngineDetach CANLI modda da kapatır
                                    (satır-2841 "canlı modda tutamaç zaten yok" YANLIŞTI)
(4) resume sonrası tembel dolum  → v2.9.51: askı öncesi 30 sn vmx oturma bekleme
```
**Saha sonucu:** başlangıç askısı TEMİZ dünyada TUTUYOR ✓ aday döngüsü tam koşuyor
(sihost→explorer(lar)→dwm, tur0 magara OK, 463 SSN) ✓ kurtarma zinciri otonom çalışıyor
("checkpoint silindi (tur 1)" + "kalan: 0" + temiz disk boot + bastan deneme (2/3)) ✓

**YENİ ENGEL (turB):** taze dünyada HİÇBİR aday mspaint'e OpenProcess AÇAMADI (hepsi 0x0)
— WinExec("mspaint.exe") 18363'te Store-alias/AppContainer şüphesi → **notepad.exe** ile
kanıt zinciri yeniden koşuyor (klasik Win32; SeDebug/turF/writeIdx zinciri hedef bağımsız).

**GitHub push:** token iki kez de "failed to push some refs" — yerel commit + zip güvenli.

**EK (oturum sonu):** notepad.exe de AYNI şekilde hepsi 0x0 düştü → Store-alias teorisi ÇÜRÜDÜ;
sorun hedefte değil — **erişim maskesi 0x1FFFFF (PROCESS_ALL_ACCESS) bu dünyada reddediliyor**
şüphesi güçlendi. SONRAKİ ADIM: turB maskesini minimal sete indir (0x638 = VM_OPERATION|
VM_READ|VM_WRITE|QUERY_INFORMATION|SET_INFORMATION — zincirin ihtiyacı bu kadar) + dene.

## 03.12 oturum 5 — turB maskesi ÇÖZÜLDÜ + zincir turF'e kadar aktı (v2.9.52→56)

**PUSH da çözüldü:** reddin asıl nedeni GitHub secret-scanning push-protection — geçmişte
**141 gerçek token** (chat dökümleri + work/.gh_token) commit'e girmiş. Çözüm:
`scripts/push_clean_squash.py` — token'lı 11 dosya ağaçtan çıkarılıp tek kök-commit
(parent'sız squash) yeni dala itilir → main-v2952 ✓, main-v2956 ✓ (temiz geçmiş).

**turB KÖK NEDENİ (kanıtlı):** `OpenProcess(0x1FFFFF)` — PROCESS_ALL_ACCESS bu dünyada
reddediliyordu; **minimal maske 0x638** (QUERY|SET|VM_OP|VM_READ|VM_WRITE) ile açılıyor.
KANIT: sihost→notepad handle = 0x780, 0x588, 0x53C, 0x7C0 (4 koşu, 4 kilit) ✓
+ GetLastError tanı turu (aynı frame'de fn1=OpenProcess + fn2=GetLastError).

**Zincirin kalan engelleri (hepsi koda işlendi):**
- turD/turE WPM BOOL slotu yığın-çöpü (ok1=0xFF08 / ok2=pointer) → **İÇERİK doğrulaması**
  (hedef dtb'den sayfayı geri oku + pg ile memcmp — kanıt: "stub ICERIK DOGRULANDI") ✓
- turE flaky + tek atış → 3-deneme döngüsü (v2.9.56)
- turF token export'ları tek atış + soğuk-EAT → 3-deneme (konuk 5sn koş) (v2.9.55)
- VMRUN-TIMEOUT sonrası 4 boş deneme (~4dk) → doğrudan kurtarma kısayolu (v2.9.53)
- pro_out.py fs.read 400KB sınırı → 2MB (dosya büyüyünce kuyruk donuyordu)

**v2.9.56 koşusu (kapanış anında):** turB kilit ✓ (sihost 4648, handle 0x7C0) +
turC sayfa ✓ + turD BOOL=1 ✓ — turE (3-deneme) → turF (SeDebug) → KURULDU hedefinde.

## 04.12 oturum 6 — tam özerk sıkma protokolü (v2.9.57/58)

**v2.9.57:** (1) sarmalayıcı artık HER hatada yeniden deniyor (eskiden yalnız kurtarma-bayraklı —
deneme-2 çerçeve kuruduğunda deneme 3 hiç koşmuyordu); kurtarma gerekmeyen dünyada AYNI DÜNYADA
hızlı yeniden deneme (~4dk, 7dk'lık kurtarma yok); (2) turD+turE TEK dual-call turunda birleşti
(fn1=WPM(hdr)+fn2=WPM(stub), emitter fn1'in 5.arg slotunu [rsp+0x20] sıfırlar —
lpNumberOfBytesWritten=NULL; askı çevrimi yarıya iner); (3) stdout 8KB tamponu sıralamayı
karıştırıyor — kanıt okuma PRO çıkışında (tampon dökümü) yapılır, stderr (uiLog, tamponsuz)
gerçek zaman çizelgesini verir.

**v2.9.58:** deneme sayısı 4 → 8 (saha: her deneme FARKLI rastgele engel yaktı — askı asılması×3,
notepad listeye gelmedi, EPROCESS taraması düştü, taze-dünya çerçeve kuruması; aynı-dünya denemeleri
ucuz olduğundan istatistik şans deneme sayısıyla artar).

**Kanıtlanan yapılar (04.12 03:00-03:20 stderr):** kurtarma zinciri tamamen özerk (kilitlemeler +
checkpoint del /f + kalan:0 doğrulaması + temiz disk boot + 150sn bekleme), turB maskesi her
dünyada kilitleniyor (0x638), turlar ~2:20'de bir sağlıklı dönüyor.

## 04.12 oturum 7 — turD+E birleşik turu SAHADA KANITLANDI (v2.9.59)

**Argüman kayması hatası + düzeltme:** v2.9.58'in birleşik çağrısında fn2'nin başındaki `handle`
düşmüştü → WPM(stubVa-as-handle, ..., lpBuffer=0x50) → **çekirdek içi erişim ihlali → thread
fn2 içinde ölüyordu** (kanıt: `cift-WPM sonuc=sihir + hdr OK / stub YOK` + sonraki turlarda
çerçeve bulunamadı). v2.9.59 düzeltmesi: fn2 args = eski turE ile birebir.

**SAHA KANITI (04.12 03:5x):** kilit (sihost 3264, handle 0x5A0) → turC sayfa 0x2099A360000 →
**`turD+E: cift-WPM sonuc = 1 (deneme 1)`** → **`hdr+stub ICERIK DOGRULANDI (hedef sayfada)`**
— birleşik tur TEK denemede, gerçek BOOL=1 + çift içerik doğrulamasıyla çalışıyor.
Zincir turF'e (SeDebug → NtSetInformationProcess → NTSTATUS=0 → KURULDU) geçti.

**v2.9.58 alan kazanımları (kanıtlı):** aynı-dünya hızlı yeniden deneme
(`ayni dunyada bastan deniyor (3/8)` ✓) + 8 deneme + kilit her dünyada tutuyor.

## 04.12 oturum 8 — turF ayrıcalık kök-nedeni + SYSTEM yardımcı cerrahisi (v2.9.60→63)

**v2.9.60 (kök-neden 1):** turF'in "token exportlari yok (3 deneme)" HATASI her denemede aynı
aşamada — sistematik. Kök neden: **OpenProcessToken + AdjustTokenPrivileges KERNEL32'de YOK,
ADVAPI32'de!** Modül zinciri (advapi32 → sechost → kernel32) eklendi. Sahada kanıtlandı:
`OPT=0x7FFC065350A0 ADJ=0x7FFC06535D30 (deneme 1)` — exportlar ilk denemede çözülür.

**v2.9.61 (kök-neden 2):** NtSIP NTSTATUS slotu çöpleniyor (0x1 okundu — geçersiz desen,
RSP-0x400 veri mağarası bölgesi; v2.9.54'teki WPM BOOL çöplenmesinin aynısı). NTSTATUS
bilgisel yapıldı; GERÇEK KANIT writeIdx poll (10×2sn) oldu.

**v2.9.62 (kesin saha kanıtı):** kilit (explorer 0x408 — sihost çerçeveleri tükenince aday
rotasyonu) + turC + turD+E ✓✓✓ sonrası turF: `Adjust BOOL=0` (filtreli kullanıcı token'ı
SeDebug ALAMIYOR — LUID 20 token'da yok) + **writeIdx 10×2sn=0 — kurulum GERÇEKÇE olmadı**.
SONUÇ: NtSIP(0x28) başka sürece GERÇEKTEN ayrıcalık istiyor; sihost/explorer ASLA
başaramaz. Ek: aynı dünyada çerçeve havuzu TÜKENİYOR (saatlerdir aynı sihost'a onlarca
hijack — turlanan çerçeveler ölü) → 2 boş aynı-dünya denemesinden sonra ZORLA kurtarma
(taze çerçeve havuzu).

**v2.9.63 (SON CERRAHİ — SYSTEM yardımcı):** turF SERVICES.EXE'de koşar: SYSTEM hesabı =
SeDebug TOKEN'DA VAR + varsayilan ETKIN → OPT/Adjust GEREKMEZ; doğrudan 2 çağrı:
OpenProcess(0x638, 0, hedef_pid) → handle; NtSIP(handle, 0x28, {0,0,cb=stubVa}, 16).
pro2Round closure'ı helper/hmods/hnMods/cave'i REFERANSLA yakalar → geçici takasla AYNI
makine services'te koşar; blok sonunda geri koyulur. SSN haritası services'in dtb'siyle
yeniden kurulur; taze veri mağarası services yığında keşfedilir; info16 mağaraya yazılır.

## 05.12 oturum 1 — taze-dünya launch deseni + yerleşme beklemesi (v2.9.64)

**v2.9.63 saha sonucu (8 deneme tükendi):** turF-SVC'ye hiç ulaşılamadı — başarısızlıklar
kilitten ÖNCE. Desen deşifre edildi: **taze dünyalarda notepad ölmüş olur → LAUNCH
hijack'i EXPLORER üzerinden yapılır → explorer'in parklı çerçeveleri dağılır** (tarama
"0 aday") + sihost OpenProcess NULL → "hicbir aday handle acamadi". Buna karşılık
notepad zaten koşarken (launch YOK) aynı makine kilit alıyordu (13:1x: explorer 0x408
kilit + turC + turD+E üçlü kanıt). 8/8'de kilit bile geldi (sihost 4804 handle=0x6D0)
ama turC sayfası NULL döndü — koşu tükendi.

**v2.9.64 (yerleşme beklemesi):** launch sonrası konuk 60 sn serbest bırakılır
(awResumeCycle 60000) → explorer'in thread'leri yeniden park eder + notepad oturur →
SONRA aday turları başlar. Böylece launch hijack'inin çerçeve dağıtma etkisi
temizlenir; kilit → turC → turD+E → **turF-SVC (services.exe — ilk saha testi)** →
writeIdx poll zinciri aynı koşuda tamamlanabilir.

## 05.12 oturum 2 — SYSTEM yardımcı saha sonuçları (v2.9.65→68)

**v2.9.65 saha:** kilit (sihost 2896) + turC (tur 1) + turD+E (İÇERİK DOGRULANDI) ✓✓✓ —
turF-SVC: "services.exe bulunamadi" AMA 'PRO ps' (canlı mod) AYNI dünyada services 668'i
listeliyor → tarama anının mod farkı (dosya-mod taraması services'i görmüyor).

**v2.9.66 saha:** ZORLA yeniden tarama + düşme zinciri eklendi → **WINLOGON'da tur**
(SSN 463 + magara 0x7FF6F1F286D0 + info16 + 102B shellcode): handle=0x0 + NTSTATUS=0x0
+ writeIdx=0 → kurulum olmadı. **v2.9.67 saha:** CSRSS'te de AYNI sonuç (pid 440,
magara 0x7FF7DA673580) → iki PPL süreci de aynı desen.

**Teori (en tutarlı):** csrss/winlogon = PPL (korunan süreçler) — yığın-yürütme
shellcode'u HVCI/VBS ile SESSİZCE engellenir (ilk talimatta ölür, hiçbir sonuç yazılmaz,
slotlar çöp-0 okunur). **services.exe = KORUNMAYAN tek SYSTEM sürec** = doğru yardımcı.
Eksikliği: akışın dosya-mod taraması onu görmüyor.

**v2.9.68:** CANLI MOD taraması (resume→askı→LIVE init→taze tarama→dosya moduna dön)
+ öncelik services→csrss→winlogon. Sahada: yeni dünyada launch + 60sn yerleşme (v2.9.64
ilk saha koşusu ✓) — ama "tur sonu aski" (vmx yeni açılışta askıya geçmiyor) denemeleri
yedi; koşu kurtarma döngüleriyle özerk öğütmeye devam ediyor.

## 05.12 oturum 3 — vmx askı yerleşmesi (v2.9.69)

**Saha deseni:** taze dünyalarda kurtarma sonrası ilk turlarda askı ASILIYOR (VMRUN-TIMEOUT
→ v2.9.53 kısayolu → kurtarma → AYNI döngü) — v2.9.51'in kendi notundaki vmx oturma süresi
(~30-60 sn) taze dünyada tembel sayfa dolumuyla DAHA YAVAŞ; 30 sn'lik bekleme alt sınırda
kalıyordu. **v2.9.69:** askı öncesi vmx oturma bekleme 30 → 50 sn (+20 sn/tur maliyeti).
Ayrıca ajan yavaşlığına karşı dağıtım parçası 96KB → 48KB + zaman aşımı 300 sn (16:0x
sahada 7. ve 3. parça zaman aşımları — ajan canlı ama yavaş).

## 05.12 oturum 3 — DURUM NOTU (sonraki oturum için KRİTİK)

**PC'de PRO ikilisi ŞU AN YOK:** v2.9.69 dağıtımı ilk adımda EXE'yi sildi (Remove-Item) +
parça yüklemeleri ajan yavaşlığında takıldı → dağıtım yarıda öldürüldü → birleşme hiç
olmadı. Yeniden dağıtım denendi (16:5x) ama ajan ilk çağrıda bile yavaş — tamamlanamadan
oturum bitti. **SONRAKİ ADIM: deploy_pro.py'yi yeniden çalıştır (ajan boşalınca) → EXE
geri → install2 koşusunu başlat → turF-SVC (services.exe canlı-mod taramasıyla) →
writeIdx → KURULDU?** Tüm kaynaklar + ikililer download/ paketlerinde ve git'te (main-v2969).
