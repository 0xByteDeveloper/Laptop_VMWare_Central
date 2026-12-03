# ControlManager Paketi — Kurulum ve Kullanım (v2.7, 02.12)

> Aynı ZIP'te İKİ araç: **konsol (UI'sız)** + **HTML arayüzlü (UI'lı)** sürüm.
> İkisi de `vmxgate3.dll` (v6) üzerine inşa — konuğa HİÇBİR şey kurulmaz;
> VMware belleğinden (`.vmem` eşlemesi) salt erişim.

## Paket içeriği

| Dosya | Ne |
|---|---|
| `ControlManager.exe` | Konsol sürümü (v2.0 tam yetenek paketi: pslist/rename/read/write/scan/physread/windows/call/move/ob/kinfo + guard) |
| `ControlManagerUI.exe` | HTTP sunucu + tarayıcı arayüzü (aşağıda) |
| `vmxgate3.dll` | Motor (her iki exe'nin yanında olmalı) |
| `ui.html` | Arayüz dosyası (exe'nin yanında; yeniden derlemeden düzenlenebilir) |

## UI'lı sürüm — başlatma

```
ControlManagerUI.exe [--port 8767] [--html ui.html] [--vmem <yol>] [--vmx <yol>]
```
- Tarayıcı otomatik açılır: **http://127.0.0.1:8767/** (yalnız localhost).
- `--cli` veya herhangi bir komut verilirse konsol sürümü gibi davranır
  (`ControlManagerUI.exe pslist` vb. — eski CLI aynen gömülü).

### x1 — Sanal Makineler (330px, sol)
VMware çalışıyor mu, kaç VM var, kaçı çalışıyor, **içindeki işletim sistemi
+ RAM** (vmx'ten `guestOS`/`memsize` okunur). VM başına: **SEÇ / ▶ Başlat /
⏸ Askıya Al / ⏵ Devam / Kapat(guest) / Kapat(hard) / Reset / Pause / Unpause**
(vmrun üzerinden). "VMware UI'ı Kapat" = `.vmem` yazma kilidini bırakır
(askı testleri için).

### x2 — Süreç Listesi (konuk, RAM'den)
"Süreç Listesi Çek" (tek atım) + "canlı çek" (30 sn'de bir). Sütunlar:
**AD | PENCERE ADI | PID | bellek (commit KB + virtual MB) | aktif/gizli**.
Satıra tıkla → seçim + açılır panel: **SONLANDIR** (askı→hijack ExitProcess→
devam zinciri, otomatik), **DOSYA KONUMU ÇEK** (PEB ImagePathName/CommandLine).

### x3 — Modüller / Mağaralar / Bölgeler (seçili süreç)
- **Modüller**: base–end + boyut (PEB→Ldr; PEB pagefile'daysa donor süreç +
  hedefin kendi exe'si EPROCESS `SectionBaseAddress`+0x3C8'den).
- **Mağaralar**: exec bölüm sonu ölü-dolgu boşlukları (shellcode yuvaları).
- **Bölgeler**: sayfa tablosundan FREE/COMMIT/STANDBY/LARGE, base–end + boyut.
- **Ölen/silinen girdiler**: soluk + üstü çizili + **silindiği saat**, ölüler
  kronolojik sırada listenin sonunda (her yenilemede otomatik fark alınır).

### x4 — Thread'ler / Handle'lar + izinler (seçili süreç)
- **Thread'ler**: TID, tip (**ANA** = sürecin ilk thread'i / **sonradan** /
  **sistem**), başlangıç adresi+modülü, TEB, durum, bekleme nedeni, öncelik.
- **Handle'lar**: handle değeri, tip, nesne adresi, **erişim izinleri**
  (maske çözülür: TERMINATE/VM_READ/...), referans sayıları. Ölüleri x3 gibi.

### x5 — Bellek Araştırması (Cheat-Engine tarzı)
- Türler: 1/2/4/8 bayt int, float, double, string(ASCII/UTF-16),
  **bayt dizisi (AOB, `??` jokerli)**.
- **First Scan / Next Scan / New Scan** (sunucu tarafında değer karşılaştırma;
  next yalnız önceki eşleşmeleri yeniden okuyup eler).
- **Taranacak bölge**: ALL / serbest bellek (heap) / modül(ler) — çoklu seçim.
  Tarama sayfa tablosu bölgeleriyle (COMMIT/STANDBY) yapılır: delikler atlanır,
  64 KB'lık parçalarla okunur.
- Eşleşmeye tıkla → adres sağdaki kutuya düşer → **Oku** (hexdump) / **Yaz** (hex).

### x6 — API İZLE (v2.5, sürücüsüz + debugStub yok: Yol 2 / Yol 3)
- **YÖNTEM combobox'ı** (yeni) + canlı olay tablosu (SAAT / YÖNTEM / TID / CPU /
  SÜREÇ / API(SSN) / NTSTATUS / ÇAĞIRAN). Yoklama aralığı seçilebilir (0,5-5 sn).
- **Yol 2 — Instrumentation Callback (seçili süreç):** hedef sürecin
  `KPROCESS->InstrumentationCallback` mekanizması (Microsoft'un kendi kanalı;
  NtSetInformationProcess'in ProcessInstrumentationCallback=0x28 kullandığı alan).
  Kayıt yolu: 18363'de alan ofseti **0x2D0** (vergilius 1909 doğrulamalı) doğrudan
  RAM yazımı; doğrulanamazsa hijack ile `NtSetInformationProcess(-1, 0x28, &cb, 8)`
  yedeği. Kernel her syscall **dönüşünde** (KiSystemServiceExit) konuğun 80 baytlık
  stub'ımıza atlar: **R10 = ntdll stub+10, RAX = NTSTATUS, RSP dokunulmaz**; stub olayı
  32B×1024 halka tampona yazar, `jmp r10` ile kaldığı yerden devam eder. Host bu
  tamponu vmware-vmx RAM'inden okur. **SSDT yaması yok → PatchGuard riski yok.**
  Kurulum zinciri (~2-3 dk): askı → VirtualAlloc(RWX 64KB) → stub+ring yazımı →
  alan kaydı. SSN→API adı haritası ntdll+win32u `.text` desen taramasıyla kurulur
  (`4C 8B D1 B8 <SSN> 0F 05 C3`); **⚠DIREKT** satırı = stub dışı dönüş (doğrudan
  syscall kullanımı sinyali). KALDIR: alanı sıfırlar (aynı yedek zinciriyle).
- **Yol 3 — ETW NT Kernel Logger (çekirdek içi, tüm süreçler):** hijack ile konukta
  `ntdll!RtlAdjustPrivilege(SeSystemProfile=11)` + `ntdll!NtTraceControl(1=Start)`
  çağrılır (SystemTraceControlGuid, oturum adı "NT Kernel Logger", flags
  0x97=SYSCALL|CSWITCH|PROCESS|THREAD|IMAGE; taşınabilir admin süreci seç). Kernel
  **kendi** WMI_LOGGER_CONTEXT/WMI_BUFFER_HEADER tamponlarına SysClEnter/SysClExit/
  CSwitch yazar; host tamponları RAM'den okur (konukta **tüketici yok**).
  `EtwpLoggerContext[]` dizisi nt .text imza taramasıyla bulunur (`2C 08 04 38 0C` —
  InfinityHook), bağlam ada göre doğrulanır. **TID'ler CSwitch korelasyonuyla
  çözülür** (ETW'nin klasik yolu); TID→PID için x4 **Taze Tara** canlı tutar.
  DURDUR: `NtTraceControl(2=Stop)` — **taşıyıcı süreç hayattayken** (props onun
  içinde). Bağımsız kalırsa: konukta `logman stop "NT Kernel Logger" -ets` da iş görür.
- **Dürüst sınırlar:** Yol 2 yalnız seçili süreci izler ve **dönüş** tarafını verir
  (giriş argümanları = ntdll stub girişlerine trampoline, v2.6 planı; ntdll'e hiç
  dokunulmaz). Yol 3 giriş anını gösterir ama argüman vermez; SysClExit satırları
  gösterilmez (sayılır). Yol 3 taşınabilir süreç admin değilse STATUS_PRIVILEGE_NOT_HELD
  ile reddedilir. İki yöntem de RAM-okuma temelli olduğu için olay akışı hızı =
  yoklama aralığınız (500 ms'lik yoklama motoru yormaz: tek küçük okuma).

### PRO PANEL — Anlık İzleme
- Mod seçimi: **her şeyi izle / yalnız seçili süreç** + "İzlemeyi Başlat".
- **ObRegisterCallbacks listesi 250 ms'de bir yoklanır**: YENİ KAYIT ve
  KAYIT KALDIRILMA anları LOG'a düşer (gerçek-zamanlı; konuğa dokunmadan).
- CE-GUARD telemetrisi canlı (görülen/engellenen/son çağıran) + süreç
  doğum/ölüm olayları her tarama döngüsünde LOG'a düşer.
- Dürüst sınır: kayıt LİSTESİ ve SSDT-stub'un izlediği NtOpenProcess çağrıları
  anlıktır; Ob callback'lerin **çağrı anları** için yürütme olayı gerekir
  (WinDbg/EPT) — salt-okuma RAM çağrı göstermez.

### MISC PANEL
- **OpenProcess Engelleyici**: Kur (Cheat Engine / ALL) — Aç / Kapat (izleme
  sürer) / Kaldır / önek değiştir. (SSDT yaması: PatchGuard saatler içinde
  0x109 BSOD tetikleyebilir — bilinen risk; VM yeniden başlarsa tekrar Kur.)
- **MovePlayer çağırımı**: ◀ ▲ ▼ ▶ yön düğmeleri (Test_64.exe seçiliyken;
  askı→hijack→devam zinciri otomatik, LOG'dan izlenir).
- **MessageBox** gönder (metin+başlık) + **Pencere Listesi Çek** (EnumWindows
  hijack — ekran görüntüsü YOK) + **Kernel Bilgisi**.

### LOG (en alt)
Motor çıktıları (stdout yakalanır), op adımları ve izleme olayları — hep canlı.
Bu log **exe'nin yanındaki `ControlManagerUI.log` dosyasına da yazılır** (her satır
anında diske yazılır): exe çökse bile son satırlar dosyada kalır ve çöküş anında
`*** COKUS: islenmeyen istisna 0x... @ 0x... (modul+0x...) ***` satırı eklenir —
"neden çöktü" sorusunun cevabı çöküşten SONRA da okunabilir.

## Konsol sürümü (hatırlatma)
```
ControlManager.exe [--vmem <yol>] [--vmx <yol>] pslist|psinfo|rename|read|write|
  scan|physread|windows|call|move|mods|frames|ob|kinfo|on|off|prefix|status|watch|
  install|remove
```

## Bilinen dersler (30.11–01.12)
1. `.vmem` dosya modu: vmware.exe UI tanıtıcıyı YAZMA için kilitler → askıda
   hijack testi öncesi UI kapat (x1 düğmesi var). UI açıkken yalnız okuma.
2. Dosya modu ÇALIŞAN VM'de canlı RAM'i yansıtmaz (askı anlık görüntüsü);
   canlı okuma isteniyorsa VM çalışırken süreç modu kullanılır (UI otomatik).
3. Zombi süreçler (ör. saatlerdir ölü explorer): DTB okunur ama PEB/bölge
   okumaları boş döner — canlı bir süreç seç (vmtoolsd hep sıcak).
4. KPTI tarzı durumlar görülürse EPROCESS+0x28 DTB'si kullanıcı yarısını
   içermeyebilir — bölgeler boş dönerse canlı bir süreçle doğrula.

## v1.6 (01.12) — x4 onarımı + bölge işlemleri + tipli yazma
1. **x4 Thread artık dolu** (kök neden): motorun iç süreç taraması yürüyüş
   haritası yetersiz kaldığında thread→pid eşlemesi hiç tutmuyordu (751
   thread, hepsi pid=0). Yeni `vgScanThreads2` çağıranın TAZE süreç listesiyle
   çalışır; ayrıca kalan pid=0'lar UI tarafında ownerEprocVa→GPA→eprocessPhys
   eşlemesiyle çözümlenir. **VM v1.6 DLL gerektirir** (eski DLL ile eski
   davranışa düşer — zararsız ama boş x4).
2. **x4 Handle**: boş tablolarda ilk slot 0 olabildiğinden "ObjectTable
   bulunamadi" deniyordu — artık ilk 4 qword'dan biri doluysa geçerli + bulunan
   ofset kalibre edilir (sonraki aramalar anında) + UI tarafında 0.7 sn sonra
   bir kez daha denenir.
3. **Bölge işlemleri (x3)**: satıra tıkla → seç → *Korumayı Değiştir*
   (VirtualProtect: RW/R/RX/RWX), *Bölgeyi Sil* (VirtualFree decommit),
   *Bellek Oluştur* (VirtualAlloc, KB girişli). Hepsi sürecin KENDİ kernel32
   çağrısı, kendi thread'inde (trap-frame hijack zinciri) — VAD/PTE'yi konuk
   çekirdeği kendisi yönetir. Zincir: askı → hijack → devam → 10 sn → tekrar
   askı → SONUC okuma → devam (LOG'da `SONUC:` satırı).
4. **Tipli yazma (x5)**: Yaz kutusunun yanındaki combobox — bayt(hex)/1/2/4/8
   bayt/float/double/AoB. Önce hep 1 bayt hex yazılıyordu.
5. **Op hataları artık görünür**: "HATA: x1 panelinden once bir VM sec" gibi
   hatalar yalnız LOG'a düşüyordu (MovePlayer/MessageBox hiç çalışmamış gibi
   görünüyordu) — artık API cevabıyla döner ve butonda uyarı olarak çıkar.
   Ayrıca **çalışan VM otomatik seçilir** (x1'de SEÇ'e basmak zorunda değilsin).
6. `Tampon kucuk: 16 / 61` uyarısı: UI'nin System-DTB yardımcısındaki 16'lık
   tampondu — zararsızdı, şimdi 1024'lük.

## v1.7 (01.12 öğleden sonra) — op asılması + vmware çöküşü kökleri + OLAY PANELİ
1. **"başka op sürüyor" kilitlenmesinin KÖKÜ**: MovePlayer op'u `cmdMove`'u `--yes`
   OLMADAN çağırıyordu → hijack [9] adımında `EMIN MISINIZ? (y/N)` konsol onayı
   getchar() ile ARKA PLAN thread'inde sonsuza kadar bekliyordu → `g_busy=1`
   kalıyordu → MessageBox dahil HER op reddediliyordu. Düzeltme: `--yes` artık
   iletiliyor + UI sunucu kipinde hjRun ASLA konsol onayı istemez (`g_hjNeverAsk`).
2. **VMware çöküşü (01.12 12:48)**: op zinciri ortasında (VM askıda + .vmem dosya
   modu) x1'den VM **elle başlatıldı** → sunucu canlı moda geçti → op zinciri
   motorun altından çekilen halıyla yarı yolda kaldı → vmware-vmx öldü. Düzeltme:
   op sürerken (`g_busy`) x1 VM kontrol düğmeleri RED edilir (SEÇ serbest).
3. **Op Kurtarma (kilit aç)**: MISC panelde — asılı kalan op'un `g_busy` kilidini
   elle açar (LOG'da `=== OP BITTI` gelmiyorsa kullan).
4. **x4 Taze Tara**: thread/handle listesi eski oturumdan kalabiliyordu (VM
   yeniden başladıysa pid'ler değişir → "thread'ler ona ait değil" görünürdü).
   "Taze Tara" önce süreç listesini, sonra thread'leri yeniden tarar; panelde
   "toplam N thread tarandı, bu sürece ait M" bağlam satırı da var. Tarama
   sürerken kopan yeniden deneme zinciri de sağlamlaştırıldı (25×3 sn).
5. **OLAY PANELİ (yeni)**: "kim ne yaptı" — süreç doğum/ölümü (guard'sız, ~15 sn)
   + guard kuruluysa SSDT telemetrisinden NtOpenProcess çağrıları/engellemeler
   (IZLEME kipi = engellemeden yalnız görme). Dürüst sınır: Ob callback'lerin
   çağrı ANLARI yürütme olayı gerektirir (WinDbg/EPT) — bu panel kayıt listesi +
   çağrı telemetrisi gösterir.

## v1.8 (01.12 öğleden sonra 2) — v1.7 REGRESYONU: OLAY PANELİ UI'ı KİLİTLİYORDU
**Belirti (13:33 saha logu):** sayfa açılır açılmaz tarama başlıyor, hiç
"surec taramasi: N surec" tamamlanma satırı gelmiyor, x2 "taranıyor…" →
"HATA: zaman aşımı (exe meşgul?)". (v1.7'den önceki zip'ler çalışıyordu.)
**Kök:** /api/events işleyicisi 15 sn'de bir SUNUCU TARAFINDA kendi
vgScanProcs'unu çalıştırıyordu. Canlı VM'de tarama dakikalar sürebiliyor;
sırada bekleyen her /api/events yoklaması kilit boşalınca gate'i yeniden
değerlendirip YENİ tarama başlatıyordu → g_apiLock sürekli meşgul → x2
taraması açlıkta zaman aşımına düşüyordu.
**Düzeltme:** sunucu tarafında tarama TAMAMEN kaldırıldı. (1) Guard
telemetrisi TryEnterCriticalSection ile okunur — kilit meşgulse o yoklama
telem okumayı atlar (2 sn sonra yeniden denenir), kimseyi bekletemez.
(2) Doğum/ölüm olayları /api/g/ps taramalarına bindi (uiWatchProcessBirths
artık her yoklamada fark çıkarır + olay halkasına yazar; g_obMonitor kapısı
kalktı; yeni liste eskinin yarısından küçükse yanlış "ÖLDÜ" basılmaz).

## v2.2 (01.12 13:54 sonrası) — KİLİT SIZDIRMA KÖKÜ BULUNDU + SÜRÜM BANDI
**Belirti:** v1.7'de tarama başlıyor ama bitmiyordu; v1.8'de tarama HİÇ
başlamıyordu (log'da PHYS satırı yok, x2 "zaman aşımı"). v1.6 sorunsuzdu.
**Kök (kesin):** /api/events işleyicisi g_apiLock bölgesinin İÇİNDEYDİ ve
return öncesinde LeaveCriticalSection YOKTU → sayfa açıldıktan ~2 sn sonra
gelen İLK olay yoklaması kilidi SONSUZ sızdırıyordu → süreç tarama thread'i
kilidi alamıyor (PHYS satırları hiç gelmiyor), g_apiLock isteyen HER çağrı
ölüyordu. (13:33 logundaki tarama, v1.7'nin kendi olay-yoklaması taramasıydı
— aynı thread özyinelemeli kilidi; 13:54'te telem bloğu hızlıydı, tarama
hiç başlamadı. İkisi de aynı sızıntı.)
**Düzeltme:** (1) /api/events PROLOG bölgesine taşındı — KİLİTSİZ, yalnız
bellek içi olay halkası dökümü (g_evCs): motor/dosya/kilit çağrısı YOK,
tarama sürerken bile anında döner. (2) Guard telemetri olayları /api/guard'a
bindi (Durum/Kur/Kapat/Önek + OLAY PANELİ "Guard Telem Oku" düğmesi) — arka
planda motor çağrısı yapılmaz. (3) SÜRÜM BANDI: exe açılış logu
"ControlManagerUI v2.2 basladi", /api/ping "ver":"v2.2", sayfa başlığında ve
"exe:" rozetinde görünür — hangi exe çalışıyor artık hep belli.

## v2.3 (01.12 15:00) — OB CANLI İZLEME + CE-GUARD NETLEŞTİRME + x3 DÜZELTMESİ
**(1) OB CANLI İZLEME (OLAY PANELİ'nde "Ob İzle (4 sn)" düğmesi):** ObRegisterCallbacks
KAYIT/KALDI farklarını 4 sn'de bir izler — hangi sürücü ne zaman callback kaydetti/kaldırdı
("Ob KAYIT: cedriver64.sys — CREATE|DUPLICATE pre@0x..."). Fark CLIENT tarafında çıkarılır
(/api/ob zaten sahada kanıtlı tek-çekim envanter yolu) → sunucuda yeni yürüyüş/kilit yok;
guard KURULU OLMASINA gerek yok. Çağrı ANLARI için dürüst sınır aynı: EPT/WinDbg gerekir.
**(2) CE-GUARD netleştirme:** "chea" = HEDEF SÜREÇ ADI öneki (Cheat Engine). Önekli kurulum
= sadece o adla açılanları engeller; "TÜMÜNÜ ENGELLE" = her NtOpenProcess reddedilir.
Kanıtlı sınırlar panele yazıldı: CE kernel-mode (cedriver64) OpenProcess'i syscall YAPMAZ
→ kanca göremez (CE Ayarlar > System > "Use kernel mode OpenProcess" KAPALI olmalı);
PatchGuard ~2,5-4 dk → iş bitince Kaldır.
**(3) x3 "bi çekiyor bi boş":** süreç listesi arka plan taramasıyla yeniden kurulurken
pid bir an bulunamıyordu → boş panel. Boş dönüşte 4 × 1,5 sn kendini tekrar dener.
**(4) MovePlayer ENTER sırrı panele yazıldı:** hijack edilen thread fgets'te park eder —
shellcode syscall dönerken çalışır → oyun konsolunda tuş gerekir (ENTER basılı tutunca
değişmesinin nedeni). Girdisiz tetik (special user APC) = motor çalışması, sıradaki adım.
**(5) ntfy köprüsü (sandbox ↔ PC):** MQTT sandbox çıkışında protokol filtresine takılıyor;
taşıyıcı ntfy.sh (HTTPS) oldu — agent: zbx_ntfy.py (PC'de "python zbx_ntfy.py").

## v2.4 (01.12 16:20) — MOVEPLAYER MAĞARA KÖK DÜZELTMESİ (canlı köprü teşhisi)
**Kök neden (kalıcı log + canlı okuma, 01.12 15:51-15:53):** op zinciri 15 sn'de
çalışıyordu ama motor [6] HATA veriyordu — `cuFindCave` yalnız exec bölümü SONU
sayfa-hizalama boşluğunda ≥0x260 bayt ölü dolgu arıyordu; Test_64.exe'nin boşluğu
0x60-0x25F arasında (x3 mağara tarayıcısı 6 mağara görüyordu) → shellcode hiç
yazılamıyordu → karakter HİÇ hareket etmiyordu. 29.11'deki başarı elle --cave ile gelmişti.
**Düzeltme:** (1) `cuFindCave`'e op'a göre asgari boyut (move=0x60, msgbox/calluser=0x260);
(2) yeni PASS-3: exec bölüm İÇİNDE 00/CC ölü-dolgu koşusu taraması (yalnız tercih edilen
modülde — canlı modda okuma maliyeti; 0x40000 bayta kadar); (3) kalıntı imzası üç kipi de
tanır (jmp-rax/callFull/useCallSeq — MOVE kipi daha önce tanınmıyordu);
(4) UI: mağara girişi (boş=otomatik; x3'ten adres alınabilir) — move + msgbox'a `--cave`;
(5) "op başladı (2-4 dk)" uydurması kaldırıldı — gerçek zincir: askı ~7sn + dosya modu ~5sn +
motor <1sn + devam ~6sn ≈ 15 sn (konsol oyunu tetiği girdiyle uyanır — fgets parkı).


## v2.5 (02.12) — x6 API İZLE: Yol 2 (Instrumentation Callback) + Yol 3 (ETW NT Kernel Logger)
**Amaç:** VMware'deki process'lerin hangi API'leri kullandığını usermode→kernel
geçişleriyle CANLI izlemek — **host sürücüsü yok, debugStub yok, konuğa ajan yok.**
**Yol 2 (Instrumentation Callback):** (1) `NtSetInformationProcess` info class
**0x28 = ProcessInstrumentationCallback** (kanıt: bruteratel/dx9.uk/cirosec/cameronbabcock,
26100'de KPROCESS+0x168; **18363'de +0x2D0** — vergilius 1909); (2) callback giriş
semantiği: **R10 = önceki kullanıcı PC'si** (ntdll stub+10), RAX = NTSTATUS, RSP =
orijinal (KiSetupForInstrumentationReturn trap-frame yeniden yazımı — cameronbabcock
araştırması); (3) 26100+'da `MmValidateUserCallTarget` CFG doğrulaması VAR (anonim
RWX sayfa reddedilebilir) — 1909'da yok; NTSTATUS her durumda okunup LOG'a düşer;
(4) stub 80 bayt — **GNU as ile bayt-bayt doğrulandı** (scripts/stub_verify.py;
iki el kodlama hatası yakalandı: `mov [r8],r10` 4C→4D, `add r8,rdx` 4C→49 — REX.B);
(5) halka 32B×1024, `lock xadd` sayaç, host wrap/kayıp sayacı. **Yol 3 (ETW):**
(1) oturum başlatma konukta hijack ile `RtlAdjustPrivilege` + `NtTraceControl(1)`
(wbenny/EtwConsumerNT ABI'si: aynı tampon In/Out, Wnode.BufferSize=0x400,
TRACED_GUID 0x20000, REAL_TIME 0x100|SYSTEM_LOGGER 0x02000000, SystemTraceControlGuid
9e814aad-3204-11d2-9a82-006008a86939 — SDK evntrace.h'den doğrulandı);
(2) `EtwpLoggerContext[]` imza taraması (`2C 08 04 38 0C` — InfinityHook, Win7-10);
(3) WMI_LOGGER_CONTEXT (1909, vergilius 18363 + InfinityHook dt çıktısı çapraz
doğrulaması): GlobalList +0x60, BufferQueue +0x40, CurrentBuffer +0x90, LoggerName
+0x98, NumberOfBuffers +0xF8; (4) WMI_BUFFER_HEADER = 0x48 bayt, olaylar +0x48'den,
son `Offset` +0x30'a dek (vergilius 1909); (5) kompakt PerfInfo kaydı: boyut u16
@+0, im 0x11 @+2, tip @+6 (SysClEnter=51/SysClExit=52 — MS SysCallEnter sınıfı),
grup 0x0F @+7, ts u64 @+8, payload @+0x10 (SysCallAddress u64); CSwitch=36
(Thread_V2, NewTid u32/OldTid u32 — MS CSwitch sınıfı); (6) SysCallAddress →
SSDT geri-çözüm (NtOpenProcess ile kalibre) → SSN → ntdll adı; (7) TID = CSwitch
korelasyon durumu (per-CPU), TID→PID motor thread taramasıyla. **Sınırlar dürüstçe
panelde.** `/api/aw?op=status|poll|etwpoll|etwscan` + op türleri `apiinst/awremove/
etwstart/etwstop` (etwstart flags `dir=0x97`).


## v2.6 (02.12) — SAHA ÇÖKÜŞÜ KÖK DÜZELTMESİ (adli: vmx 0xc0000005 + Internal checkpoint error)
**Belirti (12:51–12:55 saha oturumu):** Yol 2 op'u başladı → sonuç yok → kullanıcı
**MISC "Op Kurtarma"** düğmesine bastı (12:53:25) → ETW op'u **paralel** başladı (12:53:29) →
ikisi birden `vmrun suspend` + motor yazmaları yaptı → `.vmem` **sharing violation (gle=32)** →
"**Internal checkpoint error**" → yarışan motor bozuk `.vmem`'e yazdı →
**vmware-vmx.exe 0xc0000005 çöktü** (12:54:49, `vmware-0.log` backtrace). Kanıt zinciri
`ControlManagerUI.log`'da: 12:53:25 KURTARMA → 12:53:29 ikinci OP BASLADI → 12:53:32 gle=32 →
12:54:49 vmx panik.
**Kök nedenler + düzeltmeler:**
1. **Çift op yarışı** (KURTARMA canlı op'u ikiye böler): op thread'i artık TAKİP ediliyor —
   4 dakikadan **genç canlı op'ta KURTARMA REDDEDİLİR** (hata mesajı nedeni açıklar; gerçek
   asılmalarda 4 dk sonra yine açılır).
2. **İki örnek yarışı**: ikinci ControlManagerUI örneği **açılamaz** (tekil mutex + açık uyarı).
3. **Suspend başarısızken devam**: `vmrun suspend` başarısızsa (checkpoint hatası) op **anında
   durur** — çalışan VM'e .vmem dosya modundan yazmak vmx'i öldürür; artık bu yol kapalı
   (genel op zarfı + x6 askı/devam yardımcıları).
4. **Motor (vmxgate3.dll) yarışı**: rdV/wrV/rdP/wrP/v2pOK + vgScanProcs/vgInitKernel/
   vgScanThreads/vgEnumRegions/vgDumpHandles2/vgGuard* + mod geçişi (vgInit/vgShutdown)
   artık **motor kilidi** altında (CRITICAL_SECTION, aynı thread içinde serbest).
5. **SSN haritası 0 stub** (12:53:02 saha): stub'lar 16 bayt hizalı olmak ZORUNDA değil —
   hatalı hizalama varsayımı kaldırıldı; desen (`4C 8B D1 B8 <ssn> 0F 05 C3`) yeterli;
   tanı günlükleri eklendi (.text aralığı, ham eşleşme, okuma hatası sayısı).
6. **Op geri bildirimi**: uzun bekleme pencerelerinde 4 sn'de bir LOG satırı
   ("konuk çalışıyor... X/Y ms — KURTARMA'ya basmayın") — "astı mı?" kuşkusu kaldırıldı.
**Saha test akışı (yeniden):** VM'i başlat → x2 süreç çek → (VMware UI kapat) → x6 Yöntem seç
→ KUR/BAŞLAT → **LOG'da "=== OP BITTI" bitene kadar 2-4 dk bekle (KURTARMA'YA BASMA)** →
olaylar x6 tablosuna akmaya başlar. Yol 2 için Test_64.exe seçiliyken konukta işlem yap
(oyun tuşuna bas); Yol 3 için admin taşıyıcı süreç (ör. Test_64.exe admin olarak).


## v2.7 (02.12) — "SÜREÇ BİLE ÇEKMİYOR" KÖK DÜZELTMESİ (vmem tutamacı)
**Belirti (14:16–14:17 saha oturumu):** v2.6 kuruldu → `baglanti: YOK` → `.vmem destekli
konuk RAM bolgesi BULUNAMADI` → tüm süreç taramaları `vgInit cagrilmamis` ile öldü.
**Adli kanıt zinciri (uzak zbx4 köprüsüyle toplanmıştır):**
1. Dünkü vmx çöküşü (12:54:49) yetim .vmem'ler bıraktı (`Clone of Admib-d195f1ed.vmem`,
   `564d3ff8-...vmem` = uuid.bios adlı — her açılışta VMware'in istediği ad).
2. ControlManagerUI VM durunca otomatik DOSYA moduna geçti (14:17:21) → **GUID .vmem'i RW
   eşleme ile açık tuttu**.
3. 4 sn sonra VM açıldı (14:17:25) → vmware-0.log: **`[msg.mainMemWin32.createFileNamed]
   Could not create paging file (564d3ff8-...vmem) for 2048 MB: The process cannot access
   the file because it is being used by another process`** → VMware **'UNNAMED' anonim
   belleğe düştü** → motor .vmem bölgesi bulamıyor → hiçbir şey çalışmıyor.
4. Çöküşten SONRAKİ HER yeniden başlatma da aynı tuzağa düştü (yetim dosya + tutucu).
**Düzeltmeler:**
1. **`uiEngineDetach()`**: `vmrunExec` bir GÜÇ fiili (suspend/start/stop/reset/pause)
   içerdiğinde motor DOSYA modundaysa .vmem tutamacını **önce bırakır** (vgShutdown +
   kilit altında). Böylece VMware paging file'ı ve checkpoint yazımı asla paylaşım
   ihlaline düşmez (bu aynı zamanda dünkü "Internal checkpoint error" sınıfını da kapatır).
   Op akışları etkilenmez: her askı sonrası `uiReinitMode(true)` zaten yeniden bağlanır.
2. Sürüm bannerı düzeltildi ("v2.4 basladi" → v2.7; v2.2'den beri güncellenmemişti).
**Uzak onarım (zbx4 köprüsünden yapıldı — tekrar gerekirse elle de yapılır):**
1. ControlManagerUI'yi kapat (tutamaçlar bırakılır) → 2. **yetim** .vmem'leri sil
   (`<vmname>-*.vmem` ve `<uuid>.vmem`; **`<vmname>-Snapshot1.vmem` DOKUNMA** — anlık
   görüntü belleği!) → 3. VM'i durdur → 4. VM'i başlat → yeni .vmem oluşur →
   5. UI'yi başlat → `baglanti: canli (vmware-vmx)`.
