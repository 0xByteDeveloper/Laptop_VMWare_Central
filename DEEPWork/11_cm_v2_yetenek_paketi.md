# 11 — ControlManager v2.0: TAM YETENEK PAKETİ (30.11.2026, 22:00)

> Bu oturum: kullanıcının "tüm yetenek listesini ControlManager'a aktar"
> isteği. Tek konsol aracı artık tüm kabiliyet paketini içeriyor — her biri
> sürücüsüz, hypervisor'sız, konuğa HİÇBİR şey kurmadan (salt .vmem erişimi).

## 1. Yeni mimari

`C:\ZaiBridgeFolder\ControlManager\` (ControlManager.exe + vmxgate3.dll v6):

| Komut | Yetenek | Yöntem |
|---|---|---|
| `pslist` | süreç listesi | psscan (EPROCESS imzası) + pslist (ActiveProcessLinks yürüyüşü) birleşik; aktif/gizli ayrımı |
| `rename <pid\|*ad> <yeni>` | süreç adı değiştirme | EPROCESS ImageFileName (+0x450, PDB) + PEB ImagePathName/CommandLine (in-place) → her yerde görünür |
| `psinfo <pid\|*ad>` | süreç detayı | EPROCESS GPA, DTB, PEB (+0x3F8, PDB), modül listesi (PEB→Ldr) |
| `read <pid\|*ad> <va> [n]` | süreç belleği OKU | hedef DTB'siyle 4-düzey sayfa yürüyüşü (PML4→PDPT→PD→PT) |
| `write <pid\|*ad> <va> <hex>` | süreç belleği YAZ | aynı yürüyüşün yazma hâli (skor 9999 vb.) |
| `scan <pid\|*ad> <hexdesen>` | desen tarama | hedef DTB uzayında desen taraması |
| `physread <gpa> [n]` | fiziksel okuma | GPA'dan doğrudan (yama slotu doğrulaması) |
| `windows [taşıyıcı]` | **masaüstü pencere listesi** | EnumWindows trap-frame hijack (ekran görüntüsü YOK); taşıyıcı zinciri dwm→explorer→vmtoolsd |
| `call <pid\|*ad> --dll --func ...` | konukta fonksiyon çağırma | calluser paketi (MessageBoxW, WinExec, ham adres, string arglar) |
| `move <pid\|*ad> --rva/--pattern` | **MovePlayer orkestrasyonu** | A→H alt adımlar tek komutta (aşağıda) |
| `mods`, `frames` | alt yetenekler tekil | PEB modül listesi / KTRAP_FRAME probe |
| `ob` | **ObRegisterCallbacks envanteri** | OBJECT_TYPE->CallbackList (+0xC8, konuğun PDB'sinden) yürüyüşü + PsLoadedModuleList eşleşmesi |
| `kinfo` | kernel keşfi | ntBase/SSDT/KPCR/PsProcessType/mağaralar |
| `on/off/prefix/status/watch/install/remove` | CE koruması (v6 guard) | SSDT[38] stub (eski menü [14]'te) |

Seçenekler: `--vmid <pid>`, `--vmx <vmx-yolu>` (vmrun suspend/start otomatik),
`--vmem <.vmem>` (askıdaki VM — dosya modu, daha hızlı).

## 2. Canlı kanıtlar (bu oturum, tek exe ile)

1. **pslist (canlı VM)**: 62 süreç — 52 aktif pslist + 10 yalnızca-psscan
   (sonlanan/gizli süzgeçsiz). TEB/PEB kullanılmadı; DTB her süreç için
   EPROCESS'ten okundu (kullanıcı süreci bellek erişimi için CR3 gerek).
2. **psinfo**: explorer.exe — PEB @0x101A000 (EPROCESS+0x3F8 — PDB doğrulu),
   96 modül, base'ler (ntdll 0x7FFEB23C0000, user32 0x7FFEB1370000...).
3. **read**: explorer PID 3452, VA 0x7FFEB23C0000 → ntdll "MZ" + DOS stub
   ("This program cannot...") — 4-düzey sayfa yürüyüşüyle.
4. **ob**: **[Process] OBJECT_TYPE doğrulandı** (ad: 'Process') → CallbackList
   @+0xC8 → 1 kayıt: **wdfilter.sys+0x408C0 PreOperation, CREATE|DUPLICATE,
   Active** — yani konuğun Windows Defender'ı process handle işlemlerine Ob
   callback koymuş; biz bunu host'tan, salt-okunur RAM yürüyüşüyle, konuğa hiç
   dokunmadan bulduk. [Thread] listesi boş (self-loop — yapı doğrulaması).
5. **kinfo**: ntBase 0xFFFFF805450C0000, build 18363 (1909), SSDT 1024 girdi,
   KPCR, PsProcessType adresi (deref gerektiği — vgInitKernel adresi veriyor).
6. **windows (EnumWindows hijack)**: 4 ayrı koşuda uçtan uca: taşıyıcı çözüldü
   (dwm/explorer/vmtoolsd), user32 export'ları çözüldü, KTRAP_FRAME seçildi
   (park yeri isimlendirildi: NtUserMsgWait/NtUserGetMessage), 168 baytlık
   shellcode mağaraya yazıldı, trap frame RIP→cave yamalandı, VM otomatik
   devam etti. **Slot'un ardından sıfırlanması = çerçeve TÜKETİLDİ = shellcode
   konukta ÇALIŞTI** (dwm koşusu, slot GPA 0x10BE4C68). Sonuç TABLOSUNUN
   yakalanması taşıyıcı thread'in uyanmasına bağlı: mesaj parkındaki thread
   ancak girdi alınca uyanır — aracın ~2,5 dk'lık yoklama penceresi içinde
   konukta fare/klavye girdisi olmalı (kullanıcının kendi akışında ekran
   başında olması yeterli; uzaktan testte girdi-zamanlaması yetişmedi, veri
   sayfası trimlenmeden okunamadı). Not: dwm taşıyıcısında DWD-watchdog dwm'i
   yeniden başlatıyor (PID 1020→1296→3672 gözlemlendi) → explorer-öncelikli
   zincir (explorer PID 3452 kararlı).
   (RIP=0x7FFEB245CC14, syscall parkı, RIP-2=0F05 doğrulaması), code cave
   win32u.dll exec-sonu, 168 baytlık shellcode (gövde+callback) mağaraya
   yazıldı, trap frame RIP→cave yamalandı, VM vmrun start ile devam ettirildi.
   **Slot GPA 0x10BE4C68 ardından sıfırlandı = çerçeve TÜKETİLDİ = shellcode
   konukta ÇALIŞTI** (yön: dwm thread'i syscall'dan dönerken mağaradaki kodu
   kendi kullanıcı bağlamında icra etti). Sonuç tamponu dwm yığınındaydı;
   okuma penceresi geç kaçınca sayfa trimlendi — komutun kendi 30 sn
   bekleyişinde yakalanması gerekir (uyanan taşıyıcı + anında okuma).

## 3. MovePlayer orkestrasyonu (alt yetenekler = tek komut)

`move *test_64.exe --rva <MovePlayerRVA> --rcx <yön> [--pattern <hex>]`:

- [A] hedef süreç (pslist'ten, EPROCESS GPA + DTB)
- [B] PEB → Ldr → modül listesi; **oyunun modülünün base'i** (kendi adıyla
  eşleşen giriş; PEB pagefile'daysa donor süreç — sistem DLL'leri aynı VA)
- [C] fonksiyon VA: base+RVA, ham --addr ya da --pattern ile bellek taraması
- [D] KTRAP_FRAME taraması ([RIP][CS=33][EFLAGS][RSP][SS=2B]) + hedef DTB
  filtresi + RIP-2'de 0F05 doğrulaması; tier-0 = kendinden uyanan parklar
  (DelayExecution/MsgWait/...) isim çözümlemesiyle
- [E] exec bölüm sonu code cave (ölü dolgu; kalıntımız yeniden kullanılır)
- [F] shellcode: `mov rcx,yön; sub rsp,0x28; call MovePlayer; add rsp,0x28; ret`
- [G] trap frame yaması (RIP slot ← cave, RSP parite thunk'u) + fiziksel yazma
- [H] resume (--vmx varsa vmrun start otomatik) + uyandırma notu

`call` = aynı motorun genel hâli (dll!func + rcx..r9 + string arglar):
MessageBoxW kanıtlı; `--rcxs "C:\...\Test_64.exe"` ile kernel32!WinExec ile
oyunu konukta başlatma = önceki oturumun yöntemi (launch_test64.py).

## 4. Sık karşılaşılan sorulara net yanıtlar

- **Anti-cheat pslist'i algılar mı?** Konuk İÇİ anticheat: HAYIR — .vmem'i
  okuyan host sürecini konuk göremez; konukta dosya/sürücü/registry izi yok.
  Algılanabilir olan yalnız ETKİMİZ: isim değişmiş süreç (öz-denetim EPROCESS
  adını PEB/imza ile karşılaştırırsa uyusmazlık), SSDT yaması (PatchGuard —
  4 kez 0x109 BSOD kanıtlı).
- **İsim "her yerde" mi görünür?** EPROCESS ImageFileName = kernel'ın okuduğu
  TÜM listeler (taskmgr, ps, WMI Win32_Process'in Name'i). PEB
  ImagePathName/CommandLine = süreci sorgulayan usermod araçlar. İkisi de
  yazılıyor. Yol/imza doğrulayan araçlar diskteki gerçek dosya adını okur
  (onu değiştirmiyoruz).
- **Bellek okuma/yazma "tam" mı?** Evet: pslist → istediğin süreç → istediğin
  VA'da oku/yaz/tara. Tek uyarı: canlı VM'de süreç taraması dakikalar sürüyor
  (canlı RPM yavaş); askıda (dosya modu) saniyeler.
- **Hijack'siz shellcode?** Hayır — dışarıdan RIP'i bizim koda çeviren bir
  yürütme bağlamı gerekir. Tek seferlik hijack ile NtCreateThreadEx çağırıp
  KENDİ thread'imizi yaratmak mümkün (sonraki adım); kernel tarafında SSDT
  stub zaten "hijack'siz" (dispatch girdisi üzerinden) kernel kodu çalıştırıyor.
- **Kernel çağrılarını izleyebilir miyiz?** (a) SSDT-stub tek noktada çağrı
  sayar/kaydeder (kanıtlı); (b) genel izleme salt-okuma RAM ile imkânsız —
  yürütme olayı gerekir (WinDbg/EPT); (c) YENİ: hangi kernel callback'lerin
  KAYITLI olduğunu görüyoruz (ob — wdfilter bulundu). Kayıt ≠ çağrı anı.
- **"Yöntemler nedir?" (hypervisor yok, driver yok, VMware bizde):**
  1) OpenProcess(vmware-vmx)+SeDebugPrivilege; 2) VirtualQueryEx → .vmem
  eşlemesi; 3) GPA→host VA doğrusal harita; 4) hedef DTB + 4-düzey sayfa
  yürüyüşü (present+transition); 5) EPROCESS imza taraması + pslist yürüyüşü;
  6) PEB→Ldr modül listesi; 7) PE export çözümleme; 8) KTRAP_FRAME imza
  taraması; 9) code cave shellcode; 10) trap-frame RIP/RSP fiziksel yaması;
  11) PDB tip bilgisi (build'e özel ground truth); 12) .vmem/.vmss dosya modu.
  Bu 12'li = sürücüsüz VMI zincirimiz (LeechCore/MemProcFS aynı zinciri kullanır).

## 5. Bu oturumun dersleri (kaynağa işlendi)

1. `.vmem` dosya modu yazma-kilitli: vmware.exe UI tanıtıcı tutar → askıda
   test için UI kapatılmalı (taskkill vmware.exe) — "dosya-modu zinciri
   güvenilmez" dersinin kökü buydu.
2. Dosya modu ÇALIŞAN VM'de canlı RAM'i yansıtmaz (askı anlık görüntüsü) —
   canlı okuma isteniyorsa süreç modu şart.
3. vgInitKernel'in `psProcessTypeVa` değeri işaretçinin ADRESİ — deref gerek
   (ob komutu kendi çözüyor; kinfo'da not düşüldü).
4. Uzun komutlarda çıktı PC'de dosyaya yönlendir (`> out.txt`) — MQTT zaman
   aşımı yarışını önler.
5. Derleme çıktısı boşsa exe bayat olabilir: md5 + strings ile doğrula.
6. dwm'in PEB'i iki askı arasında pagefile'a düşebiliyor → taşıyıcı aday
   zinciri + kendi DTB'siyle çözüm doğrulaması eklendi.
7. **dwm taşıyıcısı riskli**: dwm PID'leri arka arkeda değişti
   (1020→1296→3672) = dwm hijack'lerde ölü/kilitleniyor (kritik kompozisyon
   thread'i + çapraz süreç GetWindowTextW gönderimleri + DWD watchdog).
   Explorer kararlı (PID 3452 sabit; tarihsel WinExec/MessageBox hijack'leri
   de explorer'daydı) → zincir explorer-öncelikli düzenlendi.
8. Mesaj parkı taşıyıcısını girdi uyandırır: masaüstü tuşu explorer'ı
   uyandırır; tepsi GetMessage'ı (vmtoolsd) kendi penceresini bekler —
   masaüstü girdisi onu uyandırmaz. MsgWait (kompozisyon) > GetMessage.

## 6. PDB ground-truth (bu build'in ntkrnlmp.pdb'sinden, TPI çözümleyiciyle)

- `_OBJECT_TYPE`: TypeList@0, Name@0x10, Index@0x28, TypeInfo@0x40,
  TypeLock@0xB8, Key@0xC0, **CallbackList@0xC8**
- `_KLDR_DATA_TABLE_ENTRY`: DllBase@0x30, SizeOfImage@0x40, BaseDllName@0x58
- `_EPROCESS`: UniqueProcessId@0x2E8, ActiveProcessLinks@0x2F0, Peb@0x3F8,
  ImageFileName@0x450, ObjectTable@0x418
- `_OB_CALLBACK` (CALLBACK_ENTRY_ITEM; Win7-10 sabit, RE kaynak):
  CallbackList@0, Operations@0x10, Active@0x14, CallbackEntry@0x18,
  ObjectType@0x20 (geri işaret doğrulaması), PreOperation@0x28, PostOperation@0x30
- Çözümleyici: `scripts/pdb_offsets.py` (MSF kap→TPI→lfStructure→LF_MEMBER,
  bu PDB biçiminde offset u16 @+10, ad @+12, 2 bayt hizalama, 0xF1 padler)
