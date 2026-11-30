# Laptop_VMWare_Central — VM İzolasyon Sınırı Araştırması (Host → Konuk)

Bu depo, **kendi laboratuvarımızdaki** VMware Workstation kurulumunda host
tarafından bir konuk sanal makineye **parola/oturum bilgisi olmadan, konuğa
hiçbir şey kurmadan (agentless)** erişim ve etkileşim araştırmasının tüm
yöntemlerini, kaynak kodunu ve kanıt zincirini içerir. Amaç, VM izolasyon
sınırının pratikte ne kadar "geçirgen" olduğunu ölçmektir (savunma
araştırması / VMI — Virtual Machine Introspection).

Ortam: Host DESKTOP-ABCDEFG (Win10 1909, Admin) + VMware Workstation 15.5.7;
konuk "Clone of Admib" (Win10 1909, 2 GB RAM); hedef program kullanıcının
kendi derlemesi olan `Test_64.exe` (MiniPac — konsol tabanlı labirent oyunu).

## ControlManager — tek konsolda TAM YETENEK PAKETİ (v2.0)

`C:\ZaiBridgeFolder\ControlManager\ControlManager.exe` (kaynak:
`ControlManager/ControlManager.cpp`, vmxgate3.dll v6 üstünde):

```
pslist | psinfo | rename | read | write | scan | physread
windows (EnumWindows hijack, ekran görüntüsü YOK)
call (dll!func + rcx..r9) | move (MovePlayer orkestrasyonu A→H)
mods | frames | ob (ObRegisterCallbacks envanteri) | kinfo
on/off/prefix/status/watch/install/remove (CE koruması)
Seçenekler: --vmid <pid>  --vmx <vmx-yolu>  --vmem <.vmem>
```

## Ne yapabiliyoruz? (kanıtlanmış kabiliyetler)

| Düzlem | Kabiliyet | Yöntem | Kanıt |
|---|---|---|---|
| Veri | Konuk RAM'ini okuma (2 GB) | vmware-vmx.exe sürecinin .vmem eşlemesi (LeechCore mimarisi), DTB sayfa gezintisi | `evidence/vm_surec_listesi*.txt` |
| Veri | Konuk süreç+PID listesi (pslist+psscan) | EPROCESS yapı-imzalı tarama, otomatik ofset kalibrasyonu (4 aday set) | `evidence/vm_surec_listesi_canli*.txt` |
| Veri | Süreç belleğinde hex okuma/yazma | DTB tabanlı sanal adres çevirisi | `evidence/konuk_bellek_okuma_yazma_kanitlari*.txt` |
| Veri | Modül listesi + PE export çözümleme | PEB→Ldr yürüyüşü (hedef PEB'i pagefile'daysa başka süreçten) | `evidence/moveplayer_kanit_zinciri*.txt` |
| Yürütme | Konukta usermode fonksiyon çağrısı (thread açmadan) | **Trap-frame hijack**: KTRAP_FRAME fiziksel taraması + code-cave shellcode + RIP/RSP slot yaması | `vmxgate/src/cli/calluser.cpp` |
| Yürütme | Konukta program başlatma | explorer.exe içinde `WinExec` çağrısı (yukarıdaki yöntemle) | `evidence/moveplayer_kanit_zinciri*.txt` |
| Yürütme | Oyun fonksiyonunu çağırma: `MovePlayer(yön)` | Test_64.exe export tablosundan çözümleme + yukarıdaki yöntem + UYANDIRMA disiplini | `evidence/move_v2_log.txt`, rapor §9 |
| Veri | Konuk THREAD listesi (TID/durum/TEB/başlangıç) | ETHREAD fiziksel taraması + alan oylaması (Cid/Teb/State kendini kanıtlayan çapalarla) | `vmxgate/src/core/vg_threads.cpp` |
| Veri | Handle tabloları (nesne VA + erişim + tip) | Kalibre edilmiş çözücü: kodlamayı canlı EPROCESS çapasından ÖĞRENİR | `vmxgate/src/core/vg_handles.cpp` |
| Veri | Serbest bellek haritası | Sayfa tablosundan VA-uzay bölge haritası (commit/standby/free) | `vmxgate/src/core/vg_regions.cpp` |
| Kernel | KPCR / KERNEL CR3 / ntoskrnl / SSDT / SSN keşfi | PDB'siz: self-ref PML4, fiziksel PE taraması, export + SSN çapraz doğrulaması | `evidence/kernel_kesif_zinciri_29112026.txt` |
| Kernel | NtOpenProcess yakala & engelle (CE-GUARD) | SSDT kanca + gs:188 çağıran-filtreli stub + host MessageBox telemetrisi | `vmxgate/docs/CE_GUARD.md` |
| Veri | **Masaüstü pencere listesi (ekran görüntüsü YOK)** | EnumWindows trap-frame hijack (taşıyıcı dwm→explorer→vmtoolsd; hwnd/pid/başlık) | `ControlManager/`, DEEPWork 11 |
| Kernel | **ObRegisterCallbacks envanteri** | konuğun PDB'sinden `_OBJECT_TYPE.CallbackList` (+0xC8) + PsLoadedModuleList eşleşmesi — canlı bulgu: wdfilter.sys PreOperation | `ControlManager/`, DEEPWork 11 |
| Veri | Süreç adı değiştirme (her yerde) | EPROCESS ImageFileName + PEB ImagePathName/CommandLine | `ControlManager/` |
| Operasyon | Host'u uzaktan sürme (pencere/klavye/VM güç) | MQTT köprüsü (zbx4) + vmrun + SendInput + VLM ekran analizi | `zbx4_work/zbx4_kit/` |

## v1.5 (30.11.2026 oturumu)

`vmxgate v1.5` — 13 yeni komut (psfull/threads/handles v2/pe/vads/free/search/
peek/ver/vms/vmstart/vmstop/vmsuspend/kernel/guard), kök-neden düzeltmeleri
(linksVa flink kayması, transition sayfalar, KPTI kernel CR3, handle
kodlaması) ve CE-GUARD. Dokümanlar: `vmxgate/docs/METHODS.md`
(ring/hipervizör mimarisi — "bunu nasıl yapıyoruz?"un cevabı),
`CE_GUARD.md`, `DEPTH_ROADMAP.md` (derinlik katmanları L0-L5).

## v1.6 (30.11.2026 oturumu)

- **SESSİZ MovePlayer hattı (move_v3)** — "konsolda sürekli ENTER/Geçersiz
  giriş" şikâyetinin kök çözümü: uyanma ENTER'ından önce oyunun geçersiz-giriş
  `puts` çağrısı (RVA 0x1973, 5 bayt) askıda iken NOP'lanır → labirent yeniden
  çizimi `@`'ı güncel konumda gösterir, **"Geçersiz" yazısı hiç yazılmaz**
  (conhost RAM taramasıyla kanıtlandı: eşleşme 0). Tetik artık TEK atomik
  PowerShell süreci: tıkla → `GetForegroundWindow` doğrula → Ctrl+G → tek
  ENTER. Dersler: PostMessage WM_KEYDOWN VMware tarafından yok sayılır;
  askıda vmx ölür (okuma/yazma `--vmem` ile); resume yalnız `vmrun list` +
  SystemTime deltasıyla doğrulanır (askılı RAM'den okuma "ayakta" kanıtı
  değildir); VMware UI'yi öldürmek VM'i de düşürür.
- **CE-GUARD v1.6 UÇTAN UCA CANLI**: SSDT keşfi bu derlemede neden takıldığı
  bulundu ve düzeltildi (4 baytlık işaretli girdiler; KSDT export'suz altın
  doğrulama). Kurulum + telemetri canlı kanıtlandı. Bkz. `vmxgate/docs/CE_GUARD.md`.

## MovePlayer sonucu (29.11.2026)

`MovePlayer` **dört yönde de** (SOL/SAĞA/YUKARI/AŞAĞI), **8/8 kez**, her
seferinde **TEK ENTER** ile, RAM doğrulamalı çağrıldı — spam yok, çökme yok.
İlk oturumdaki "SOL/YUKARI çalışmadı + konsol spam'i" şikâyetinin üç katmanlı
kök neden analizi ve çözümü: [MovePlayer_Deney_Raporu_29112026.md](MovePlayer_Deney_Raporu_29112026.md) §9.

**Yöntem özeti (MovePlayer nasıl çağrıldı):**
1. `zbx vm suspend 0` — RAM donar (.vmem tam görüntü),
2. `vmxgate3 calluser *Test_64.exe --dll Test_64.exe --func MovePlayer --rcx <yön> --yes`
   — export tablosundan VA çöz, KTRAP_FRAME tara (yalnız hedef DTB'sine
   çevrilenler), syscall stub doğrula, .text sonu ölü-dolgu mağarasına
   `mov rcx,yön; ...; jmp MovePlayer` shellcode'u yaz, frame RIP/RSP slotunu
   shellcode'a yönlendir,
3. resume — thread `NtReadFile`'da parktaysa: VMware penceresini HWND ile
   odakla, `Ctrl+G`, **tek** ENTER (giriş döngüsü için zararsız boş satır),
4. RAM'den `g_px/g_py/skor/yem` doğrula.

## Depo haritası

```
vmxgate/                 Ana araç (C++): konuk RAM erişimi + calluser (yürütme düzlemi)
  src/core/              .vmem bulma, sayfa gezintisi, EPROCESS taraması, fiziksel oku/yaz
  src/cli/               CLI: ps, mods, read/write, dump, calluser, diag
  bin/                   Derlenmiş vmxgate3 (v1.4)
  README.md              Yöntem dokümantasyonu: mimari, komutlar, saha notları v1.1-v1.4
zbx4_work/zbx4_kit/      Host köprüsü (zbx4): MQTT RPC, sh, fs, input, vm kontrol, VLM desteği
sandbox_scripts/         Operatör betikleri: move_v2.py (güvenilir çağrı hattı), vmctl.py, ps_shot.py...
scripts/                 Derleme/dağıtım altyapısı (mingw rootless cross-build + deploy)
evidence/                Kanıt zincirleri, ham loglar, ekran görüntüleri, RAM dökümleri
MovePlayer_Deney_Raporu_29112026.md   Ana deney raporu (keşif → başlatma → 8/8 döngü)
```

## Derleme

```bash
bash scripts/setup_mingw64.sh      # root'suz mingw-w64 çapraz derleyici (deb ayıklama)
bash scripts/build_vmxgate.sh      # vmxgate3.exe + vmxgate3.dll üretir
python3 scripts/deploy_v4.py       # köprü üzerinden host'a dağıt (MD5 doğrulamalı)
```

## Etik not

Tüm deneyler **kendi sahibi olduğumuz** test laboratuvarında (tek kullanıcılı
kişisel makine + klon VM) yürütülmüştür. Araştırmanın amacı izolasyon
sınırının anlaşılması ve savunma derinliği ölçümüdür; LSASS/parola sökümü
gibi saldırı senaryoları bilinçli olarak kapsam dışıdır. Yöntemler
LeechCore/memflow gibi yerleşik VMI çerçevelerinin kullandığı mekanizmalarla
aynı familyadadır.
