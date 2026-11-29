# vmxgate — Agentless VMware Konuk Erişimi (C++)

**Sürücüsüz, agentless:** host tarafındaki sıradan kullanıcı modu (ring-3) API'leriyle
çalışan bir VMware Workstation konuk bellek erişim ve introspection aracı.
Konuğa (sanal Windows'a) **hiçbir şey kurulmaz, hiçbir iz bırakılmaz**.

> **v1.1 (2026-11-29) — canlı saha bulgularıyla güncellendi:**
> gerçek bir VMware 15.5 + Win10 1909 (18363) konuğunda uçtan uca test edildi;
> 77 süreç (75 aktif) hatasız listelendi. Ayrıntılar Bölüm 10'da.
>
> **v1.2 (2026-11-29, akşam) — YÜRÜTME DÜZLEMİ eklendi (`calluser`):**
> konuğa hiçbir şey kurmadan, host'tan konuk sürecinin USER MODE'unda
> fonksiyon çağrısı tetiklendi (explorer.exe'de `user32!MessageBoxW`,
> thread açılmadan). Kanıt zinciri Bölüm 11'de. Ayrıca `--vmem` dosya modu
> (askıdaki VM'in .vmem dosyasına doğrudan oku/yaz — resume'da konuğa yüklenir),
> `mods` (PEB→Ldr modül listesi) ve `--probe` (canlı teşhis) komutları.

Bu proje, chat'te yaptığımız araştırmanın ("VMware 15.5 Sanal PC Process Kontrolü")
kod'a dökülmüş hâlidir; teknik zincir birebir **LeechCore `device_vmware.c`**
mimarisini izler (kaynak: ufrisk/LeechCore, "Tested on VMWare workstation 15.5
and above"). Ayrıntılı araştırma raporu: `docs/vmware_konuk_erisimi_arastirma_raporu.md`

---

## 1. Nasıl Mümkün Oluyor? (Mimari Şema)

Chat'te doğruladığımız temel gerçek: **VMware Workstation Type-2 bir hipervizördür
ve konuğun TÜM fiziksel RAM'i, host'ta `vmware-vmx.exe` adlı sıradan bir kullanıcı
sürecinin adres alanında, `.vmem` dosyasıyla desteklenmiş düz bir eşleme olarak durur.**

```
====================== HOST — Windows 10 (yönetici) ======================

  vmxgate.exe  (CLI ön uç)
       │  LoadLibrary("vmxgate.dll")
       ▼
  vmxgate.dll (çekirdek kütüphane)                        [video'daki CE + vmm.dll ikilisinin sade hali]
       │
       │ 1) SeDebugPrivilege                  (yönetici yetkisi — sürücü DEĞİL)
       │ 2) Toolhelp32 → vmware-vmx.exe bul   (her çalışan VM = 1 süreç)
       │ 3) OpenProcess(VM_READ|VM_WRITE|VM_OPERATION|QUERY)
       │ 4) VirtualQueryEx + GetMappedFileNameW → ".vmem" destekli bölge
       │ 5) GPA→host VA doğrusal eşleme       (3-4 GB PCI deliği atlanır)
       │ 6) ReadProcessMemory / WriteProcessMemory
       ▼
  ┌─ vmware-vmx.exe (usermode, ring-3) ────────────────────────────────┐
  │                                                                    │
  │  VA: [vmemBase        .. +3GB )   =  konuk GPA [0x00000000..0xC0000000) │
  │  VA: [vmemBase+3GB    .. +RAM )   =  konuk GPA [0x100000000.. +RAM-3GB) │
  │        (.vmem dosyasıyla desteklenmiş KONUK FİZİKSEL RAM'İ)       │
  └────────────────────────────────────────────────────────────────────┘
       │  ReadProcessMemory / WriteProcessMemory  ←—— standart Windows API'leri
       ▼
====================== GUEST — Windows 10 x64 ============================

  Fiziksel RAM üzerinde host tarafında çözümlenen yapılar:
    • 'Proc' pool tag taraması → EPROCESS'ler (psscan)
    • ActiveProcessLinks yürüyüşü → süreç listesi (pslist)
    • EPROCESS+0x28 DTB → 4-düzey sayfa tablosu yürüyüşü (PML4→PDPT→PD→PT)
    • konuk sanal adres ↔ konuk fiziksel adres çevirisi (KASLR'a rağmen)
    • EPROCESS→ObjectTable → handle tablosu (deneysel)

  >>> Konuğun içinde HİÇBİR kod çalışmaz, HİÇBİR API çağrılmaz,
  >>> hiçbir süreç/dosya/sürücü/handle oluşturulmaz. Guest "temiz" kalır.
```

**Terminoloji notu (chat'teki düzeltme):** Bu teknik "ring 0/1'de çalışmak" değildir;
host ring-3 kodu olarak **konuğun tüm ring hiyerarşisinin (0 dahil) veri düzlemine,
konuk güvenlik modelinin hiçbir kuralına tabi olmadan** dışarıdan erişmektir.
Teknik adı: *agentless guest memory introspection*.

---

## 2. Paket İçeriği

```
vmxgate/
├── bin/
│   ├── vmxgate.exe        CLI ön uç (statik bağlı, x64)
│   └── vmxgate.dll        çekirdek kütüphane (x64)   ← exe bunu dinamik yükler
├── src/
│   ├── common/            ortak tipler + renkli/zaman damgalı logger
│   ├── core/              DLL kaynağı (erişim zinciri + introspection)
│   └── cli/               CLI kaynağı
├── build/
│   ├── build_msvc.bat     MSVC (x64 Native Tools) derleme
│   └── build_mingw.sh     MinGW-w64 derleme (Linux çapraz derleme dahil)
├── docs/
│   └── vmware_konuk_erisimi_arastirma_raporu.md   (chat'teki araştırma raporu)
└── README.md              (bu dosya)
```

## 3. Kullanım

**Gereksinimler:** Windows x64 host (10/11), VMware Workstation 15.5+ ile çalışan
bir Windows x64 sanal makinesi, **yönetici** konsolu.

```text
cd bin
vmxgate.exe -v ps                        (süreç listesi — önce bunu deneyin)
vmxgate.exe selftest                     (tam tanılama zinciri)
vmxgate.exe info                         (bağlantı + RAM eşleme bilgisi)
vmxgate.exe read *explorer.exe 0x400000 200       (süreç VA'dan hexdump)
vmxgate.exe write *notepad.exe 0xADDR AABBCC      (yaz — onay ister)
vmxgate.exe physread 0x1000 128                    (konuk fiziksel okuma)
vmxgate.exe -vv scan *game.exe 4883EC28           (desen taraması, trace log)
vmxgate.exe handles *explorer.exe                 (handle tablosu — deneysel)
```

Konsoldaki her satır zaman damgalı, renkli ve seviyelidir:
`ERR/WRN/INF/DBG/TRC`. `-v` debug, `-vv` trace (sayfa tablosu yürüyüşleri dahil)
gösterir. `--logfile dosya.log` tüm zinciri dosyaya da yansıtır.

**Seçenekler:** `--vmid <pid>` (birden fazla VM açıkken), `--readonly` (yazma
hakkı istemez), `--relaxed` (gevşek .vmem filtreleri), `--offs links=0x448`
(ofsetleri elle zorla), `--yes` (yazma onayını atla).

## 4. Erişim Zinciri (kodda adım adım)

| Adım | API | Açıklama |
|------|-----|----------|
| 1 | `OpenProcessToken` + `AdjustTokenPrivileges` | SeDebugPrivilege (LeechCore: "required to attach to vmware process") |
| 2 | `CreateToolhelp32Snapshot` | `vmware-vmx.exe` keşfi (LeechCore: `EnumProcesses` karşılığı) |
| 3 | `OpenProcess` | VM_READ+VM_WRITE+VM_OPERATION+QUERY — **sürücü yok, ring-3** |
| 4 | `VirtualQueryEx` + `GetMappedFileNameW` | `.vmem` destekli konuk RAM bölgesi (16MB–1TB, RW, commit) |
| 5 | GPA→HVA eşleme | `[0,3GB)→base+GPA`, `[4GB,..)→base+3GB+(GPA−4GB)`; PCI deliği atlanır |
| 6 | `ReadProcessMemory`/`WriteProcessMemory` | konuğun tüm fiziksel belleği |
| 7 | (DLL içi) | DTB + 4-düzey sayfa yürüyüşü, EPROCESS taraması, pslist, handle tablosu |

## 5. Konuk Süreç Keşimi — Otomatik Ofset Kalibrasyonu

EPROCESS ofsetleri Windows derlemesine göre değişir (LeechCore üstündeki
MemProcFS bu işi PDB sembolleriyle çözer; biz burada kalibrasyonla çözüyoruz):

1. **links ofseti:** 4 aday set denenir (`0x448`, `0x2f0`, `0x2e8`, `0x188`).
   Her aday, `Flink`'in kendi DTB'siyle çevrilip bir sonraki EPROCESS'in
   'Proc' etiketine ulaşıp ulaşmadığıyla puanlanır — en çok doğrulayan kazanır.
2. **pid ofseti:** değişmez kural `UniqueProcessId = ActiveProcessLinks − 8`.
3. **isim ofseti:** aday ofsetler oylanır; en çok geçerli (yazdırılabilir,
   3–15 karakter) isim üreten ofset seçilir.
4. **ppid ofseti:** değeri bilinen PID kümesine düşen ofset oylanarak seçilir.

Tüm bu kalibrasyon konsola basılır; `--offs` ile elle de zorlanabilir.
`ps` çıktısında `*` = pslist zincirinde aktif; diğerleri yalnızca fiziksel
tarama (psscan) ile bulunmuş (gizli/sonlanmış olabilecek) süreçlerdir.

## 6. Sınırlamalar (chat raporuyla uyumlu)

- **Veri düzlemi güçlü, yürütme düzlemi yok:** okuma/yazma doğrudan; konukta
  kod çalıştırma/CreateRemoteThread benzeri hazır yol YOK (kernel yapılarını
  elle yamak gerekir — bilinçli olarak uygulanmadı).
- **Handle değerleri konukta geçerli olan değerlerdir** — host tarafında
  kullanılamazlar; yalnızca okunup yorumlanabilirler. `handles` komutu
  deneyseldir (Win10'un kaydırılmış işaretçili girdi kodlamasıyla çözümler).
- VMware ayarında `mainMem.useNamedFile = FALSE` varsa .vmem adlandırılmış
  eşleme oluşmaz (araç bunu tespit edip yol gösterir).
- TPM/SecureBoot açılmış VM'ler desteklenmez (LeechCore ile aynı kısıt).
- 32-bit (WOW64) konuk süreçlerin kullanıcı adresleri 64-bit DTB üzerinden
  okunabilir; ayrı 32-bit DTB çözümlemesi yapılmaz.

## 7. Derleme

**MSVC:** `build\build_msvc.bat` ("x64 Native Tools Command Prompt" içinde).

**MinGW (Windows):** `build\build_mingw.sh` (MSYS2/Git-Bash).

**Linux çapraz derleme:** `CXX=x86_64-w64-mingw32-clang++ build/build_mingw.sh`
(llvm-mingw veya klasik mingw-w64 ile). Bu paketteki `bin/` içerikleri bu
şekilde, statik bağlanarak üretilmiştir.

## 8. Güvenlik / Etik Notu

- Araç yalnızca **kendi laboratuvarınızdaki, size ait VM'lere** karşı kullanım
  için tasarlanmıştır (adli analiz, araştırma, eğitim).
- Konuğa iz bırakmaması "görünmezlik" anlamına gelmez: **host EDR'ı**
  `vmware-vmx.exe`'yi `PROCESS_VM_READ|WRITE` ile açan bir süreci görebilir.
- Oyunlarda kullanım ilgili hizmet şartlarını ihlal edebilir; endüstri yanıtı
  (Vanguard'ın VM reddi, EAC/BattlEye VM yasağı) tespit değil yasak yönündedir.
- VM, host kullanıcısına karşı bir güven sınırı DEĞİLDİR (tasarım gereği;
  bkz. rapor Bölüm 10).

## 9. Kaynaklar

- LeechCore `device_vmware.c` — https://github.com/ufrisk/LeechCore (Device_VMWare wiki)
- MemProcFS — https://github.com/ufrisk/MemProcFS
- Volatility 3 — https://github.com/volatilityfoundation/volatility3
- VIC: Evasive Video Game Cheating via VM Introspection — arXiv:2502.12322
- Chat'teki 35 projelik envanter ve 44 kaynak: `docs/` altındaki rapor

---

## 10. v1.1 — Canlı Saha Notları (2026-11-29, gerçek konukta test)

Gerçek hedef: **VMware Workstation 15.5 / Win10 x64 1909 (18363) konuğu,
2 GB RAM, host Win10 1909 (bellek baskısı altında)**. Köprü üzerinden
uzaktan dağıtılıp çalıştırıldı (`C:\ZaiBridgeFolder`). Üç gerçek bulgu:

### 10.1 Pool tag taraması bu konukta işlemez → yapı-imzalı tarama

`'Proc'` pool tag'i RAM'de 6000+ kez geçmesine rağmen **tek bir gerçek
EPROCESS bile tag başlığı taşımıyordu** (etiketler sıfırlanmış/etiketsiz).
v1.1 bu yüzden tag'e hiç güvenmez; EPROCESS'ler doğrudan yapı imzasıyla
bulunur:

```
EPROCESS+0x00 : DISPATCHER_HEADER — Type=0x03, Size=0x30..0x100
EPROCESS+0x28 : DirectoryTableBase — gerçek PML4 GPA'sı (PCID serbest)
EPROCESS+links: ActiveProcessLinks — Flink/Blink kernel-canonical VA
```

Kalibrasyon (4 links seti: 0x188/0x2e8/0x2f0/0x448) canlı veriyle puanlanır;
18363'te kazanan: **pid=0x2E8 links=0x2F0 name=0x450 ppid=0x3E8 dtb=0x28**.
Aynı PID'li eski (sonlanmış) EPROCESS kopyaları pslist-aktif olan lehine
birleştirilir. DTB'de PCID (alt 12 bit) serbest bırakıldı — VMware konuklarında
standarttır ve eski sürümdeki `(dtb & 0xFFF) != 0` reddi tüm gerçek adayları
eliyordu.

### 10.2 Host bellek baskısı .vmem görünümünü delik deşik eder

LeechCore bölge keşfi birebir doğru olsa da (`RW + .vmem destekli + 2 GB tek
bölge`), host bellek baskısı altında VMware (log: `MemSched ... swapped
221235`) sıcak sayfaları **kilitli host RAM'inde** tutar; .vmem eşlemesi
yalnızca sayfalama dosyası görünümü olur: bazı sayfalar bayat, bazıları sıfır,
EPROCESS/KDBG sayfaları hiç yok. Belirtiler: PML4'ler görünür ama süreç
yapıları yok; SharedUserData'da SystemTime canlı ama +0x330 sabit.

**Çözüm (artık önerilen iş akışı): tararken VM askıya alın (askıya al)**

```
zbx vm suspend 0                 # veya: vmrun -T ws suspend <vmx>
vmxgate.exe -v ps                # .vmem artık TAM RAM görüntüsü
zbx vm start 0                   # bitince devam ettir (resume)
```

Askıya alma işlemi tüm RAM'i diske yazar; tarama donmuş ama eksiksiz bir
görüntü üzerinde yapılır (adli bilişimde standart yaklaşım). Bu konukta
sonuç: **77 süreç (75 pslist-aktif), System + Registry + explorer.exe +
svchost'lar + vmtoolsd + VMProtect + WinRAR...** Tam çıktı:
`vm_surec_listesi.txt`.

### 10.3 `vmrun start` "communication" hatası ve kurtarma

Uzun süren askıya alma agent zaman aşımına düştüyse (vmrun erken öldürüldüyse)
VIX kanalı bozulabilir: `vmrun start` "There was an error in communication"
verir, VMware UI "(Yanıt Vermiyor)"a geçebilir. Kurtarma (askıya alma işlemi
tamamlandıysa güvenlidir — durum tamamen disktedir):

```
1) ps.kill vmware.exe + vmware-vmx.exe        # donmuş süreçler
2) vmrun -T ws start <vmx> nogui              # arayüzsüz devam ettir
   (GUI istersen: vmware.exe <vmx> + Resume'e tıkla)
```

### 10.4 Yeni komut: `diag`

`vmxgate.exe diag` — canlı teşhis modu (sorun çıkarırsa önce bunu çalıştırın):
PML4 sayımı (DTB adayları), KDBG imza taraması, 'Proc' geometri keşfi,
SharedUserData canlılık testi ve **DTB geri-araması** (bilinen PML4 GPA'sını
içeren qword'ları bulup EPROCESS'i kesin konumlar — v1.1 keşfinin anahtarı).

---

## 11. v1.2 — Yürütme Düzlemi: `calluser` (2026-11-29, canlı kanıtlandı)

**Soru:** "Thread açmadan, konuktaki bir sürecin içinde fonksiyon çağrılabilir mi?"
**Cevap:** Evet — konuğa hiçbir şey kurmadan, host'tan, tamamen RAM yazarak.

### 11.1 Yöntem — trap-frame hijack (VMI execution plane)

```
1) Hedef EPROCESS -> PEB keşfi (ofset tablosuz: 0x20..0x600 aralığı taranır,
   PEB->Ldr->InLoadOrder yürüyüşü >=3 MZ modülü ile DOĞRULANIR).
   Hedefin PEB'i konuk pagefile'a taşınmışsa başka sürecin PEB'i kullanılır
   (sistem DLL'leri aynı boot'ta tüm süreçlerde aynı VA'da yüklenir).
2) PEB->Ldr -> modül listesi -> hedef DLL export tablosu -> fonksiyon VA'sı.
3) Konuk RAM'i KTRAP_FRAME imzasıyla taranır:
     [userRIP][CS=0x33][EFLAGS][userRSP][SS=0x2B]
   + RSP hedef DTB altında çevriliyor (frame bu sürecin thread'ine ait)
   + RIP-2'de "0F 05" (syscall) doğrulaması: thread kesin bir stub içinde,
     çağrı sınırında park etmiş (volatile register'lar ABI gereği ölü =>
     shellcode bunları güvenle kullanabilir).
4) Exec bölüm sonu sıfır-dolgu boşluğuna (code cave) shellcode yazılır:
     mov rcx/rdx/r8/r9, imm64 ; mov rax, <fonksiyon> ; jmp rax
   Diziler (UTF-16 metin) ve `ret` thunk'u da aynı mağarada.
5) Askılı VM'de frame'in RIP/RSP slotlarına 2 qword yazılır.
6) Resume: thread syscall'dan user mode'a DÖNERKEN shellcode'a düşer,
   fonksiyon çağrılır, dönüşte orijinal akışına KALDIĞI YERDEN devam eder
   (sysret frame.RSP kullanır; [RSP] orijinal dönüş adresidir; parite
   RSP%16==8 stub girişinde garantili; değilse thunk düzeltir).
```

### 11.2 `--vmem` dosya modu

VMware 15.5'te suspend tamamlanınca vmware-vmx süreci ÇIKABİLİR; RAM'in
tam ve donmuş görüntüsü `.vmem` dosyasındadır. `--vmem <dosya>` ile süreç
yerine dosya doğrudan okunur/yazılır (2 GB konukta GPA = dosya ofseti).
Resume'da VMware bu dosyayı konuğa geri yükler => yazdığın her şey konukta
canlanır. Askı görüntüsü eksiksizdir (canlı işlemci görüntüsündeki
"bayat sayfa" sorunu yoktur).

### 11.3 Komutlar

```text
vmxgate2.exe mods <pid|*ad>                        # modül listesi (PEB->Ldr)
vmxgate2.exe calluser <pid|*ad> [seçenekler]       # KONUKTA USERMODE ÇAĞRI
    --dll user32.dll --func MessageBoxW            # çağrılacak fonksiyon
    --text "..." --caption "..." --type 0x50040    # MessageBox parametreleri
    --rcx/--rdx/--r8/--r9 0x...                    # ham argümanlar (4'e kadar)
    --dry          # yazmadan planla
    --probe        # CANLI VM'de teşhis: frame listele, hedef fonksiyon
                   # aralığında RIP var mı, mağara içeriği (yazma yok)
    --checkslot <gpa>                               # eski yama slotunu oku
vmxgate2.exe --vmem "<vmem yolu>" <komut>           # askıdaki VM dosya modu
```

VM **askıda** olmalı (SystemTime donukluk denetimi otomatik; `zbx vm suspend 0`
+ iş bitince `zbx vm start 0`). Çoklu VM'de resume sonrası vmx PID'si
değişir — `--vmid`'yi güncelle.

### 11.4 Canlı kanıt zinciri (29.11.2026, "Clone of Admib" konuğu)

```
[1] hedef    : explorer.exe (PID 3336, DTB 0x2AE66000)
[3] PEB      : 0xDFD000 (96 modül)  — hedefin PEB'i pagefile'daydı,
              vmtoolsd üzerinden çözüldü (sistem DLL'leri ortak VA)
[4] fonksiyon: user32!MessageBoxW = 0x7FF8885D2380
    (bilgi) ntdll!NtDelayExecution stub: 4C 8B D1 B8 34 00 00 00 ...
     — mov r10,rcx; mov eax,0x34; syscall kapısı (SSN 0x34)
[5] frame    : 48 aday; RIP=0x7FF887329A84 (NtUserMsgWaitForMultipleObjectsEx
              stub'ı), RSP=0x337F5A8, RIP-2 = 0F 05 doğrulandı
[6] mağara   : 0x7FF88732AD90 (win32u.dll .text sonu, 624 bayt ölü dolgu)
[7] shellcode: 52 bayt + UTF-16 diziler yazıldı, geri okundu
[9] yama     : RIP slot -> mağara, RSP slot değişmedi (parite 8 temiz)
    RESUME (zbx vm start 0) — yeni vmx PID 13556
--- PROBE (canlı) ---
[P] eski slot 0xE4AEC68: RIP=7FF887321224 (NtUserWaitMessage!) — frame tüketildi
[P] frame[0]: RIP=NtUserWaitMessage stub, RSP=0x337F068 — AYNI yığın (0x337Fxxx):
    yamalanan thread MessageBoxW'nin MODAL DÖNGÜSÜNDE bekliyor
[P] mağara canlı: 48 B9 00 ... FF E0 (shellcode duruyor) + "vmxgate call..." UTF-16
--- YIĞIN ANALİZİ (read *explorer.exe 0x337F068) ---
    yığın[0x337F568] = 0x7FF8885D23CE  <<<  MessageBoxW+0x4E (dönüş adresi!)
    yığın[0x337F5A8] = 0x7FF88858260D  (orijinal dönüş adresi — korunmuş)
SONUÇ: Mesaj kutusu konuk ekranında AÇIK; thread OK'a basılınca orijinal
akışına kaldığı yerden devam eder. Konukta tek iz: mağaradaki ~200 bayt
(reboot'ta yok olur). Hiçbir thread/process/dosya/sürücü oluşturulmadı.
```

### 11.5 Bilinen sınırlar (v1.2)

- 4 argümana kadar (RCX/RDX/R8/R9). 5+. argümanlar için stack-arg
  genişletmesi gerekir (thunk zinciri ile mümkün, henüz yok).
- Hedef fonksiyonun EXPORT edilmiş olması gerekir (export edilmemiş
  fonksiyon için adres elle bilinmeli — `--rcx` tarzı ham mod eklenebilir).
- Canlı VM'de yama YASAK (yarış) — suspend şart; `--probe` canlıya okunur.
- Hedef thread derin bir beklemedeyse uyanması gecikebilir; seçici
  MsgWait/GetMessage/DelayExecution tercih eder.
- Ortak DLL mağarasına yazmak tüm süreçlerde görünür (ölü dolgu — zararsız).
- LSASS/parola sökümü gibi saldırı senaryoları bilinçli olarak kapsam dışı.

## 12. v1.3 — String argümanlar, ham adres modu, mağara dayanıklılığı (2026-11-29)

Canlı saha deneylerinde (Test_64.exe / MovePlayer) bulunan eksikler giderildi:

- `--rcxs/--rdxs/--r8s/--r9s "metin"` — ANSI string argüman: metin mağara
  içindeki slota yazılır, işaretçisi kayıtçıya konur. `--rcxw...` UTF-16.
  (İlk kullanım: `explorer.exe içinde kernel32!WinExec("C:\...\Test_64.exe", 1)`
  — hedef program konukta bizim tarafımızdan başlatıldı.)
- `--addr 0x...` / `--rva 0x...` — export edilmemiş fonksiyon çağrısı
  (MinGW `--export-all-symbols` olmadan derlenenler dahil).
- `--cave 0x...` — elle mağara seçimi; içerik yine doğrulanır (ölü dolgu
  veya kendi kalıntımız olmalı — canlı koda yazma koruması).
- Mağara kalıntısı tıkanması düzeltmesi: ilk çağrının shellcode'u mağarada
  kalınca ikinci çağrı "ölü dolgu değil" diye reddediyordu. Artık kendi
  52 baytlık imzamız (`48 B9 ... FF E0`, hizalı ofsette) tanınıp yeniden
  kullanılıyor — art arda çağrılar tıkanmıyor.
- Askılı VM'e `--vmid` (süreç) modu: GUI'ye bağlı vmx askıda kalıp .vmem'i
  kilitlediğinde (gle=32) vmx'in kendi eşlemesi üzerinden oku/yaz.
- Yamanın sağ kalımı: `--vmid` ile yazılan yama vmx çıksa bile .vmem dosyasına
  aktarılır; taze vmx ile resume'da yama ÇALIŞIR (SOL hareketi bu yolla
  tetiklendi) — yürütme düzlemi VM süreç yenilenmelerine dayanıklı.

## 13. v1.4 — UYANDIRMA disiplini + güvenilir dörtlü döngü (2026-11-29)

### 13.1 Kök neden analizi: "çağırdım ama olmadı" sendromu

İlk MovePlayer oturumunda SAĞA/AŞAĞI çalışırken SOL/YUKARI "başarısız"
göründü, konsol ENTER spam'ine düştü, VM bir kez kapandı. Derin analiz
üç ayrı katmanı ayrıştırdı:

1. **Tetik katmanı (ana neden):** yamalı thread `NtReadFile`'da PARK
   halindeyse resume tek başına yetmez — konsola GİRDİ gelmesi gerekir.
   Eski betik suspend/resume sonrası değişen pencere düzenine kör sabit
   koordinatla tıklıyor, ardından konum değişmeyince 4 kez ENTER yolluyordu.
   Odak VMware diyaloğuna/konuk masaüstüne kayınca ENTER'lar hedefe
   ulaşmadı; her nafile ENTER oyunda "Geçersiz giriş" + tüm labirent
   yeniden çizimi üretti (spam görünümü), bir ENTER ise odaklı diyaloğun
   varsayılan düğmesine düştü (VM kapanması).
2. **Oyun mantığı katmanı (yanıltıcı):** `MovePlayer` çarpışma kontrolü
   yalnız `'#'` duvarına bakar (disassembly `cmp r8b, 0x23`). (1,2)
   konumundan SOL ve SAĞA gerçek duvara çarpar — fonksiyon ÇAĞRILIR ama
   oyunun kendi kuralı hareketi reddeder; konum değişmez. Bu, "çağrı
   başarısız" ile "hareket reddedildi"nin ayrıştırılmasını zorlaştırdı.
3. **Sunum katmanı (kozmetik):** `MovePlayer` salt mantıktır; labirent
   dizisindeki `@` işareti oyunun kendi giriş döngüsünde güncellenir.
   Doğrudan çağrıda dizi bayat kalır — ekran ile `g_px/g_py` ayrışır
   (veri düzlemiyle diziyi eşitlemek çözüm: `write` ile `@` taşı).

### 13.2 UYANDIRMA yordamı (kaynak koda belgelendi)

`calluser` dosya başlığına UYANDIRMA bloğu eklendi; `HAZIR` çıktısı,
seçilen frame `NtReadFile/MsgWait/GetMessage` parkındaysa artık açıkça
"resume SONRASI hedefi odaklayıp TEK ENTER gönderin" uyarısı basar.

Yordam (`sandbox_scripts/move_v2.py`):
1. VMware penceresi HWND ile bulunur, `GetWindowRect` ile CANLI koordinat
   çözülür (screenshot tahmini yok), başlık çubuğu ortasına tek tıklama.
2. `Ctrl+G` (girdi konuğa yakalanır) → **TEK** ENTER.
3. RAM'den hedef global'ler okunarak doğrulanır; değiştiyse dur.
4. Değişmediyse `calluser --probe --checkslot <ripSlot GPA>` ile yama
   slotu okunur: mağara adresi duruyorsa ENTER konsola ulaşmamıştır
   (odak yeniden çözülür); slot tüketildiyse shellcode çalışmıştır.
5. Toplam en fazla 3 ENTER — spam imkânsız.

`--checkslot`'taki sabit kodlanmış mağara karşılaştırması (0x7FF88732AD90,
eski oturum kalıntısı) kaldırıldı; yorum operatöre bırakıldı.

### 13.3 Sonuç: 8/8 güvenilir dörtlü döngü (29.11.2026, v1.4 ile)

Oyun konumu (1,2)'den başlayıp tam tur atıldı — **her yön, her seferinde
TEK ENTER ile**, RAM doğrulamalı (`g_px/g_py/skor/yem`), sıfır spam,
sıfır çökme:

| # | Çağrı | Önce | Sonra | ENTER |
|---|---|---|---|---|
| 1 | MovePlayer(3) YUKARI | (1,2) | (1,1) | 1 |
| 2 | MovePlayer(2) SAĞA | (1,1) | (2,1) | 1 |
| 3 | MovePlayer(1) SOL | (2,1) | (1,1) | 1 |
| 4 | MovePlayer(4) AŞAĞI | (1,1) | (1,2) | 1* |

\* Bir aşamada yama, resume'da kendiliğinden tetiklendi: thread o kez
kendi kendine tamamlanan bir syscall'da (NtWriteFile/kısa bekleme)
park halindeydi — harici ENTER gerekmedi (bkz. §13.1/1).

Kanıt: `evidence/moveplayer_kanit_zinciri.txt` (v2 günlükleri:
`evidence/move_v2_log.txt`), ekran görüntüleri `evidence/screenshots/`.

---

## 14. v1.5 — DERİN INTROSPECTION PAKETİ (2026-11-29/30)

### 14.1 Yeni komutlar (tam liste: `vmxgate3.exe help`)

```text
psfull [pid|*ad]      süreç listesi TÜM değerlerle: oturum, thread sayısı,
                      token, EPROCESS VA, oluşturma zamanı, PEB, ImagePath,
                      CommandLine (alanlar canlı oylamayla kalibre)
threads <pid|*ad>     süreç thread'leri: TID, durum, bekleme nedeni,
                      StartAddress, Win32Start, TEB, KTHREAD GPA
                      (ETHREAD fiziksel taraması + alan oylaması)
handles <pid|*ad>     handle tablosu v2: kalibre edilmiş nesne çözücü
                      (5 dönüşüm adayı canlı EPROCESS çapasıyla yarışır),
                      erişim maskesi, tip adı (ObTypeIndexTable destekli)
pe <pid|*ad> <mod>    modül PE çözümlemesi: section tablosu, EXPORTLAR
                      (python27.dll!Py_None gibi), importlar
vads / free <pid|*ad> VA-uzay haritası: eşlenmiş/standby bölgeler +
                      SERBEST boşluklar (sayfa tablosundan; metin2client
                      örneğindeki "free bellek" görünümü)
search <pid|*ad> ...  jokerli (??) desen, dize, değer (u32/u64/i32/i64)
                      araması; --max sonuc sınırı
peek <pid|*ad> <va>   adresin ilk N baytı (varsayılan 5)
ver                   VMware sürümü (vmware-vmx.exe dosya sürümü) + host
                      CPU/RAM/OS bilgisi
vms                   VM envanteri: kayıtlı VM'ler (inventory.vmls),
                      hangisi çalışıyor, guestOS, RAM ayarı
vmstart/vmstop/vmsuspend   vmrun sarmalayıcı (başlat/durdur/askıya al)
kernel                konuk kernel keşif zinciri (aşağıda)
guard [--dur] [--prefix]   CE-GUARD: NtOpenProcess yakala&engelle (bkz.
                      docs/CE_GUARD.md)
```

### 14.2 v1.5 kök-neden düzeltmeleri (canlı saha bulguları)

1. **`VgProcess.linksVa` flink kayması**: eski kod süreç listesinde
   `linksVa` alanına FLINK değerini (bir SONRAKİ sürecin links VA'sini)
   yazıyordu → "linksVa - offsLinks" bir sonraki sürecin EPROCESS VA'sini
   üretiyordu → thread/handle/kernel çapaları hep bir kaymış (thread'ler
   yanlış sürece atfediliyor, handle çözücüsü çapa bulamıyordu). Düzeltme:
   pslist yürüyüşünden (GPA→VA) haritası toplanır, her süreçe KENDİ VA'si
   atanır. TEB ClientId ile çapraz doğrulandı.
2. **Transition (standby) sayfalar**: askıdaki VM'de hedef sürecin kullanıcı
   sayfaları transition'a düşebiliyor (PTE.present=0, bit11=1, PFN geçerli —
   veri RAM'de!). Sayfa gezgini artık bunları çeviriyor → "hedefe ait trap
   frame bulunamadı" hatasının kök nedeni çözüldü (x1).
3. **KPTI KERNEL CR3 ayrımı**: System+0x28 (DirectoryTableBase) bazı
   sistemlerde nt imajını eşlemeyen görünüm veriyor. Kernel CR3,
   self-referans PML4'ler taranarak "nt başlığını eşleyen tablo" olarak
   bulunur (kanıt: 0x1AA000).
4. **Handle girdi kodlaması**: Win10 18363'te `nesne = 0xFFFF000000000000 |
   (q0 >> 16)` (T1) — v1'in ham işaretçi varsayımı yanlıştı; v2 çözücü
   kodlamayı canlı çapayla kendisi keşfeder.
5. **Sayfa-parça okumaları**: nt imajının içinde eşlenmemiş sayfa delikleri
   var — 64KB toplu okuma başarısız oluyor; sayfa-sayfa + kayan tampon.

### 14.3 `kernel` keşif zinciri (hepsi PDB'siz, RAM'den)

```
[0] KERNEL CR3   self-ref PML4 + nt-başlığı eşleme testi (KPTI)
[1] nt tabanı    fiziksel PE taraması (4-32MB) + phys→VA (slot 0x1F0) +
                 NtOpenProcess EXPORT doğrulaması
                 (örnek: nt=0xFFFFF80132E0A000, NtOpenProcess=0xFFFFF80133426A30)
[2] KPCR         sayfa-hizalı self-gösterge taraması; gs:0x188 →
                 CurrentThread; KTHREAD→Process ofseti System EPROCESS ile
                 doğrulanır (18363: +0xB8)
[3] SSN          nt!ZwOpenProcess stub'ından (örnek: 0x26)
[4] SSDT dizisi  nt sayfalarında 64-girdi imza taraması +
                 SSDT[SSN] == NtOpenProcess ALTIN çapraz doğrulaması
[5] PsProcessType → ObTypeIndexTable (handle tip adları için)
[6] nt .text sonu mağarası (guard stub yuvası)
```

Ayrıntılı dokümanlar: `docs/METHODS.md` (ring/hipervizör mimarisi),
`docs/CE_GUARD.md` (OpenProcess yakalama), `docs/DEPTH_ROADMAP.md`
(derinlik katmanları + yol haritası).
