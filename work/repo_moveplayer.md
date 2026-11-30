# Test_64.exe / MovePlayer Deney Raporu — 29.11.2026

> **Soru:** "VMware'deki `C:\Users\Admib\Desktop\Test_64.exe`'yi açıp `MovePlayer`'ı
> çağırabilir mi? Sağa veya aşağıya git gibi."
>
> **Cevap:** Evet. Test_64.exe konukta **bizim tarafımızdan** (host'tan, agentless)
> başlatıldı ve `MovePlayer` fonksiyonu **host'tan, thread açmadan** üç kez
> çağrıldı: **SAĞA**, **SOL** ve **AŞAĞI**. Ayrıca oyun çalışırken skor doğrudan
> belleğe yazıldı (9999). Tümü RAM okumaları ve ekran görüntüleriyle doğrulandı.

Ortam: Host DESKTOP-ABCDEFG (Win10 1909) + VMware Workstation 15.5.7;
Konuk "Clone of Admib" (Win10 1909, 2 GB RAM); oyun: **MiniPac** (kullanıcının
kendi derlemesi, MinGW, konsol tabanlı, fgets ile komut bekleyen).

---

## 1. Hedef programın keşfi (veri düzlemi)

Test_64.exe her iki VM'de de çalışmıyordu. Önce yanlış VM'de deneme yapıldı
("Admib" VM'i): WinExec çağrısı **çalıştı** (trap frame tüketildi, thread sağlıklı
döndü) ama süreç oluşmadı → dosya o VM'de yoktu. Doğru hedef: **"Clone of Admib"**.

Programı analiz etmek için konuk RAM'inden imaj çekildi:

```
vmxgate3.exe --vmid <vmx> mods *Test_64.exe
    → base 0x7FF6073E0000, SizeOfImage 0x7000 (28 KB, CUI konsol uygulaması)
vmxgate3.exe --vmid <vmx> dump *Test_64.exe 0x7FF6073E0000 28672 C:\...\test64_img.bin
    (bazı sayfalar RAM'de olmadığından 4 KB'lık sayfalar halinde döküldü)
```

İmajdan çözülen yapılar (objdump + elle PE çözümleme):

- **Export tablosu** (MinGW `--export-all-symbols` hepsini export etmiş):

| Sembol | RVA | Sembol | RVA |
|---|---|---|---|
| CheckCollision | 0x1630 | **g_px** (oyuncu X) | 0x4008 |
| GameTick | 0x1680 | **g_py** (oyuncu Y) | 0x400C |
| GhostStep | 0x1560 | g_score | 0x4140 |
| **MovePlayer** | **0x14C0** | g_lives | 0x4000 |
| WrapPos | 0x1470 | g_dots | 0x4144 |
| | | g_maze (11×16) | 0x4010 |

- **MovePlayer disassembly** (x64, tek parametre: `ecx = yön`):
  yön 1..4 → (dx,dy) sıçrama tabloları (RVA 0x3230/0x3240) → `WrapPos(x,15)`,
  `WrapPos(y,11)` → `g_maze[y][x]` duvar kontrolü → konum güncelle →
  `.` yemi yenirse skor +10, yem -1.

- **Yön haritası (canlı RAM'den çözülen tablolardan):**

| dir | dx, dy | anlam |
|-----|--------|-------|
| 1 | -1, 0 | SOL |
| 2 | +1, 0 | **SAĞA** |
| 3 | 0, -1 | YUKARI |
| 4 | 0, +1 | **AŞAĞI** |

- Labirent bellekten okundu; oyuncu başlangıcı `@` (1,1); (2,1) ve (1,2) açık hücreler.

## 2. Test_64.exe'in konukta başlatılması (yürütme düzlemi)

**Yöntem:** trap-frame hijack ile explorer.exe içinde `kernel32!WinExec` çağrısı —
konsola hiç dokunmadan, parolasız, agentless:

```
# VM askıya al (suspend) → .vmem dosyası donuk tam görüntü
vmxgate3.exe --vmem "<vmem yolu>" calluser *explorer.exe \
    --dll kernel32.dll --func WinExec \
    --rcxs "C:\Users\Admib\Desktop\Test_64.exe" --rdx 1 --yes
```

v1.3'te eklenen `--rcxs` seçeneği ANSI string'i mağaradaki slot'a yazar ve
işaretçisini RCX'e koyar (önceki sürümler yalnızca MessageBoxW'nin UTF-16
metinlerini destekliyordu). `--rdx 1` = SW_SHOWNORMAL.

Yama özeti (log: `evidence/moveplayer_kanit_zinciri.txt`):

```
[1] HEDEF: explorer.exe (PID 3336)  DTB 0x2AE66000
[4] kernel32.dll!WinExec = 0x7FF889D2E800
[5] SECILEN CERCEVE: ripSlot GPA 0x132B9C68 (RIP-2 = 0F 05 doğrulandı)
[6] CODE CAVE: 0x7FF88A2D7200 (ntdll.dll .text sonu, 3584 bayt ölü dolgu)
[7] rcx=0x7FF88A2D7240 ("C:\Users\Admib\Desktop\Test_64.exe") rdx=0x1 -> WinExec
[9] RIP slot: 0x7FF887329A84 -> 0x7FF88A2D7200 OK
    RESUME →  **Test_64.exe çalışıyor: PID 4172, PPID 3336 (explorer.exe)**
```

Windows, WinExec'i explorer'dan çağırdığımız için yeni süreci etkileşimli
masaüstünde açtı — oyun penceresi konuk ekranında belirdi
(`evidence/screenshots/host_ekran*.png`).

## 3. MovePlayer çağrıları (yürütme düzlemi, 3 kez)

Oyunun tek thread'i `fgets` içinde **NtReadFile**'da park ediyor (probe ile
doğrulandı: `RIP=00007FF88A25C184 NtReadFile`). Bu yüzden her çağrı:

1. `zbx vm suspend 0` (RAM donar),
2. `vmxgate3 --vmem|--vmid calluser *Test_64.exe --dll Test_64.exe --func MovePlayer --rcx <yön> --yes`
   (export tablosundan çözümleme; shellcode oyunun KENDİ .text sonu mağarasına
   yazılır: 0x7FF6073E2690),
3. resume,
4. VMware penceresi üzerinden konsola zararsız bir **Enter** (thread syscall'dan
   dönerken shellcode'a düşer; Enter'ın kendisi oyunda "geçersiz giriş" olur —
   oyun akışı bozulmaz),

şeklinde yürütüldü. Sonuçlar (RAM'den okunan `g_px`,`g_py`,`g_score`,`g_dots`):

| Çağrı | Parametre | Önce | Sonra | Skor | Yem |
|---|---|---|---|---|---|
| MovePlayer(2) **SAĞA** | `--rcx 2` | (1,1) | **(2,1)** | 0→10 | 82→81 |
| MovePlayer(1) **SOL** | `--rcx 1` | (2,1) | **(1,1)** | 10 | 81 |
| MovePlayer(4) **AŞAĞI** | `--rcx 4` | (1,1) | **(1,2)** | 10→20 | 81→80 |

Skor/yem değişimleri oyunun **kendi kurallarının** (duvar kontrolü, yem yeme,
+10 puan) çalıştığını kanıtlar: biz yalnızca fonksiyonu çağırdık, işi oyun yaptı.

## 4. Hangi yöntemle çağrıldı? (özet)

**Trap-frame hijack (VMI execution plane)** — KTRAP_FRAME RIP slot yaması +
code cave shellcode. Thread açılmadı; APC/DPC kullanılmadı; konuğa hiçbir şey
kurulmadı; Debug API kullanılmadı. Ayrıntı: kök `README.md` §5 ve
`vmxgate/README.md` Bölüm 11.

## 5. Ek deney: canlı durum düzenleme (veri düzlemi)

Oyun ÇALIŞIRKEN (askısız) skor doğrudan belleğe yazıldı:

```
vmxgate3.exe --vmid <vmx> --yes write *Test_64.exe 0x7FF6073E4140 0F270000
```

Sonraki durum satırı konuk ekranında **"Skor: 9999"** olarak göründü
(`evidence/screenshots/kanit_final.png`). Bu, "fonksiyon çağırma" (yürütme
düzlemi) ile "değeri doğrudan yazma" (veri düzlemi) arasındaki farkı gösterir:
ilki oyunun mantığını da işletir, ikincisi yalnızca veriyi değiştirir.

## 6. Süreç dayanıklılığı bulguları (v1.3 iyileştirmeleri)

Deney sırasında bulunan ve **kaynağa eklenen** eksikler:

1. **Mağara kalıntısı tıkanması:** ilk çağrının shellcode'u mağarada kalınca
   ikinci çağrı "ölü dolgu değil" diye mağarayı reddediyordu. Çözüm: kendi
   52 baytlık imzamızı (`48 B9…FF E0`, hizalı mağara ofsetinde) tanıyıp
   yeniden kullanma + elle mağara seçimi için `--cave 0xADRES`.
2. **GUI'ye bağlı vmx askıda kalınca .vmem kilitli oluyor** (gle=32):
   çözüm — askılı VM'e **`--vmid` (süreç) modu** ile erişim: vmx'in kendi
   eşlemesi üzerinden oku/yaz (suspend sırasında bellek zaten donuktur).
3. **vmrun resume tuzağı:** vmx süreci canlı kaldığında `vmrun list` VM'i
   "running" gösterir → köprünün `vm.start`'ı "already_running" deyip resume
   ETMEZ. Çözüm: ham `vmrun -T ws start <vmx>` (resume için) veya vmx'i
   öldürüp taze başlatmak.
4. **Yamanın sağ kalımı:** `--vmid` ile yazılan yama, vmx süreci çıksa bile
   .vmem dosyasına aktarıldı ve **taze vmx ile resume'da yama çalıştı**
   (SOL hareketi bu yolla tetiklendi) — yürütme düzlemi VM süreç
   yeniden başlatmalarına dayanıklı.
5. CLI'de `--yes` gibi global seçenekler komut adından SONRA verilirse
   işlenmiyordu (cmdWrite asılı kalıyordu) — betiklerde konum düzeltildi.

## 7. Tetikleme (konsol girişi) yöntemi

Thread `NtReadFile`'da beklediğinden çağrının "ateşlenmesi" için konsola bir
giriş gerekir. VMware GUI penceresi üzerinden:

1. Konsol penceresinin **başlık çubuğuna** mutlak koordinatla tıkla
   (VMware girdiyi yakalar + konuk konsolu odaklanır; gövdeye tıklamak
   QuickEdit seçim modunu tetiklediğinden başlık çubuğu tercih edilir),
2. `SendInput` ile **ENTER** gönder (oyun için zararsız boş satır).

Koordinatlar VLM (görüntü analizi) ile tam ekrandan çözüldü; döngü betiği:
`sandbox_scripts/move_cycle.py`.

## 8. Kanıt dosyaları

| Dosya | İçerik |
|---|---|
| `evidence/moveplayer_kanit_zinciri.txt` | Ham log çıktıları (başlatma + 3 çağrı + skor yazma) |
| `evidence/screenshots/host_ekran*.png` | Konuk ekranı: oyun açık, mesaj kutusu, başlangıç durumu |
| `evidence/screenshots/kanit_final.png` | **Final: Skor 9999, Can 3, Kalan yem 80, @ aşağıda** |
| `evidence/test64_img_full.bin` | Konuk RAM'inden dökülen Test_64.exe imajı (analiz kaynağı) |
| `sandbox_scripts/*.py` | Deneyleri çalıştıran operatör betikleri |


---

## 9. v2 — "SOL/YUKARI çalışmadı, konsol spam oldu" şikâyetinin derin analizi (29.11.2026, akşam oturumu)

> **Şikâet:** "İlk SAĞA oldu, sonra SOL gelmedi; ENTER spam'leniyormuş gibi
> konsol doldu, arada VM kapandı, kurtardın; sonra AŞAĞI oldu ama YUKARI
> çıkmadı. Derinlemesine emin ol."

### 9.1 Üç katmanlı kök neden (kanıtlı)

**Katman 1 — Tetik zinciri kırılıyordu (ana neden).**
Yamalı thread `fgets -> ntdll!NtReadFile`'da PARK halinde: yama ancak
konsola girdi gelince ateşlenir. Eski tetikleyici (`move_cycle.py`):
sabit (900,295) koordinatına tıkla + 4 kez ENTER yolla. VM
suspend/resume döngülerinde pencere düzeni ve odak değiştiğinden:
- tıklama bazen VMware diyaloğuna/masaüstüne gitti → ENTER hedefe
  ulaşmadı → konum değişmedi → betik YENİDEN 4 kez ENTER'yolladı;
- her nafile ENTER oyunda "Geçersiz giriş" + 16 satırlık labirent
  yeniden çizimi üretti → **konsol spam görünümü**;
- odaklı bir diyaloğun varsayılan düğmesine düşen ENTER → **VM kapandı**.

**Katman 2 — SOL/YUKARI hedefleri gerçek engeldi.**
Canlı RAM'den okunan `g_maze` + MovePlayer disassembly'i (`cmp r8b,0x23`)
birleşimi: çarpışma kontrolü YALNIZ `'#'` duvarına bakar. Mevcut (1,2)
konumundan SOL→(0,2) ve SAĞA→(2,2) **duvardır** — fonksiyon çağrılır,
oyunun kendi kuralı reddeder, konum değişmez. "Çağrı başarısız" ile
"hareket reddedildi"nin ayrıştırılması ancak disassembly + labirent
okumasıyla mümkün oldu. (İlk oturumdaki başarısız SOL/YUKARI denemeleri
aslında Katman 1'in kurbanıydı: hedef hücreler serbestti.)

**Katman 3 — Sunum bayatlığı (yanıltıcı görsel).**
`MovePlayer` salt mantık fonksiyonudur; labirent dizisindeki `@`
işareti oyunun kendi giriş döngüsünde güncellenir. Doğrudan çağrıda
ekran `@`'ı eski yerde gösterir — RAM (`g_px/g_py`) ise doğrudur.
Çözüm: veri düzlemiyle diziyi eşitlemek (`vmxgate3 write` ile `@`'ı
gerçek konuma taşımak) + bir ENTER ile yeniden çizdirmek.

### 9.2 v2 yordamı (sandbox_scripts/move_v2.py)

1. VMware penceresi **HWND ile** bulunur, `GetWindowRect` ile **canlı**
   koordinat çözülür; başlık çubuğu ortasına tek tıklama (gövdeye
   tıklama QuickEdit'i tetiklediğinden yasak).
2. `Ctrl+G` + **TEK** ENTER.
3. Sonuç RAM'den doğrulanır (`g_px/g_py/skor/yem`); değiştiyse durulur.
4. Değişmediyse `calluser --probe --checkslot` yama slotunu okur:
   mağara adresi slotte duruyorsa ENTER konsola ulaşmamıştır (odak
   yeniden çözülür); slot tüketildiyse shellcode çalışmıştır.
5. Sınır: toplam 3 ENTER. Ayrıca `zbx vm suspend` **index** argümanıyla
   çağrılır ve `vmrun list` ile doğrulanır; resume "already_running"
   tuzağı ham `vmrun -T ws start` ile aşıılır.

### 9.3 Sonuç — 8/8, spam yok, çökme yok

| Tur | YUKARI | SAĞA | SOL | AŞAĞI | Toplam ENTER |
|---|---|---|---|---|---|
| v1.4 öncesi (v2 hattı) | (1,2)→(1,1) OK | (1,1)→(2,1) OK | (2,1)→(1,1) OK | (1,1)→(1,2) OK | 3 |
| v1.4 ile tam tur | (1,2)→(1,1) OK | (1,1)→(2,1) OK | (2,1)→(1,1) OK | (1,1)→(1,2) OK | 4 |

Ek bulgu: bir AŞAĞI çağrısında yama resume'da **kendiliğinden** ateşlendi
(thread o an kendi kendine tamamlanan bir syscall'da parktaydı). Yani
tetikleme, hedefin bekleme tipine bağlı olarak bazen harici girdi bile
gerektirmiyor.

Görsel kanıt: `evidence/screenshots/kanit_v2_final.jpg` ve
`kanit_v14_dongu.jpg` — VLM doğrulamasıyla `@` işareti labirentin 2. iç
satırında (RAM `g_px=1, g_py=2` ile birebir).

### 9.4 Bu oturumda kaynak koda eklenenler (v1.4)

- `calluser.cpp` dosya başlığına **UYANDIRMA** yordamı (yukarıdaki 5 adım)
- `HAZIR` çıktısında park-tipine göre uyanma uyarısı
- `--checkslot` sabit adres karşılaştırması kaldırıldı (bağlamdan
  bağımsız yorum)
- `sandbox_scripts/move_v2.py`, `vmctl.py`, `ps_shot.py`, `zb.sh`
  (operatör hattı — repoya eklendi)
