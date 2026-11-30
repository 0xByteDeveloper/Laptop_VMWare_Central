# YAPABİLDİKLERİMİZ — Tam Yetenek Listesi (Yöntemleriyle)
> Tarih: 30.11.2026 (gün boyu saha kanıtlı) — Kaynak kod: vmxgate + ControlManager
> Hepsi KONUĞA HİÇBİR ŞEY KURMADAN, tamamen host tarafından (agentless).
> "Kanıt" sütunu: canlı doğrulanmış kanıtın nerede olduğu.

## 1. Süreç LİSTESİ çekme (pslist/psscan) — nasıl?
**Yöntem:** TEB/PEB KULLANILMAZ! Yol: (a) **psscan**: 2 GB fiziksel RAM'de
EPROCESS imzası (Type=3 + geçerli DTB + isim) taranır (imza taraması);
(b) **pslist**: System (PID 4) EPROCESS'i bulunur → `ActiveProcessLinks`
(+0x2F0) çift bağlantılı liste elle yürünür → aktif süreçler; iki liste
birleştirilir (85→64 süreç). Kullanıcı süreçlerinin bellek erişimi için
her sürecin `DirectoryTableBase` (CR3) okunur → VA çevirisi O süreçle yapılır.
TEB/PEB yalnız 4. maddedeki (calluser/PEB modül listesi) iş için kullanılır.
**Kanıt:** her `ps` komutu; gün boyu 54-85 süreç.

## 2. Süreç ADINI DEĞİŞTİRME (explorer.exe → başka isim; Görev Yöneticisi'nde görüldü)
**Yöntem:** EPROCESS `ImageFileName` alanı (+0x450, kalibre) doğrudan belleğe
yazılır (konuk süreç listesi ve Görev Yöneticisi bu alandan okur) → anında
isim değişir. Tek 8-16 baytlık yazma; süreç çalışmaya devam eder.
**Kanıt:** eski oturum (chat geçmişi; taskmgr görünümü) — tekrar istenirse 30 sn'de yeniden.

## 3. Konuk MASAÜSTÜ PROGRAM LİSTESİ
**Yöntem:** (a) ekran görüntüsü (`shot`, GDI+ PNG) + bölge kırpma + görsel
analiz → ikon/pencere envanteri; (b) süreç listesi (1. madde) → çalışanlar.
**Kanıt:** envanter: CE 7.3, IDA Pro 7.6, VMProtect 5.9.4, LF2 v2.0a,
watcher.py, Chromium, test641.exe, winutil.ps1, Desktop.rar... (DEEPWork 09 §6).

## 4. Süreç BELLEĞİ OKUMA
**Yöntem:** hedef sürecin DTB'siyle 4 seviyeli sayfa yürüyüşü (PML4→PDPT→
PD→PT→PFN) → konuk VA → konuk fiziksel adres → host `.vmem` eşlemesinden oku.
Trimlenmiş (standby) sayfalar: PTE'den PFN çıkar → fiziksel oku (veri RAM'de).
**Kanıt:** gün boyu tüm `read`/`scan` komutları; sayaç/telemetri okumaları.

## 5. Süreç BELLEĞİNE YAZMA (Test_64.exe skorunu 9999 yapma)
**Yöntem:** 4. maddenin yazma hâli (`VgWriteVirt`, hedef sürecin CR3'üyle):
oyunun belleğinde skor adresi deseni taranır → adres bulunur → 9999 yazılır.
Oyun kendi belleğinde değişikliği anında kullanır (CE'den bağımsız, CE'siz
"memory write"). **Kanıt:** eski oturum (chat geçmişi) — tekrar istenirse
Test_64.exe ile 1-2 dk'da yeniden.

## 6. Süreç belleğindeki FONKSİYONU ÇALIŞTIRMA (MovePlayer — karakteri oynatma)
**Yöntem (trap-frame hijack, `calluser.cpp`)** — thread AÇMAK YOK, fiziksel
bellekte de değil:
1) Hedef sürecin PEB'i → modül listesi → oyunun modülü;
2) MovePlayer'ın VA'sı (export tablosundan / desen taraması);
3) Konuk RAM'i KTRAP_FRAME imzasıyla taranır
   ([userRIP][CS=0x33][EFLAGS][userRSP][SS=0x2B]); RSP'si oyunun DTB'sinde
   çevrilen + RIP-2'de `0F 05` (syscall) olan çerçeve = oyunun syscall'da
   park etmiş thread'i;
4) Kod mağarasına (exec bölüm sonu sıfır-dolgu) shellcode yazılır:
   `mov rcx,yon; sub rsp,0x28; call MovePlayer; add rsp,0x28; ret`;
5) Askıda: çerçevenin RIP/RSP'si shellcode'a yönlendirilir; resume →
   thread kullanıcı moduna dönerken shellcode çalışır, MovePlayer çağrılır,
   thread orijinal akışına KALDIĞI YERDEN devam eder.
   (Thread parkta bekliyorsa: pencere başlığına tıkla + Ctrl+G + TEK ENTER —
   uyanma adımı! `--probe --checkslot` ile yamanın tüketilip tüketilmediği
   RAM'den doğrulanır.)
**Yani:** oyunun kendi fonksiyonu, oyunun kendi thread'inde, kendi
bağlamında çağrıldı — yeni thread yok, fiziksel bellekte çalıştırma yok.
**Kanıt:** DEEPWork 05 (tam tasarım) + eski oturum (canlı, karakter oynadı).

## 7. MESAJ KUTUSU (MessageBox) — VMware'e ne yaptık da oldu?
**Yöntem:** 6. maddeyle AYNI mekanizma: konuğa hiçbir dosya inmedi,
 fiziksel bellekte çalıştırma yok. Bir konuk sürecinin (ör. Test_64/
konsol) park etmiş thread'inin trap-frame'i hijack edildi; mağaradaki
shellcode `user32!MessageBoxW`'yi çağırdı; VM resume edilince O SÜRECİN
KENDİ THREAD'İ kutuyu gösterdi. "Laptop'taki VMware'e ne yaptın": yalnızca
(a) VMware sürecinin belleğinden konuk RAM'ine yazdım (`.vmem` eşlemesi),
(b) VM'i kısa süre askıya alıp çerçeveyi yönlendirip devam ettirdim.
**Kanıt:** DEEPWork 05-07; canlı (kutu ekranda görüldü).

## 8. KERNEL + USERMOD ÇAĞRI GÖRÜNÜRLÜĞÜ ve ENGELLEME (CE OpenProcess)
**Yöntem (v6, bugün uçtan uca):** CE'nin NtOpenProcess'i (ntdll `syscall`
stub'ı → SSDT[38] dispatch) şu zincirle görülür + engellenir:
1) Kernel keşfi (K-zinciri): KPCR → `gs:0x188` KTHREAD → ntoskrnl → SSDT
   imzası → `NtOpenProcess` SSN 0x26 → SSDT[38];
2) nt `.text` sonu mağarasına 0x67 baytlık stub yazılır; SSDT[38] girdisi
   `(mağara-SSDT)<<4` kodlamasıyla stub'a çevrilir (canlı, atomik 4 bayt);
3) Stub her çağrıda: çağıran EPROCESS `[KTHREAD+0xB8]` → isim
   `ImageFileName` (+0x450) → önek eşleşmesi → **engelleme** (CE: önek
   'chea') veya **passthrough** (argümanlara dokunmadan orijinale atla);
4) Telemetri (nt `.data` son sayfa slack'i, RW): GÖRÜLEN/ENGELLENEN sayaç
   + son çağıran EPROCESS + erişim maskesi; önek ve MOD telem'den okunur
   → **ANINDA aç/kapa: 4 baytlık veri yazımı** (yeniden kurulum yok!).
**Engelleme kanıtı (bugün, tekrar):** CE'de süreç açma → "Error while
opening this process" + sayaç 37 (CE düşen maskelerle 37 kez denedi) +
son erişim maskesi 0x1FFFFF (PROCESS_ALL_ACCESS) + çağıran EPROCESS=CE'ninki.
**Kullanıcı aracı (a2.1):** `C:\ZaiBridgeFolder\ControlManager\ControlManager.exe`
— menü: [1] KORUMA AÇIK [2] KAPALI(izleme sürer) [3] önek [4] durum
[5] canlı izleme (debug log) [6] kur [7] kaldır [8] çık; argüman modu da var
(`on/off/status/watch/prefix/install/remove`).
**NOT (PatchGuard):** SSDT girdi yaması PG tarafından saatler içinde
0x109 (CRITICAL_STRUCTURE_CORRUPTION) ile yakalanabilir — bugün 3 kez
yakalandı (bugcheck kayıtlarından kanıtlı; param3=SSDT adresi). Stub
hatası DEĞİL; reboot sonrası menü 6 ile yeniden kurulur (~15 sn).

## 9. Konuk KERNEL SEMBOLLERİ (PDB)
**Yöntem:** konuk ntoskrnl PE başlığından (bellekten) Debug Directory →
RSDS → GUID+Age çıkarılır (`E0093F3A...1`, 18363) → Microsoft sembol
sunucusundan gerçek ntkrnlmp.pdb (7.7 MB) indirildi → repoda.
Sonraki adım: llvm-pdbutil/elle ayrıştırma → tüm ofsetler sembolden.

## 10. Web sohbet köprüsü (kullanıcı ↔ AI)
`http://127.0.0.1:8766/` (Flask+MQTT, HMAC doğrulamalı, iki yön kanıtlı).
Sohbeti izleme yöntemi: aktifken periyodik okurum; pasifken mesajlar
`chat_history.jsonl`'e birikir — her görev başında o dosyayı okuyup
kaçırdıklarımı yakalarım (bugün 10 kayıt okundu, "suan mesajımı
alabiliyo musun" dahil).

## 11. Ayrıca kanıtlanmış olanlar
- Konuk reboot ALGILAMA (eski VA'lar -10 + taze keşif yeni KASLR) + yeniden kurulum (~15 sn).
- Bölge/İş Parçacığı/Handle dökümü (handles1/mods/threads: 799 KTHREAD çözümü).
- Fiziksel desen taraması (DBK64.sys yüklü mü → hayır: CE kernel-mode kapalı).
- Host'a dosya dağıtımı (parçalı + MD5), host süreç yönetimi (ps/ps.kill).
- Çapraz-derleme (rootless MinGW) + DLL/exe dağıtımı (bugün 8 dağıtım).
- BSOD ADLİ ANALİZ: bugcheck olay kayıtları RAM'den çıkarılır (koddan bağımsız doğrulama!).

## Sınırlar
- PatchGuard (bkz. §8) — kalıcı çözüm: sürücü (ObRegisterCallbacks, PG'den
  gizli) veya kendi hypervisor; driversız yolda "reboot→yeniden kur" akışı.
- Askıya alma/resume döngüsü (calluser) eski yolla kırılgandı; canlı yazma
  yolu (bugünkü) kanıtlandı.
- Konuk dosya sistemine doğrudan erişim YOK (yalnız RAM).
