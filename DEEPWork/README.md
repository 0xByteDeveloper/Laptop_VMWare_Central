# DEEPWork — Derin Araştırma Paketi

> Bu klasör, **Laptop → VMware konuk (Windows 10 → Windows 10) tam
> kontrol** projesinin derin araştırma katmanıdır. Kaynağı: kullanıcı
> ile chat.z.ai'deki "Token ile Chat Girişi ve Kod Derleme" sohbetinin
> (glm-5.3) API üzerinden tam içeriğinin çözümlenmesi + GitHub
> (kullanıcı token'ı ile search/repo/kod API'leri) + çekirdek
> yapısı kaynaklarının (Vergilius, MS Learn, repnz, DRAKVUF, LeechCore)
> doğrulaması. Tarih: 30.11.2026.

## Neden var?

Chat'teki iş, kabiliyet olarak zaten çok ilerideydi (bkz. ana
[README](../README.md)): parolasız konuk süreç/bellek erişimi, thread
açmadan fonksiyon çağırma, 8/8 MovePlayer... Ama son aşamada **ENTER/odak
döngüsüne** takıldı ve son istek seti yanıtlanamadan kesildi. DEEPWork'ün
görevi:

1. **Teşhis** — ne istendi, ne yapıldı, döngü neden oluştu (01),
2. **Emsal taraması** — bu işi yapan ekosistem var mı, nasıl yapıyor (02),
3. **Yapı referansı** — ntoskrnl/TEB/PEB tam ofset tabloları, ampirik
   kalibrasyonla doğrulanmış (03),
4. **VMware katmanı** — konuk RAM'inin host'taki doğası ve tüm kontrol
   kanallarının karşılaştırması (04),
5. **Kesin çözüm** — girdisiz/odaksız tetik kitabı: **APC teslimi** (05),
6. **Açık işler** — CE test planı, self-update protokolü, izleme
   yol haritası (06).

## Dosyalar

| Dosya | İçerik |
|---|---|
| [01_chat_analizi.md](01_chat_analizi.md) | Sohbetin tam analizi: istekler, başarılar, döngü bug'ının anatomisi, boş kalan son yanıt |
| [02_github_ekosistemi.md](02_github_ekosistemi.md) | ~30 sorguluk GitHub taraması; LeechCore `device_vmware.c` kaynak incelemesi (birebir bizim teknik) |
| [03_ntoskrnl_yapilari.md](03_ntoskrnl_yapilari.md) | EPROCESS/KTHREAD/KAPC/KTRAP_FRAME/TEB/PEB/KUSER_SHARED_DATA — Win10 1909 doğrulanmış ofsetler + kalibrasyon metodolojisi |
| [04_vmware_katmani.md](04_vmware_katmani.md) | .vmem eşlemesi, backdoor (0x5658/VMXh), VMCI, VIX/vmrun, debugStub; erişim düzlemi karşılaştırması |
| [05_girissiz_tetik.md](05_girissiz_tetik.md) | **ENTER-spam'in kök çözümü:** special user APC teslimi; SSDT-stub kernel proxy tarifi; 5 alternatif yol + RE açık uçları |
| [06_kalan_isler.md](06_kalan_isler.md) | CE test planı (x3.1), zbagent self-update protokolü (xp), SSDT/usermode izleme yol haritası |
| [07_gercek_saha_raporu.md](07_gercek_saha_raporu.md) | **CANLI SAHA (30.11, 10:50-12:10):** CE-GUARD'ın gerçek teşhisi (3 stub hatası + dosya-modu zinciri + PatchGuard), düzeltilmiş v3 stub (tam bayt haritası), kancanın 3 kanıtla doğrulanması, KURULU guard + kullanıcı test talimatı |
| [08_ce_kanit_web_kopru.md](08_ce_kanit_web_kopru.md) | **KANIT TAMAMLANDI (30.11, 14:40):** gizemin gerçek kökü (REX.R eksik: 4B≠4F — kendi kodlama hatam), v5 bayt haritası, **CE'ye "Error while opening this process" + sayaç 143 + mask 0x1FFFFF uçtan uca kanıtı**, BSOD adli tablosu, **web sohbet köprüsü (127.0.0.1:8766, iki yön testli)**, hypervisor cevabı (gerekmez) |
| [09_kaynaktan_v52_pdb.md](09_kaynaktan_v52_pdb.md) | **KAYNAKTAN UÇTAN UCA (30.11, 16:20):** v5.2 kaynak koda işlendi (REX.R + or/CB + [r9] kaldırıldı + .data slack telem + R8→R10 argüman-ezmesi + sıçrama formülleri), rootless MinGW derleme + parçalı dağıtım + DLL kilidi dersi, guard --phase install/remove ile CE blok kanıtı (sayaç 37 + maske 0x1FFFFF), reboot algılama + yeniden kurulum, **PDB GUID bellekten çıkarıldı (ntkrnlmp/E0093F3A...) + gerçek sembol dosyası indirildi (7.7MB)**, Win+R/SendInput/pano dersleri, masaüstü envanteri |
| [10_pg_adli_v6_controlmanager.md](10_pg_adli_v6_controlmanager.md) | **30.11 (18:30):** BSOD = PATCHGUARD ADLİ KANITI (3 bugcheck kaydı RAM'den: 0x109 + param3=SSDT dizileri — stub hatası değil!); v6 guard (önek+MOD telem'den → ANINDA aç/kapa + izleme modu + seen/caught sayaçları); saha bug'ları (lock DEC 4A→42! + DLL iç-durum çapraz süreç sorunları + standby okuma + DTB dersi); **ControlManager** (kullanıcı aracı: menü 1/2/3 + canlı debug log; kaynak repoda) + kullanıcının canlı A/B telem kayıtları + YAPABILDIKLERIMIZ.md (tam yetenek kataloğu) |
| [11_cm_v2_yetenek_paketi.md](11_cm_v2_yetenek_paketi.md) | **30.11 (22:00):** ControlManager v2.0 TAM YETENEK PAKETİ — tek araçta: pslist/psscan, rename (EPROCESS+PEB=her yerde), read/write/scan/physread, **windows** (EnumWindows hijack, ekran görüntüsü YOK), **call/move** (calluser paketi: PEB→modül→export/pattern→cave→hijack orkestrasyonu), **ob** (ObRegisterCallbacks envanteri — wdfilter.sys PreOperation BULUNDU), kinfo, guard v6. PDB ground-truth (CallbackList +0xC8, KLDR, EPROCESS ofsetleri — TPI çözümleyici pdb_offsets.py). Canlı kanıtlar: 62 süreç, ntdll PE okuma, hijack slot tüketimi. Dersler: .vmem UI kilidi, dosya modu canlı değil, vgInitKernel PsProcessType adresi |
| [12_konuk_api_canli_izleme.md](12_konuk_api_canli_izleme.md) | **01.12:** sürücüsüz canlı API izleme için teknoloji seçimi ve mimari plan (debugStub/GDB analizi, vProbes/VIX/EPT karşılaştırması) |
| [13_yol2_yol3_api_izleyici_v25.md](13_yol2_yol3_api_izleyici_v25.md) | **02.12 — v2.5 x6 API İZLE KODLANDI:** dış analist cevabının teknik denetimi (doğrular/eksikler: CSwitch korelasyonu, SeSystemProfile ayrıcalığı, NtTraceControl ABI, EtwpLoggerContext imza taraması, 0x2D0/18363, CFG tuzağı); **Yol 2** = KPROCESS→InstrumentationCallback (80B stub GNU as ile birebir doğrulandı — iki REX.B hatası yakalandı, halka tampon, SSN haritası, ⚠DIREKT tespiti) + **Yol 3** = ETW NT Kernel Logger (RtlAdjustPrivilege+NtTraceControl hijack, WMI tamponlarının RAM'den okunuşu, SysClEnter→SSDT→ad, TID=CSwitch makinesi); karar tablosu + analiste 10 soru |
| [tools/](tools/) | C++ referans araçlar: `guest_offsets_1909.hpp` (ofset tablosu), `vmem_map_ref.cpp` (LeechCore-tarzı .vmem bulucu), `apc_queue_stub.cpp` (APC proxy stub), `COMPILE.md` |

## Tek cümlede sonuç

> Depo, LeechCore'un resmi "vmware cihazı"nın bellek düzlemini, DRAKVUF'un
> `inject_function_call`'ının yürütme düzlemini ve CE-GUARD'ın SSDT
> düzlemini zaten birleştirmişti; kalan tek yapısal zaaf — **girdiye
> bağımlı tetik** — özel kullanıcı APC'sinin (Win10 19H1+ çekirdek
> mekanizması, konuğumuz 1909'da mevcut) bellek-yazma + SSDT-stub proxy
> ile teslimi ile kapatılabilir; bunun tam tarifi 05'tedir.
