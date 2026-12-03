# 13 — Sürücüsüz Canlı API İzleyici v2.5: Yol 2 + Yol 3 (02.12.2026)

> Bu oturum: dış analizcinin Yol 2/Yol 3 önerisinin **teknik denetimi**, hangi
> yöntemin neden uygun olduğu kararı, v2.5 **x6 API İZLE** panelinin kodlanması
> (ControlManagerUI.cpp + ui.html), ve analiste sorulacak sorular.

## 1. Analist cevabının denetimi — doğrular, yanlışlar, eksikler

### 1.1 DOĞRU olan kritik tespitler (web'den doğrulandı)

| İddia | Sonuç | Kaynak |
|---|---|---|
| `vmware-vmx.exe` RAM'i dışarıdan okunur/yazılır ama **syscall yürütme olayı vmx içinde oluşmaz** (guest CPU'da VMX non-root koşar) | ✅ **tam doğru** — bu yüzden pasif RAM = durum görüntüsü, olay akışı değil | VT-x mimarisi; LeechCore zinciri zaten repoda |
| EPT/VM-Exit yakalama host Ring-3'ten yapılamaz (VMCS yalnız VMX root) | ✅ doğru | Intel SDM; vmx86.sys kapalı |
| `ProcessInstrumentationCallback` = info class **0x28/40** | ✅ doğrulandı | bruteratel.com/Exception-Junction, dx9.uk (Nirvana), cirosec, UC 2018 |
| Callback giriş: **R10 = önceki kullanıcı PC'si** (sysret hedefi = ntdll stub+10), RAX = NTSTATUS, RSP dokunulmaz, devam = `jmp r10` | ✅ doğrulandı (`KiSetupForInstrumentationReturn` trap-frame yeniden yazımı: old Rip→R10, callback→Rip) | cameronbabcock.net (Nirvana v2) — "RAX'ı R10 sanıp düştüğü" notu dahil |
| PG user-mode'a ve (bu alana) karışmaz; SSDT yaması BSOD üretir | ✅ (zaten adli kanıtlı — DEEPWork/10) | |
| WHVP (WinHvPlatform.dll) ile Ring-3'den EPT kontrollü VMM yazılır | ✅ doğru | MS dokümantasyonu |
| WMI_LOGGER_CONTEXT tamponları RAM'den okunabilir | ✅ doğru — **ama** offset'ler sürüme bağlı; analist bunu "sade" geçti | vergilius 18363, InfinityHook (1903/1909'da geliştirildi) |
| ETW SysCallEnter/Exit = PerfInfo (tip 51/52), bayrak = EVENT_TRACE_FLAG_SYSTEMCALL | ✅ (SDK: **0x80**; MS SysCallEnter sınıfı: payload = SysCallAddress işaretçi) | evntrace.h (SDK 10240), MS Learn |

### 1.2 EKSİK / düzeltilmesi gerekenler (analist söylemedi, biz ekledik)

1. **SysClEnter kompakt PerfInfo kaydında TID YOK.** Analist "ETW TID/PID verir"
   sandı; gerçek: NT Kernel Logger **kompakt kayıt** yazar (u16 boy @+0, im 0x11
   @+2, tip @+6, grup 0x0F @+7, u64 ts @+8, payload @+0x10) — TID **CSwitch
   korelasyonuyla** türetilir (ETW decoders'ın klasik yolu). v2.5 bunu uygular:
   flags'a CSWITCH eklendi (0x97), per-CPU `cpuTid[]` durum makinesi, TID→PID
   motor thread taramasıyla.
2. **Oturum başlatma ayrıcalığı.** StartTrace/NtTraceControl, kernel oturumu için
   **SeSystemProfilePrivilege (11)** ister; RtlAdjustPrivilege çağrısı hijack
   shellcode'una eklendi (analist bunu atladı — "konukta StartTrace aç" yazdı,
   ayrıcalık yoksa STATUS_PRIVILEGE_NOT_HELD ile reddedilir).
3. **NtTraceControl ABI'si.** logman/advapi32 yerine doğrudan ntdll!**NtTraceControl(1=Start, WMI_LOGGER_INFORMATION, …)** — WMI_LOGGER_INFORMATION düzeni
   (wbenny/EtwConsumerNT'den doğrulandı): Wnode.BufferSize=bölge boyu, Guid=
   SystemTraceControlGuid, LoggerName="NT Kernel Logger", REAL_TIME|SYSTEM_LOGGER.
   Tüm süreçlerde bulunan ntdll exportları → taşıyıcı süreç seçimi esnek.
4. **EtwpLoggerContext nasıl bulunur?** Analist "PDB'den çözülür" dedi; kapalı
   ntoskrnl sembol sunucusu yok ama **imza taraması** var: nt .text'te
   `2C 08 04 38 0C` (InfinityHook — Win7-10) → hemen ardından `lea reg,[rip+x]`
   → dizi → **bağlam ada göre doğrulanır** ("NT Kernel Logger", +0x98). Sürüm
   bağımsız + kendini doğrulayan.
5. **26100+'da CFG tuzağı.** Yeni build'lerde NtSetInformationProcess 0x28
   `MmValidateUserCallTarget` ile anonim RWX sayfayı **reddedebilir** (cambell
   bulgusu). 1909'da yok; yine de NTSTATUS okunup hata raporlanır + **doğrudan
   KPROCESS+0x2D0 yazımı** yedek (18363 ofseti vergilius 1909'dan).
6. **WMI_BUFFER_HEADER 1909'da Wnode YOK** (0x48 bayt: BufferSize/SavedOffset/
   CurrentOffset/…/Offset +0x30/GlobalEntry +0x38) — eski kaynaklardaki Wnode'lu
   düzen Win7; olaylar **+0x48'den** başlar, son `Offset`(+0x30) alanına dek.

### 1.3 Hatalı/ölü yol (analistin de işaretlediği + netleşen)
- **InfinityHook** (EtwpGetCycleCount .data işaretçisi): 1909 sonrası UBR'lerde
  korumaya alındı/öldü — kullanılmadı.
- **SSDT yaması (CE-GUARD)**: PG BSOD (adli kanıtlı) — izleme için kullanılmaz.
- **vProbes**: arşivde, 15.5 Windows'ta yok.
- **debugStub**: "kopya" kapsamı dışında bırakıldı (kullanıcı kararı).

## 2. Hangi yöntem ne zaman? (karar tablosu)

| Hedef | Yol | Neden |
|---|---|---|
| Seçili sürecin hangi API'leri, hangi sonuçla, kimden çağırdığını görmek | **Yol 2** (Instrumentation Callback) | MS'un kendi mekanizması; SSDT dokunuşu yok → **PG riski yok**; ntdll'e dokunmaz → anti-cheat'e sessiz; kurulum tek op; KALDIR temiz |
| Kernel-İÇİ görünüm: tüm süreçler, giriş anı, süreç/dosya/reg olayları | **Yol 3** (ETW NT Kernel Logger) | Kernel'in kendi enstrümantasyonu (Microsoft imzalı yol); konukta tüketici yok; system-wide |
| Giriş **argümanları** (lpFileName vb.) | Yol 2+ (v2.6): ntdll stub girişlerine per-process trampoline | PatchGuard user-mode'a bakmaz; ama ntdll kod sayfası TÜM süreçlere paylaşımlı → PID-guard şart (yanlış tasarım = konuk geneli çökme) |
| "Hiç konuğa dokunmadan" saf VMI | DRAKVUF/KVM-VMI (nested) veya WHVP | VMware 15.5 dış API vermiyor — VMware'i bırakmayı gerektirir (analist doğru) |

**Öneri sırası: Yol 2 → Yol 3 → (ileride) Yol 2+ argümanlar.** İkisi v2.5'te
combobox ile yan yana; aynı ızgaraya akar.

## 3. v2.5 x6 uygulaması — mimari

- **Yol 2 akışı:** SSN haritası (ntdll+win32u .text `4C 8B D1 B8 <ssn> 0F 05 C3`
  taraması, export geri çözümü) → hijack VirtualAlloc(RWX 64KB) → sayfada
  `AwHdr`(magic) + 80B stub + 32B×1024 halka → `KPROCESS+0x2D0 = stub` (doğrudan
  yazım; olmazsa hijack `NtSetInformationProcess(-1,0x28,&cb,8)`).
  Stub (girişte RAX=STATUS, R10=stub+10, RSP=dokunulmaz; RCX/RDX/R8/R9/R11 serbest):
  `lock xadd [hdr+0x20]` sayaç → slot = ring+(idx&1023)*32 → {r10, rax, [rsp], gs:[0x48]}
  → `jmp r10`. **Stub baytları GNU as ile birebir doğrulandı** (scripts/stub_verify.py
  — iki el kodlama hatası yakalandı: `mov [r8],r10` ve `add r8,rdx` REX.B eksikti;
  düzeltilmeden konuk İLK syscall'da çökerdi).
  Host: `/api/aw?op=poll` halkayı okur, SSN→ad, NTSTATUS, çağıran modülü çözümler;
  wrap→kayıp sayacı; **⚠DIREKT** = dönüş stub dışında (doğrudan syscall sinyali —
  Nirvana v2 "return provenance" fikri).
- **Yol 3 akışı:** hijack `RtlAdjustPrivilege(11,1,0,&en)` + `NtTraceControl(1,
  props,0x400,props,0x400,&len)` → kernel WMI tamponlarına yazar → host
  GlobalList+BufferQueue+CurrentBuffer gezintisi (üç liste, VA-dedupe) →
  kompakt kayıt ayrıştırma (SysClEnter/Exit, CSwitch) → ts sırala → CSwitch
  durum makinesi → TID→PID (motor taraması) → SysCallAddress→SSDT geri çözüm
  (NtOpenProcess ile kalibre) → ntdll adı. DURDUR: `NtTraceControl(2)` (taşıyıcı
  süreç hayattayken; kalırsa `logman stop "NT Kernel Logger" -ets`).
- **API:** `/api/aw?op=status|poll|etwpoll|etwscan` + `/api/op?kind=apiinst|
  awremove|etwstart|etwstop` (etwstart flags `dir=0x97`).
- **Sürümler:** exe `v2.5`, panel x6, KURULUM.md güncellendi.

## 4. Analiste sorulacak sorular

1. 18363 **UBB'leri** için: `EtwpLoggerContext` imza taraması (`2C 08 04 38 0C`)
   hangi UBR'de kırıldı? (Bizim konuk ISO 18363.418; imza diziyi bulamzsa
   alternatif önerisi ne? Pool-tag taraması mı?)
2. **SysClExit'in NTSTATUS'ı**: MS MOF'unda SysCallExit de `SysCallAddress`
   payload'u — dönüş DEĞERİ ETW'de gerçekten var mı, yoksa bizim Yol 2'yi mi
   gerektirir? (Kaynak gösterebilir mi?)
3. **WMI_BUFFER_HEADER `Offset`(+0x30) vs `CurrentOffset`(+0x08)** 18363'te:
   dolan tamponda geçerli olay sonu hangisi? (Biz ikisini de okuyup doğruluyoruz
   ama kanıtlı cevap istiyoruz.)
4. Yol 2+ (argüman yakalama) için **ntdll stub girişlerine trampoline**: paylaşımlı
   fiziksel sayfa + PID-guard tekniği dışında, ntdll'i KOPYALAYIP (private map)
   LDR üzerinden yönlendirme gibi "system-wide etkisi olmayan" bir yol biliyor mu?
5. **WoW64/32-bit süreçler**: 32-bit süreçte InstrumentationCallback nasıl
   davranır (WOW64 katmanı)? v2.5 yalnız x64 hedef diyor — doğru mu?
6. Yol 3'te **EVENT_TRACE_FLAG_SYSTEMCALL + yüksek sistem yükü** altında
   (oyun gibi) minimum buffers kaç olmalı; kayıp oranı ölçümü için önerisi?
7. `MmValidateUserCallTarget` **1909'da kesin yok mu**? (Biz NTSTATUS okuyarak
   anlarız ama literatürde ilk hangi build'de geldiğini doğrulayabilir mi?)
8. VMware **17.x'e** taşınırsa: `.vmem` kilidi/değişkenleri değişti mi; aynı
   LeechCore zinciri geçerli mi? (Gelecek planlaması için.)
9. **WHVP yolunda** WHvMapGpaRange ile EPT execute-only tuzakları + LSTAR
   yönetiminin Windows 10 1909 WHV API'sinde mümkün olduğu bir ORNEK repo
   biliyor mu? (Çekirdek-İçi izleme için gerçek "sıfır konuk müdahalesi" hedefi.)
10. Konukta **admin olmayan** taşıyıcı süreçte Yol 3'ü `NtTraceControl` ile değil,
    doğrudan **EtwpLoggerContext RAM yazımıyla** (oturumu elle kurma) açmanın
    gerçekçi bir yolu var mı (bizim görüşümüz: hayır — EtwpStartLogger çağrısı
    gerekir, doğru mu?)

## 5. Kanıt ve doğrulama zinciri

- Stub 80 bayt: GNU as referansı ile **birebir** (as/objdump dökümü,
  scripts/stub_verify.py; iki hata düzeltildi).
- KPROCESS+0x2D0 (18363): vergilius 1909 `_KPROCESS.InstrumentationCallback //0x2d0`.
- WMI_LOGGER_CONTEXT 1909 ofsetleri: vergilius 18363 ↔ InfinityHook README dt
  çıktısı birebir (LoggerId 0x0, BufferSize 0x4, BufferQueue 0x40, GlobalList
  0x60, CurrentBuffer 0x90, LoggerName 0x98, NumberOfBuffers 0xF8).
- WMI_BUFFER_HEADER 1909: vergilius (0x48; Offset +0x30; GlobalEntry +0x38) ↔
  ml31415/etl-parser (PyPI etl-parser 1.0.1, `WmiBufferHeader`).
- PerfInfo kompakt kayıt + tip/grup sabitleri: etl-parser perf.py (0x11/0x10, grup
  0x0F) + MS Learn SysCallEnter (EventType 51)/CSwitch (EventType 36) MOF'ları.
- NtTraceControl start/stop = 1/2; WMI_LOGGER_INFORMATION düzeni: wbenny/EtwConsumerNT.
- SystemTraceControlGuid 9e814aad-3204-11d2-9a82-006008a86939; SYSTEMCALL=0x80;
  TRACED_GUID=0x20000; REAL_TIME=0x100; SYSTEM_LOGGER=0x02000000: SDK evntrace.h.
- SeSystemProfilePrivilege = 11 (winnt.h sırası); RtlAdjustPrivilege ntdll export'u.

> Teslimat: `ControlManager_v2.5_paket.zip` (ControlManagerUI.exe v2.5 +
> ControlManager.exe + vmxgate3.dll + ui.html + KURULUM.md). Saha testi
> (Test_64.exe + admin taşıyıcı) kullanıcı tarafında yapılacak; ilk kurulumda
> LOG'daki `NTSTATUS`/`[Yol2] KURULDU` satırları kanıt zinciridir.
