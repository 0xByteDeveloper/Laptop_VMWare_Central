#!/usr/bin/env python3
# paketle_v25.py — ControlManager v2.5 paketi: KURULUM.md güncelle (x6 bölümü +
# v2.5 değişiklik günlüğü) + zip oluştur (download/)
import re, os, shutil, zipfile

REPO = "/home/z/my-project/work/laptop_vmware_central/ControlManager"
SRC_KURULUM = "/home/z/my-project/work/v24/KURULUM.md"
OUT = "/home/z/my-project/work/v25pkg"
ZIP = "/home/z/my-project/download/ControlManager_v2.5_paket.zip"

os.makedirs(OUT, exist_ok=True)

kur = open(SRC_KURULUM, encoding="utf-8").read()

# 1) başlık sürümü
kur = kur.replace("# ControlManager Paketi — Kurulum ve Kullanım (v2.1, 01.12)",
                 "# ControlManager Paketi — Kurulum ve Kullanım (v2.5, 02.12)")

# 2) x6 bölümü — x5'ten sonra, PRO PANEL'den önce
X6 = """### x6 — API İZLE (v2.5, sürücüsüz + debugStub yok: Yol 2 / Yol 3)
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

"""
kur = kur.replace("### PRO PANEL — Anlık İzleme", X6 + "### PRO PANEL — Anlık İzleme", 1)

# 3) v2.5 değişiklik günlüğü (sona)
kur += """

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
"""
open(os.path.join(OUT, "KURULUM.md"), "w", encoding="utf-8").write(kur)

# paket dosyaları
shutil.copy(os.path.join(REPO, "bin", "ControlManagerUI.exe"), os.path.join(OUT, "ControlManagerUI.exe"))
shutil.copy("/home/z/my-project/work/v24/ControlManager.exe", os.path.join(OUT, "ControlManager.exe"))
shutil.copy("/home/z/my-project/work/v24/vmxgate3.dll", os.path.join(OUT, "vmxgate3.dll"))
shutil.copy(os.path.join(REPO, "ui.html"), os.path.join(OUT, "ui.html"))

if os.path.exists(ZIP):
    os.remove(ZIP)
with zipfile.ZipFile(ZIP, "w", zipfile.ZIP_DEFLATED) as z:
    for f in ("ControlManagerUI.exe", "ControlManager.exe", "vmxgate3.dll", "ui.html", "KURULUM.md"):
        z.write(os.path.join(OUT, f), f)
print("OK:", ZIP, os.path.getsize(ZIP), "bayt")
for f in sorted(os.listdir(OUT)):
    print("  ", f, os.path.getsize(os.path.join(OUT, f)))
