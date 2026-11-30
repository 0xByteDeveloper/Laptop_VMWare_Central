# 04 — VMware Katmanı: Konuk RAM'i, Backdoor ve Kontrol Kanalları

> "Laptoptaki Windows 10'dan VMware'deki Windows 10'u tam kontrol"
> hedefi için VMware tarafındaki **tüm erişim düzlemleri**, her birinin
> ne verdiği/ne vermediği ve depomuzdaki karşılığı.

---

## 1. Konuk RAM'i host sürecinde nasıl duruyor? (temel gerçek)

VMware Workstation, konuğun **fiziksel RAM'ini** iki yerde tutar:

1. **`.vmem` dosyası** — `<VM>/<ad>-<hash>.vmem` (bizde 2 GB).
   VM **askıdayken** bu dosya RAM'in tam ve değişmez görüntüsüdür.
   **VM çalışırken** bu dosya *eşlenmiş (mapped)* olarak **vmware-vmx.exe
   süreç adres uzayında** da durur: LeechCore'un keşfi — ve bizim kanıtımız:
   `VirtualQueryEx` bölgesi `PAGE_READWRITE`, dosya destekli,
   `GetMappedFileNameW` adı `.vmem` ile biten, 16 MB–1 TB arası bölge,
   **GPA N → bölge VA + N** doğrusal eşleme. 3–4 GB arası host bellek
   deliği (MMIO) ikinci segment olarak ayrıca işlenir
   (`0xc0000000`'ı geçen kısımlar `+0x100000000`'dan devam eder).
2. **Çalışan VM'de** eşleme *canlıdır*: host `WriteProcessMemory` ile
   yazdığınız bayt, konuğun ilgili CPU'su bir sonraki okumasında görür.
   Askıya alma gerekmez — ama **atomiklik/tutarlılık** için çift-ustalı
   yapı (EPROCESS, KTHREAD, kuyruk linkleri) yazarken VM'i askıya almak
   (bizim disiplinimiz) yarışları sıfırlar.

**Not:** LeechCore `device_vmware.c` bunu 216 satırda yapar (kaynak
izlenimi 02 §1'de). Depomuzdaki `vg_vmem` bunun bölge-taramalı
versiyonudur; `DEEPWork/tools/vmem_map_ref.cpp` kesin (dosya-ad
sorgulu) versiyonun referans uygulamasıdır.

**Şifreli VM'ler:** vTPM/SecureBoot açık VM'lerde `.vmem` şifrelidir
→ [heeeyaaaa/vmem-decrypt](https://github.com/heeeyaaaa/vmem-decrypt)
(VM parolasından `.vmem/.vmsn/.vmss/.nvram` çözümü). Lab VM'imiz
TPM'siz olduğu için buna gerek yok; hedef bir gün TPM'li olursa ilk
durak burası.

## 2. Erişim düzlemleri karşılaştırması

| Düzlem | Konuğa kurulum | Parola | Bize verdiği | Kanıt/Not |
|---|---|---|---|---|
| **A. vmx belleği (.vmem mapped)** | yok | hayır | **SINIRSIZ read/write** fiziksel RAM'e; buradan *her şey* türetilir | depomuz (LeechCore emsali) |
| B. `.vmem` dosyası (askıda) | yok | hayır | donuk tam görüntü (analiz, kanıt) | `--vmem` modu |
| C. vmrun / VIX (Tools GuestRPC) | VMware Tools | **evet** | Program çalıştırma, dosya kopya, ekran, çalışan-süreç listesi | `zbx4` entegre; "ayakta" doğrulama `vmrun list` |
| D. VMware Backdoor (port 0x5658) | yok (konukta kod gerekir) | hayır | Guest→host RPC (RPCI), yüksek hassasiyetli saat, versiyon; VmxHijack ile **host'a özel işleyici** | can1357/vmware-rpc — calluser ile birleşirse **ters kanal** |
| E. VMCI socket | VMCI sürücüsü (Tools ile) | hayır | host↔guest socket (bizim MQTT köprüsünün VM-aşmayan alternatifi) | python-vmci |
| F. UI otomasyonu (SendInput/MSAA) | yok | hayır | Pencere/klavye kontrolü — **odak sorunlarının anavatanı** | zbx4 input; move_v2/v3 dersleri |
| G. GDB stub (debug VM) | `debugStub.listen.guest64=TRUE` | yok | Konuk vCPU register/breakpoint kontrolü | VMware'de gizli kapı — hâlâ **denemedik** (bkz. §5) |

**Stratejimiz neden A merkezli:** C parola ister (lab'da Tools var ama
kullanıcının şartı "parolasız"), F odak katmanı nedeniyle kırılgan
(döngü bug'ının kaynağı — 01 §3), D ve E konukta kod/Tools gerektirir.
**A + bellek-yazma yürütme (calluser/APC)** ikilisi parolasız, odaksız,
agentless — ve GitHub'da VMware Workstation'a özel birebir emsalsiz
(02 §6).

## 3. Backdoor protokolü (D düzlemi) — derli toplu

Konuk ring-3/ring-0 her süreci I/O portu **0x5658** üzerinden VMX'e
"sızmış" komutlar gönderebilir (magic `EAX=0x564D5868` **'VMXh'**,
`EBX=0x564D5868` parametre magic'i, `ECX` komut numarası — düşük kelime;
bilinen komutlar: 10 GETVERSION, 16 RPCI...). RPCI, string tabanlı
istek/yanıt (vmrun'un Tools'a giden `guest.info` tarzı komutları da bu
aile). **Pratik kullanımımız:** konukta calluser ile shellcode
çalıştırabildiğimize göre (MessageBoxW kanıtı), konuğa küçük bir
backdoor istemcisi yerleştirip (kod enjeksiyonu, dosya değil!)
host'a mesaj taşımasını sağlayabiliriz — MQTT köprüsü düşerse
"offline" yedek komuta kanalı. Referans implementasyonlar:
can1357/vmware-rpc (C++, header-only istemci + VMX yamalayıcı),
coreos/vmw_backdoor-rs (Rust, protokol dokümanı gibi).

## 4. VIX/vmrun (C düzlemi) — neyi saklı tutar

`vmrun listProcessesInGuest / runProgramInGuest / CopyFileFromHostToGuest
/ captureScreen` hepsi **GuestRPC (Tools)** üzerinden ve **konuk kimlik
bilgisi** ile çalışır. Bize iki alanda faydalı:
1. **Zincir doğrulama:** `vmrun list` + Tools kalp atışı (vmware.log
   `TOOLS` satırları) = VM'in gerçekten ayakta olduğunun bağımsız kanıtı
   (askılı RAM'den okuma "ayakta" kanıtı değildir — v1.6 dersi).
2. **Yedek kontrol yolu:** bellek düzlemi bozulursa (ör. vmx ölürse)
   yönetim hattı düşmez.

## 5. Henüz açmadığımız kapılar (araştırma maddesi)

- **G — `debugStub`**: `.vmx`'e `debugStub.listen.guest64 = "TRUE"`
  eklenirse VMware, konuğun **GDB sunucusunu** (x64) host üzerinde
  açar (`target remote :8864`). Bu, vCPU register'larını, kesme
  noktalarını ve belleği **VMware'in kendi hata ayıklayıcı arayüzünden**
  verir: trap-frame taramasına gerek kalmadan RIP yazımı! Riskli yan:
  VM'yi durduran kesme noktaları UI otomasyonumuzla karışabilir ve
  `debugStub`'ın kendi kesme mekanizması bizim yazdığımız yamaları
  görebilir. **Denenmesi çok değerli** — 05'teki APC hattının
  hızlı doğrulama aracı olur.
- **ESXi/vSphere (govmomi/pyvmomi)**: hedef Workstation değil ama
  bir gün sunucu tarafına geçersek EPT/VMI dünyası açılır (02 §2'deki
  ekosistem orada tam çalışır).
- **`vmware.log` telemetrisi**: TOOLS kalp atışı, VMAutomation_Pause,
  snapshot olayları — durum makinesi doğrulaması için bedava kaynak
  (chat'te yoğun kullanıldı).

## 6. Karar: kontrol mimarisinin "omurgası"

```
[Host Win10]
  zbagent.exe (MQTT köprüsü)  ←— zbx CLI (sandbox/Linux)
      │
      ├─ vmxgate*.exe (bizim araç):
      │    A düzlemi: vmware-vmx belleği → GPA r/w
      │      ├─ EPROCESS/KTHREAD/TEB/PEB okuma-yazma (03)
      │      ├─ calluser: KTRAP_FRAME hijack (mevcut) veya
      │      │    KAPC teslimi (05 — ENTER'siz)
      │      └─ SSDT stub (CE-GUARD altyapısı) → kernel proxy
      │
      ├─ vmrun/VIX: durum doğrulama + yedek kontrol
      └─ UI otomasyonu: yalnız son çare (odak riski)
```

Omurga A düzlemi; C doğrulama; F sadece insan-arayüzü taklidi gerektiğinde;
D konuğa "geri dönüş" kanalı olarak saklanır. ENTER/döngü sınıfı hatalar
mimarinin F'ye bağımlılığından doğuyordu — bu bağımlılığı kaldırmak
05'in amacıdır.
