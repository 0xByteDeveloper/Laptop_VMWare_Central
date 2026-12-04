# 02 — GitHub Ekosistemi Araştırması: "Bunu yapabilen var mı?"

> Bu dosya, kullanıcıya ait GitHub token ile **search + repo + kaynak kod
> API'leri** üzerinden yapılan taramanın özetidir (30.11.2026). Sorgular:
> `vmem`, `vmware-vmx`, `libvmi`, `drakvuf`, `MemProcFS`, `leechcore`,
> `hvpp`, `hyperdbg`, `pyvmidbg`, `libmicrovmi`, `vmw_backdoor`,
> `vmware backdoor`, `vmci`, `apc injection`, `"trap frame" hijack`,
> `vmrun guest operations`, `vmware escape CVE`, `anti-vm detection`,
> `topic:virtual-machine-introspection`, `topic:memory-forensics` vb.
> (~30 sorgu, yüzlerce sonuç elendi).

**Kısa cevap: EVET — bu işin olgun, açık kaynak bir ekosistemi var.
Depomuzun kullandığı "vmware-vmx süreci içindeki .vmem bölgesi" tekniği,
LeechCore'da resmi bir cihaz olarak yıllardır servis ediliyor.**

---

## 1. En kritik bulgu: LeechCore `device_vmware.c` (birebir bizim teknik)

**ufrisk/LeechCore** (994★, C) — fiziksel bellek edinim kütüphanesi.
Wiki: <https://github.com/ufrisk/LeechCore/wiki/Device_VMWare>

- `-device vmware` veya `-device vmware://ro=1,id=<vmx-PID>` ile
  **VMware Workstation 15.5+ canlı VM belleğini doğrudan** açar,
  **okuma/yazma** destekli, sürücü gerekmez, admin + SeDebugPrivilege yeter,
  TPM/SecureBoot kapalı VM'ler için geçerli.
- Kaynak: `leechcore/device_vmware.c` (216 satır — tam inceleme aşağıda).

`device_vmware.c`'nin yaptığı, depomuzdaki `vg_vmem` modülünün yaptığı
işin sertleştirilmiş hali:

1. `AdjustTokenPrivileges(SeDebugPrivilege)`,
2. `EnumProcesses` → `GetModuleFileNameEx` ile `vmware-vmx.exe` bul,
3. **`VirtualQueryEx` yürüyüşü**: bölge `MEM_COMMIT + PAGE_READWRITE`,
   boyut `0x1000000–0x10000000000`, ve **`GetMappedFileNameW` ile dosya
   adı `.vmem` ile bitiyorsa** → bu bölge = konuk RAM'inin vmx içine
   eşlenmiş hali (dosya destekli eşleme = `.vmem` dosyası),
4. `OpenProcess(PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION)`,
5. **GPA→VA doğrusaldır**: `LcMemMap_AddRange(0, min(0xc0000000, cbRegion), vaRegion)`
   ve `>4 GB` için `AddRange(0x100000000, cbRegion-0xc0000000, vaRegion+0xc0000000)`
   → **3–4 GB arası bellek deliği** (PCIe/MMIO) hesaplanır,
6. `Read/WriteProcessMemory` = konuk fiziksel okuma/yazma.

**Depomuza doğrudan aktarılabilir dersler:**

- `.vmem` bölgesini bulmak için yığın taramak yerine
  `GetMappedFileNameW` sorgusu **kesindir** (bizim "2 GB bölgeyi
  bölge-bölge analiz" adımımızın yerini alır) — `tools/vmem_map_ref.cpp`
  referans uygulaması DEEPWork'e eklenmiştir.
- 3–4 GB deliği **haritaya açıkça işlenmeli** (bizde region taraması
  bunu örtük geçiriyordu).
- Bölgeye `fVolatile` muamelesi: okunan her sayfa "değişebilir" kabul
  edilmeli (askıdan çıkınca SystemTime donukluğu ile kanıtladığımız gibi,
  ayakta olmak ≠ askıdan çıkmış olmak).

Aynı yazarın **ufrisk/MemProcFS** (4434★, C): LeechCore üstünde konuk
RAM'ini **sanal dosya sistemi** olarak sunar (`/namepace/proc/<pid>/...`),
bizim `ps/pe/vads/regions` komutlarının olgun karşılığıdır; sembol tablosuz
EPROCESS çözümü (bizim kalibrasyon yaklaşımının "registry"li hali).
**vTPM şifreli** `.vmem` için **heeeyaaaa/vmem-decrypt** (56★, Python):
VM parolasından `.vmem/.vmsn/.vmss/.nvram` çözümü — şifreli VM'lerde
hareket noktamız.

## 2. VMI (Virtual Machine Introspection) ailesi

| Proje | Yıldız | Bizim için anlamı |
|---|---|---|
| **libvmi/libvmi** | 781 | C VMI kütüphanesi: Xen/KVM/`/proc`/**dump dosyası**. Sayfa gezintisi, EPROCESS, DTM... bizim `vg_*` çekirdeğinin atası/referansı. "mem-privileged" konukta `vmem` dosya erişimi de var. |
| **tklengyel/drakvuf** | 1297 | Xen üstünde **agentless black-box analiz**: EPT int3 kancalarıyla syscall/usermode çağrı yakalama, DLL enjeksiyonu, **`inject_function_call`** (rip=function, stack'e argüman yazımı) — bizim calluser'ın hipervizör destekli kardeşi. Ayrıca `libinjector`. Kaynakta `setup_stack` + `inject_function_call` düzeni bizim `--rcx/--rdx` mantığının referans kodudur. |
| **Wenzel/pyvmidbg** | 220 | LibVMI tabanlı **GDB sunucusu**: agentless, konuk-farkında kesme noktası koyma. "Kes → RIP/RSP yaz → devam" döngümüzün standartlaştırılmış hali. |
| **Wenzel/libmicrovmi** | 219 | Rust, birleşik VMI API (Xen/KVM/VBox/QEMU). LeechCore'a eklenti olarak da bağlı (Xen/KVM/VBox/QEMU Linux'ta). |
| **Wenzel/r2vmi** | 136 | radare2 + VMI hipervizör-seviyesi hata ayıklayıcı. |
| **bitdefender/hvmi** | 687 | "Hypervisor Memory Introspection" çekirdek kütüphanesi — EPT korumalı kanca modeli (conceptual referans). |
| **KVM-VMI/kvm-vmi** (382★) + **nitro** (46★) | | KVM'de syscall yakalama mimarisi — "tüm kernel çağrılarını görme" sorusunun altyapısal cevabı. |
| **wbenny/hvpp** | 1379 | Intel VT-x hipervizör kütüphanesi (C++): EPT kancaları için temel — VMware Workstation EPT'yi dışarıya açmaz, ama "bir gün ESXi/Hyper-V'e geçersek" plan B. |
| **HyperDbg/HyperDbg** | 4234 | VT-x tabanlı yerel hata ayıklayıcı; EPT + "görünmez" kesme noktası modeli referansı. |
| **dmaivel/ntoseye** | 257 | Linux/macOS'tan Windows çekirdeğini WinDbg gibi hata ayıklama (VMI tabanlı) — sahamızın yeni Rust örneği. |
| **GlacierW/MBA**, **netanelc305/heimdall**, **Hengliy/VMProber** | | Davranış analizi / VMI denemeleri (referans değerlikte). |

**Önemli ayrım:** bu ailenin çoğu **Xen/KVM/Hyper-V** EPT erişimiyle
çalışır. VMware Workstation EPT'yi dışarıya açmadığı için bizim
"vmware-vmx belleği + bellek yazma + APC/kesme" hattımız, VMware için
bu ekosistemin işlevsel karşılığıdır ve LeechCore `vmware` aygıtı bu
yolda resmi emsaldir.

## 3. VMware'e özgü kanallar

| Proje | Yıldız | Kanal | Bizim için |
|---|---|---|---|
| **can1357/vmware-rpc** (VmxHijack) | 109 | **VMware backdoor (I/O portu 0x5658, 'VMXh')** ile guest→host RPC; VMX yamalayıcısı ile host'a **özel RPC işleyici** kaydettirir. Guest'te kod çalıştırma imkânımız olduğunda (calluser!), backdoor üzerinden host'a da komut taşıyabiliriz — gizli ikinci kontrol kanalı. | 
| **coreos/vmw_backdoor-rs** | 17 | Backdoor'un saf Rust kütüphanesi (protokol referansı: 'VMXh' magic, yüksek hassasiyet saat, RPCI). |
| **rtyuiow/vmware-backdoor** | 33 | C++ backdoor istemcisi. |
| **vmware/open-vm-tools** | 2698 | ToolsGuestRPC/"guest operations" (vmrun) tarafının kaynağı — **VIX API**'nin ne yapabildiğinin birinci el kanıtı (bkz. 04 §4). |
| **scottt/python-vmci / cygwin-vmci-sockets / dbus-vmci** | 7/3/2 | **VMCI** (guest↔host socket) — konuğa Tools kurulmadan da "sanal ağ" alternatifi. |
| **hzqst/VmwareHardenedLoader** | 2432 | Anti-anti-VM: VM'nin ne sızdırdığının envanteri (bizim "konuk bunu fark eder mi?" sorusunun tersinden cevabı). |
| **NotRequiem/VMAware** | 1532 | Modern VM tespit kütüphanesi — aynı envanterin algoritmaları. |
| **at0m-b0mb/VMware-Hidden-Mode** | 46 | VMX config + guest yamalarıyla tespitten kaçınma. |
| **ze0r/vmware-escape-CVE-2023-20872-poc** | 28 | Konuk→host kaçış PoC'ü (kapsam dışı ama saldırı yüzeyinin gerçekliği). |

## 4. Kernel/APC enjeksiyonu tarafı (ENTER'siz tetiğin malzemesi)

- **ZYS-Create1024/APC-Injector** (9★, C++) — çekirdek APC enjeksiyonu
  örneği (whitelist'li). `KeInitializeApc + KeInsertQueueApc` kullanımının
  çalışan örneği.
- **Leksa667/LKS-Driver-Kernel-APC-Input-Injection-CS2** — **çekirdekten
  APC ile girdi enjeksiyonu**; girdi tetiği probleminin çekirdek-taraf
  çözümüne örnek.
- **NyaMeeEain/QueueUserAPC** ve benzerleri — usermode `QueueUserAPC`
  süreci enjeksiyonu (alertable bekleme şartına dair pratik hatırlatma).
- **repnz/apc-research** — APC serisinin araştırma kodu; **SpecialUserApcExample**:
  *"special kernel APC, thread alertable olmasa da teslim edilir"* örneği
  (bkz. 05 dosyası — ENTER problemi için tam da bu).
- **Malware-Analysis-Division/kernel-injector**, **Malware-Analysis-Division** — `APC injection via MmCopyVirtualMemory` örüntüsü.

## 5. Bellek edinim/analiz tarafı

- **ufrisk/MemProcFS** (4434★) — yukarıda; süreç dosya sistemi.
- **volatilityfoundation** Volatility 2/3 — `.vmem` dosya formatının
  adli standardı; sembol tabanlı EPROCESS çözümü (bizim ampirik
  kalibrasyonla tamamlanan taraf).
- **hasherezade/pe-sieve** (3961★) + **hollows_hunter** — süreç içi
  yama/sizi bulma (bizim `--checkslot` mantığının genelleştirilmişi;
  konukta kod bütünlüğü denetimi için kullanılabilir).
- **kkent030315/evil-mhyprot-cli** — imtiyazlı sürücü üzerinden
  kernel/user bellek r/w (savunma tarafı için tehdit modeli örneği).
- **JLospinoso/gargoyle**, **hasherezade/mal_unpack** — bellek içi
  kod mağarası/kalkan teknikleri (code-cave kullanımımızın akrabaları).

## 6. Ekosistemden genel sonuç

1. **Yalnız değiliz:** "host'tan VMware konuk belleği" fikri, LeechCore
   (resmi aygıt), Volatility (`.vmem` parser), DRAKVUF/libvmi (VMI
   referansı) ile tam meşru bir araştırma alanı.
2. **Farkımız:** ekosistem çoğunlukla **okuma** odaklı; bizimki
   **yazma + yürütme tetikleme** (calluser/APC). Bu, DRAKVUF'un
   Xen-EPT ile yaptığının, VMware Workstation'da bellek-yazma ile
   karşılanması. Özgün katkımız tam burada.
3. **Borçlu olduğumuz yapı taşları ve nereden:** sayfa gezintisi +
   EPROCESS taraması (libvmi), `.vmem` bölge bulma (LeechCore
   `device_vmware.c`), `setup_stack`/argüman yazımı (DRAKVUF
   `injector_stack.c`), APC teslimi (repnz APC serisi + MS
   `QueueUserAPC2`/`Types of APCs` dokümanları — 05 §2).
4. **Keşfedilmemiş kalan boşluk (repo için fırsat):** GitHub'da
   "KTRAP_FRAME hijack" dendiğinde çıkan sonuç **sıfır** — yani bu
   deponun yürütme düzlemi, kamuya açık literatürde birebir emsalsiz;
   kategorinin en yakın komşuları DRAKVUF `inject_function_call` (EPT)
   ve pyvmidbg (GDB) — ikisi de VMware Workstation'da çalışmaz.
