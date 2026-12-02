# 12 — Konuk Süreçlerinde Sürücüsüz Canlı API İzleme: Teknoloji Seçimi, Mimari ve Yol Haritası (02.12.2026)

> Bu rapor, laptop tarafında hiçbir çekirdek sürücüsü yüklemeden VMware Workstation 15.5 Pro (build 14665864) üzerindeki Windows 10 1909 (18363.418) konuğunun süreçlerinin API çağrı trafiğini canlı izlemek için gereken teknolojiyi cevaplar. Malzeme: ControlManager v2.4 paketi + Laptop_VMWare_Central deposu (HEAD 09bf056) + 01.12 saha ölçümleri. Tam sürüm: download/Rapor12_Surucusuz_Canli_API_Izleme.docx (14 sayfa).

## 1. Yönetici Özeti

Bu raporun sorusu şu: dizüstü bilgisayarda (laptop) hiçbir çekirdek sürücüsü (kernel driver) yüklemeden, VMware Workstation 15.5 Pro üzerinde çalışan Windows 10 1909 (build 18363.418) konuğundaki süreçlerin hangi API'leri çağırdığını, user-mode isteğinin çekirdeğe geçiş anıyla birlikte, canlı olarak dışarıdan izlemek için hangi teknoloji gerekiyor? Rapor, mevcut ControlManager v2.4 paketinin yapısını ve Laptop_VMWare_Central deposunun tamamını inceleyip altı aday teknoloji yolunu karşılaştırıyor ve iki aşamalı somut bir mimari öneriyor.

Kısa cevap iki katmanlıdır. Birinci aşama: VMware'in kendi GDB uzaktan hata ayıklama sunucusu (debugStub). VM kapatılıp yapılandırma dosyasına (.vmx) tek bir satır eklendiğinde, VMware monitörü laptop üzerinde bir GDB sunucusu açar (64-bit konuk için varsayılan port 8864); laptop'a da konuğa da hiçbir şey kurulmaz. Kesme noktaları varsayılan kipte int3 yerine sanal CPU'nun donanım debug yazmaçlarına yerleştirilir; bu sayede konuk belleğine hiçbir bayt yazılmaz ve konuk yazılımı ile PatchGuard bu kesme noktalarını göremez. ntdll sistem çağrısı köprülerine konan kesme noktası her API çağrısını yakalar ve çağrının ilk dört argümanı doğrudan yazmaçlardan okunur.

İkinci aşama, yüksek olay hacmi için: mevcut motorun kanıtlanmış mağara yazma + thread hijack altyapısı (MovePlayer, MessageBox, EnumWindows zincirleri) hedef sürecin kod mağarasına küçük bir izleyici kodu yerleştirir; bu kod seçili API girişlerine trampoline kanca kurar ve olayları süreç belleğindeki bir halka tampona yazar; host tarafı halkayı canlı modda okuyup panelde gösterir. Bu yol da tamamen sürücüsüzdür ve saniyede yüz binlerce olay taşır.

Reddedilen ve kapsam dışı yollar da raporun kendi saha kanıtlarıyla gerekçelendirildi: SSDT kancası (CE-Guard) kurulup çalışıyor ama PatchGuard kurulumdan 2,5-4 dakika sonra mavi ekran veriyor; vProbes, Workstation 6.5 döneminin özelliğiydi ve arşive taşındı, 15.5'te mevcut değil. ETW ise en zengin veriyi verir ama konuğun kendi imkânı olarak agentsiz bakış ilkesini gevşetir; tamamlayıcı olarak değerlendirildi. Son olarak, ölçülen bir gerçek: mevcut op zinciri (askıya al, dosya modu, orkestrasyon, devam) 15-17 saniye sürüyor; kullanıcı algısındaki 2-4 dakikalık gecikme, sessizce başarısız olan operasyonların (v2.4 ile giderilen mağara hatasının) birikmiş etkisiydi.


## 2. Mevcut Durum: v2.4 Paketi ve Depo İncelemesi


### 2.1 ControlManager v2.4 paket yapısı

Teslim edilen ControlManager_v2.4_paket.zip beş dosyadan oluşuyor. Sistem tek başına çalışıyor: kullanıcı arayüzü aynı zamanda motoru içeriyor; ayrı bir kurulum adımı yok. Paketin bileşenleri ve rolleri Tablo 1'de özetlendi.

**Tablo 1: v2.4 paket bileşenleri ve rolleri**

| Dosya | Rol |
|---|---|
| ControlManagerUI.exe (822 KB) | HTTP sunucu (127.0.0.1:8767) + gömülü motor: süreç taraması (EPROCESS), sayfa yürüyüşü (DTB), bellek okuma/yazma, op zinciri (askı, dosya modu, orkestrasyon, devam) |
| ui.html | Tek dosyalık arayüz: x1 VM kontrol, x2 süreç listesi (agentsız tarama), x3 modüller/bölgeler/mağaralar, x4 thread/handle/değer taraması, x5 tipli yazma; MISC panelinde op'lar (MovePlayer, MessageBox, EnumWindows, VirtualProtect/Free/Alloc, CE-Guard) ve olay halkası |
| vmxgate3.dll | Motorun DLL hâli (aynı çekirdek, CLI kullanımı için) |
| ControlManager.exe | Komut satırı arayüzü (aynı motor) |
| KURULUM.md | Sürüm geçmişi ve kurulum notları (v2.4: mağara kök düzeltmesi) |

Kanıtlanmış yetenek kümesi şöyle: pslist+psscan ile süreç listesi (85'ten 64'e düşen listede iki yöntem birleşiyor), her sürecin CR3'üyle dört seviyeli sayfa yürüyüşü, süreç belleğini okuma/yazma, konukta user-mode yürütme (MovePlayer ile karakterin oynatılması, MessageBox, EnumWindows ile masaüstü pencere envanteri) ve CE-Guard SSDT kancası. Op zincirinin süresi 1 Aralık günü kalıcı logdan ölçüldü: başlangıçtan bitişe 15-17 saniye (askıya alma yaklaşık 7 sn, dosya moduna geçiş yaklaşık 5 sn, motor altında 1 sn, devam yaklaşık 6 sn). v2.4'ün kritik düzeltmesi şuydu: motor, code cave ararken yalnızca exec bölümünün sonundaki sayfa hizalama boşluğunda en az 0x260 bayt ölü dolgu arıyordu; Test_64.exe küçük bir ikili olduğu için bu koşul hiç sağlanmıyordu ve shellcode hiç yazılamıyordu. Düzeltme, op türüne göre asgari boyut (MovePlayer için 0x60) ve exec bölümünün içındaki ölü dolgu koşusu taramasını getirdi.


### 2.2 Laptop_VMWare_Central deposu incelemesi

GitHub'daki Laptop_VMWare_Central deposu (0xByteDeveloper) projenin birebir aynası: klonlandığında 206 dosya içeriyor ve en son işleme (commit), bu raporun yazıldığı andaki v2.4 sürümüdür. Depo yalnızca bir yedek değil; bu görev için doğrudan kullanılacak hazır parçalar içeriyor. Envanter Tablo 2'de.

**Tablo 2: Depo envanteri (206 dosya)**

| Dizin | İçerik | Bu görevdeki rolü |
|---|---|---|
| vmxgate/ | Motor kaynağı (core/cli), docs (4 teknik belge), kanıt dizileri | Motor değişikliklerinin yapılacağı yer |
| ControlManager/ | UI kaynağı (ControlManagerUI.cpp + ui.html) | v2.5 panelinin ekleneceği yer |
| DEEPWork/ | 11 rapor + 9 araç (apc_queue_stub.cpp, guest_offsets_1909.hpp, pdb_offsets.py, pdbguid.py, ptwalk.py, vmem_map_ref.cpp ...) | Tarihsel kanıt + sembol/hat araçları |
| evidence/ | Saha logları ve ekran görüntüleri | Ölçüm doğrulama |
| symbols/ | ntkrnlmp.pdb + pdbguid.py | Sembol boru hattının kanıtı |
| Kök | Yöntemler.md, YAPABILDIKLERIMIZ.md, MovePlayer deney raporu | Yetenek envanteri |

Bu rapor için kritik olan hazır parçalar beş tanedir. Birincisi, depodaki 29.11 tarihli konuk erişim araştırma raporu: host'taki vmware-vmx.exe süreç belleği üzerinden konuğa erişim zincirini (LeechCore device_vmware ile birebir aynı zincir) kaynak kod düzeyinde belgeliyor ve GDB stub'ı da not ediyor. İkincisi, sembol boru hattı: pdbguid.py konuğun ntoskrnl PE'sinin belleğinden CodeView (RSDS) GUID+Age değerini okuyor; bu değerle Microsoft sembol sunucusundan birebir eşleşen PDB indiriliyor (depoda indirilmiş ntkrnlmp.pdb duruyor) ve pdb_offsets.py bu PDB'nin MSF/TPI akışından _EPROCESS, _KTHREAD gibi yapıların alan ofsetlerini çıkarıyor. Üçüncüsü, guest_offsets_1909.hpp: 1909 yapısının doğrulanmış ofset tablosu. Dördüncüsü, DEPTH_ROADMAP: L0-L5 katman planı, özellikle L3 (EPT kancaları) tanımı. Beşincisi, ntfy köprüsü: 1 Aralık'ta PC'ye uzaktan kurulum ve canlı op testi bu köprüyle yapıldı; saha doğrulamasının taşıyıcısı.


### 2.3 Temel mimari gerçek: konuk RAM'i zaten elimizde

VMware Workstation, Type-2 (hosted) bir hipervizördür: çalışan her sanal makinenin tüm fiziksel belleği, host tarafında vmware-vmx.exe adlı sıradan bir kullanıcı sürecinin adres alanında, .vmem dosyasıyla desteklenmiş düz bir bölge olarak durur; konuk fiziksel adresi ile host sanal adresi arasındaki çeviri sabit bir ofsettir. LeechCore kütüphanesinin device_vmware aygıtı bu zinciri üretim kalitesinde uygular ve VMware Workstation 15.5 ve üzerini resmi destek aralığı olarak belgeler. Projenin motoru aynı zinciri kullanıyor (canlı modda vmware-vmx süreci üzerinden, askı modunda .vmem dosyası üzerinden). Bu, izleme mimarisinin de taşıyıcı katmanıdır: hangi teknoloji seçilirse seçilsin, veriyi dışarıya taşıyacak yol budur ve zaten çözülmüştür.


## 3. Sorunun Teknik Çerçevesi


### 3.1 İstenen yetenek

Hedef, konuk süreçlerinin API çağrı trafiğini canlı izlemektir: hangi süreç, hangi API'yi, hangi argümanlarla çağırıyor; user-mode'dan gelen istek çekirdeğe hangi andan geçiyor. Kısıtlar: laptop tarafında hiçbir çekirdek sürücüsü yüklenmeyecek; ideal durumda konukta da hiçbir yazılım kurulmayacak (agentsiz bakış). Kullanıcının andığı BlueStacks deneyimi (sanal Android'deki süreçleri dışarıdan seçebilme) bu çerçevede süreç listesi düzlemine aittir; VMware tarafında karşılığı aşağıda 4.5'te ele alınıyor.


### 3.2 Temel ilke: olayı birinin yakalaması gerekir

Dışarıdan bellek okuma bir DURUM görür, AKIŞ görmez. Motorun x4 görünümü bunun somut örneğidir: park etmiş thread'lerin çekirdek yığın çerçeveleri (KTRAP_FRAME) okunarak her thread'in o an hangi sistem çağrısında beklediği görülebilir; bu, donmuş bir kesittir. Ama bir API çağrısı bellekte kalıcı iz bırakmaz; çağrı anı geçicidir. Canlı akış için olayın doğduğu yerde üç seçenek vardır: (1) olay yerinde konuk kodu çalışır (kanca veya izleyici stub), (2) olay hipervizör donanımıyla yakalanır (debug yazmaçları, VM çıkışları, EPT sayfa izleri), (3) konuğun işletim sisteminin kendi izleme imkânı kullanılır (ETW, çekirdek callback'leri).

Bu üç kolun ürünleşmiş karşılıkları raporun ana ekseni oluşturuyor: konuk-içi izleyici stub (motorun mevcut altyapısıyla), VMware debugStub (hipervizörün resmi arayüzü) ve ETW (konuk işletim sisteminin imkânı). Soru hangi okuma hızuna sahip olduğumuz değil, olayı kimin yakaladığıdır; cevabın her adayı bu üç koldan birine bağlanır.


## 4. Aday Teknolojiler ve Karşılaştırma


### 4.1 VMware debugStub (GDB sunucusu) — önerilen Aşama 1

VMware Workstation'ın içine gömülü bir GDB uzaktan protokol sunucusu vardır. VM kapatılıyken .vmx dosyasına debugStub.listen.guest64 = "TRUE" satırı eklendiğinde, VM açılınca monitör host üzerinde bir port dinler: 64-bit konuk için varsayılan port 8864, 32-bit konuk için 8832. Bağlantı, host tarafında standart gdb ile yapılır (target remote localhost:8864). Broadcom topluluk forumlarında bu sunucuya bağlantı tam olarak VMware Workstation 15.5.0 build 14665864 (kullanıcının sürümü) üzerinden tartışılmıştır; özellik bu sürümde mevcuttur ve IDA/Hex-Rays dokümanları da aynı mekanizmayı destekliyor.

Kritik mekanik detay kesme noktası davranışıdır. Kaynak (Sysprogs) bunu net belgeliyor: VMware varsayılan olarak gizli kesme noktası kipindedir ve kesme noktalarını int3 yazmak yerine sanal CPU'nun donanım debug yazmaçlarına (DR0-DR3 ve DR7) yerleştirir. Bunun iki sonucu vardır: konuk belleğine hiçbir bayt yazılmaz, yani konuk yazılımı ve PatchGuard kesme noktalarını göremez; bedeli, en fazla dört eşzamanlı kesme noktasıdır. debugStub.hideBreakpoints = "FALSE" yapıldığında klasik int3 kullanılır: kesme noktası sayısı sınırsızlaşır ama konuk belleğine yazıldığı için kendini tarayan korumalarca görülebilir. İzleme paneli için varsayılan (donanım yazmaçlı) kip doğru seçimdir.

**Tablo 3: debugStub yapılandırma satırları**

| .vmx satırı | Değer | Anlam |
|---|---|---|
| debugStub.listen.guest64 | TRUE | 64-bit konuk için GDB sunucusunu açar (port 8864) |
| debugStub.listen.guest32 | TRUE | 32-bit konuk için aynı işlev (port 8832) |
| debugStub.hideBreakpoints | FALSE (opsiyonel) | Varsayılan: kesme noktaları DR yazmaçlarında (4 adet, konuğa görünmez); FALSE: int3 yazılır (sınırsız, belleğe yazılıdır) |
| monitor.debugOnStartGuest64 | TRUE (opsiyonel) | Konuk açılışında ilk kesmede durur |

API izleme tarifi şu şekilde işler. ntdll.dll, tek kopyası tüm süreçlerde aynı sanal adreste duracak şekilde yüklenir (ASLR önyükleme başınadır, süreç başına değil). Dolayısıyla örneğin ntdll!NtWriteFile stub'ının giriş adresine bir donanım kesme noktası konursa, konuktaki tüm süreçlerin o API çağrısı yakalanır. Kesme anında istemci yazmaçları okur: x64 çağrı kuralına göre RCX, RDX, R8 ve R9 ilk dört argümandır; API'nin ne olduğu zaten kesme adresinden bilinir. Çağıran süreci ayırt etmek için GS tabanından TEB, oradan ProcessId okunur (bellek okuma paketiyle). Çekirdeğe geçiş tarafını da izlemek için, nt!KiSystemServiceStart gibi çekirdek adresleri ntoskrnl.pdb'den çözülür (bölüm 5). Her isabet bir dur-yazmaçlarıoku-devam turudur ve her tur localhost üzerinde bir TCP gidiş-dönüşü taşır: milisaniye mertebesinde olup saniyede yüzlerce olay akışı verir. Bu hız canlı izleme için yeterlidir, yoğun API trafiği için değildir; yoğun trafik Aşama 2'nin işidir. Bir de not edilmesi gereken yan etki: kesme anında ilgili vCPU durur, yani izlenen konuk istemsizce yavaşlar; panel gecikme ölçümüyle raporlanmalıdır.

Değerlendirme. Artıları: resmi ve desteklenen yol; laptop'a ve konuğa kurulum sıfır; varsayılan kipte konukta hiçbir görünür iz yok; yazmaç ve bellek erişimi tam; sembollerle isim-dönüşümü standart. Eksileri: en fazla dört donanım kesme noktası (int3 kipine düşmeden); olay başına TCP turu; VM'nin kesme anlarında durması; .vmx değişikliğinin VM kapanmasını gerektirmesi.


### 4.2 Konuk-içi izleyici stub + host polling — önerilen Aşama 2

Bu yol mevcut altyapının doğal uzantısıdır. Motorun calluser bileşeni zaten şunları yapıyor: hedef sürecin modül listesini PEB üzerinden çözüyor, kod mağarası buluyor (v2.4 ile exec bölümü içi ölü dolgu taraması dahil), shellcode yazıyor ve park etmiş bir thread'in yürütmesini hijack edip konuğun kendi thread'inde fonksiyon çalıştırıyor. Aynı makine, hedef sürecin kod mağarasına 200-400 baytlık bir izleyici stub yazacak şekilde kullanılabilir.

İzleyici stub şu davranışı taşır: seçili API'lerin ntdll girişlerine 14 baytlık jmp trampoline kancası kurar (int3 değil; kendini bellek tarayan korumalara karşı daha az görünür), her çağrıda zaman damgası, API numarası, ilk argümanlar ve ProcessId içeren bir kaydı süreç belleğindeki halka tampona yazar ve akışa kaldığı yerden devam eder. Konuk tarafındaki olay maliyeti mikrosaniye mertebesindedir. Host tarafı, halka tamponu canlı modda (vmware-vmx.exe üzerinden okuma; bölüm 2.3'teki taşıyıcı katman) saniyede 10-50 kez örnekler, yeni kayıtları olay halkasına akıtır. Bu mimarinin taşıma kapasitesi saniyede yüz binlerce olaydır; kurulum maliyeti bir op zinciri (yaklaşık 15 saniye) ve konuk yeniden başladığında bir kez daha kurulmasıdır.

Sınırları da açıktır: konuğa kod yazıldığı için kendini denetleyen korumalar bir bellek taramasıyla stub'ı görebilir (deney laboratuvarında engel yoktur); kancalanacak API kümesi baştan seçilir (hepsini kancalamak pratik değildir); ve stub'daki bir hata hedef süreci çökertir, dolayısıyla stub minimal ve sahada test edilmiş olmalıdır. Not: msgbox op testinde (1 Aralık) explorer.exe üzerinde hijack sonrası konuk stabil kalmıştır; yazma disiplini aynı kalırsa risk yönetilebilir.


### 4.3 ETW: konuğun kendi izleme imkânı (tamamlayıcı)

Windows'un içine gömülü izleme altyapısı (Event Tracing for Windows) bu çerçevede üçüncü koldur: yeni bir sürücü kurulmaz (olaylar çekirdeğin kendi sağlayıcılarından gelir), ama izleme konuğun İÇİNDE çalışır: logman ya da wpr ile sistem çağrısı, bağlam anahtarı, dosya, kayıt defteri ve imaj yükleme olayları anlamlı isimlerle toplanabilir. Host'tan sürmek için resmi yol vmrun'dur: vmrun -gu kullanıcı -gp parola runProgramInGuest ... ile konuğa logman komutu çalıştırılır ve .etl dosyası paylaşılan klasör üzerinden toplanır. Broadcom'un resmi dokümanı bunun ön koşulunu açık yazar: tüm konuk işlemleri VMware Tools ve geçerli bir konuk girişi gerektirir. Değerlendirme: semantik olarak en zengin veri kaynağıdır; bedeli, agentsiz bakış ilkesinin gevşemesi (konuk içinde resmi araçlar çalışır) ve Tools/kimlik bağımlılığıdır. Bu yüzden tamamlayıcı olarak konumlandırıldı.


### 4.4 SSDT kancası (CE-Guard yolu) — kanıtla ret

Projede zaten yapılmış ve belgelenmiş bir yol var: CE-Guard, konuk çekirdeğinde SSDT'ye NtOpenProcess kancası kurup çağrıları izleyip engelleyebiliyor ve telemetri üretiyor. Kurulum çalışıyor, telemetri geliyor. Ancak saha kanıtı nettir: PatchGuard, kurulumdan 2,5-4 dakika sonra konuğu mavi ekranla çökertiyor (DEEPWork 07 saha raporu; kalıcı logda da mevcut). Canlı SÜREKLİ izleme için bu yol elenmiştir; kısa süreli deneyler için geçmişte kullanıldı ve bu sınırıyla belgelendi.


### 4.5 VIX/vmrun süreç seçimi: BlueStacks deneyiminin karşılığı

BlueStacks'te alışılmış olan sanal makinedeki süreçleri dışarıdan seçme deneyimi, VMware'de iki karşılığa sahiptir. Resmi yol VIX API'sidir: vmrun listProcessesInGuest konuğun süreç listesini getirir; resmi dokümana göre VMware Tools ve geçerli konuk girişi gerekir (agent tabanlı yol). Agentsız yol ise zaten üretimde: motorun x2 paneli, konuk belleğinde EPROCESS taraması yaparak süreç listesini Tools'a ve kimliğe ihtiyaç duymadan çıkarır. Bu düzlem için eklenecek bir şey yok; Aşama 1'in paneli de süreç seçimini buradan alır.


### 4.6 vProbes ve EPT: ölüler ve araştırma ucu

vProbes, VMware'in DTrace esinli problama sistemiydi: Workstation 6.5'te doğdu (2008), VMTN blogunda tanıtıldı ve sonrasında geliştirmesi durdu; resmi depo vmware-archive/vprobe-toolkit adresine taşındı ve artık güncellenmediği açıkça yazılı. Workstation 15.5'te kullanılabilir değildir; kapsam dışıdır. EPT ise DEPTH_ROADMAP belgesinin L3 katmanıdır: genişletilmiş sayfa tabloları vmware-vmx.exe belleğinde yaşar ve sayfa düzeyinde, konuğa tamamen görünmez yönlendirme (görünmez kesme noktaları, gizli bellek bölgeleri) kurulabilir. Güçlü bir araştırma ucudur ama büyük emek ve VMware sürüm bağımlılığı taşır; v2.5 kapsamı dışında tutulup ayrı bir rapor konusu olarak işaretlenmiştir.


### 4.7 Karşılaştırma tablosu

Altı yol, kriterler karşısında Tablo 4'te karşılaştırılıyor. Tüm yolların ortak özelliği laptop tarafında çekirdek sürücüsü gerektirmemesidir; ayrıştıkları eksen konuktaki iz, kurulum maliyeti, olay hacmi ve PatchGuard riskidir.

**Tablo 4: Aday teknolojilerin karşılaştırması**

| Yol | Konukta iz | Kurulum | Olay haczi | PG riski | Karar |
|---|---|---|---|---|---|
| debugStub (GDB) | Yok (DR kipi) | .vmx'e 2 satır, VM kapalıyken | Yüzlerce/sn (TCP turu) | Yok | Aşama 1 |
| Konuk-içi stub + polling | Kod mağarasında trampoline | 15 sn op zinciri, reboot'da yeniden | Yüz binlerce/sn | Yok | Aşama 2 |
| ETW + vmrun | Resmi araçlar konukta çalışır | Tools + konuk kimliği | Yüz binlerce/sn | Yok | Tamamlayıcı |
| SSDT kancası | Çekirdek kancası | 15 sn op zinciri | Yüz binlerce/sn | BSOD 2,5-4 dk | Ret |
| VIX süreç listesi | Yok (Tools kullanır) | Konuk kimliği gerekir | Durum düzlemi | Yok | Zaten var (x2) |
| vProbes / EPT | vProbes: 15.5'te yok | EPT: ağır tersine mühendislik | EPT: yüksek | EPT: yok | Dışı / araştırma |


## 5. Windows 10 1909 Sembol ve Yapı Gerçekleri


### 5.1 1909 buildlerinin ntoskrnl'i aynı mı?

Kullanıcının sorduğu temel soru şu: 1909 ISO'sundan kurulan tüm sistemler aynı ntoskrnl'ı taşıyor ise yapılar ve PDB'ler paylaşılabilecek mi? Cevap iki parçalıdır ve ikinci parça soruyu dönüştürür. 1909 ailesi, build 18363'tür; ancak aynı build numarası içinde her aylık bakım düzeltmesi (18363.418, 18363.476, ...) ntoskrnl.exe ikilisini yeniden derler: farklı ikili, farklı PDB GUID+Age. Yani tek bir PDB dosyası 1909'un tüm alt sürümlerine uymaz; PDB, ikiliyle birebir eşleşmek zorundadır. Öte yandan YAPI OFSETLERİ aynı bakım dalında pratikte stabildir: UniqueProcessId (+0x2E8), ActiveProcessLinks (+0x2F0), ImageFileName (+0x450) gibi _EPROCESS alanları 18363.418 konuğunda saha-doğrulandı ve Vergilius Project tablosuyla depo ampirik kalibrasyonu birebir örtüştü. Sonuç: yapılar için 1909 tablosu güvenli bir ilk tahmin ve kalibrasyon tuzağıdır; PDB için asla tahmin yok, GUID ile birebir eşleşme vardır.


### 5.2 Doğru yöntem depoda hazır duruyor

PDB tahmin probleminin doğru çözümü zaten repoda kodlanmış ve sahada çalışmış haldedir. Zincir şudur: pdbguid.py, konuğun ntoskrnl PE'sinin belleğinden CodeView (RSDS) debug dizisinden GUID+Age'yi okur; bu anahtarla Microsoft genel sembol sunucusundan (msdl.microsoft.com/download/symbols) birebir eşleşen PDB indirilir; pdb_offsets.py, indirilen PDB'nin MSF dizin ve TPI tip akışlarını çözerek _EPROCESS, _KTHREAD gibi yapıların alan ofsetlerini çıkarır. Depodaki symbols/ntkrnlmp.pdb dosyası bu zincirin gerçek çıktısıdır. Aynı yöntem ntdll.pdb için de işler; debugStub tarafında user-mode API isimlerinin adres dönüşümü bu PDB ile yapılır. Yani sembol meselesi çözülmüş bir problemdir: anahtarı konuğun kendisinden oku, PDB'yi indir, ofsetleri çıkar; hiçbir adımda sürücü gerekmez.


### 5.3 VMware PDB gerçeği ve açık kaynak konumu

Kullanıcının andığı VMware PDB konusuna net cevap: vmware-vmx.exe için Microsoft tarzı genel bir sembol sunucusu yoktur; VMware ürünleri kapalı kaynaktır ve vmware-vmx sembolleri ancak sürümlere özel sızıntı/tersine mühendislik konusu olur. Bu planda ihtiyaç da yoktur: taşıyıcı katman (konuk RAM eşlemesinin bulunması ve okunması) çözülmüştür (bölüm 2.3); debugStub yolu sembolleri konuk tarafından (ntoskrnl.pdb, ntdll.pdb) alır. VMware'in açık kaynağı konuk tarafındadır: open-vm-tools deposu (github.com/vmware/open-vm-tools) VMware Tools, VMCI ve VIX bileşenlerinin kaynağını barındırır; ETW/vmrun hattının (bölüm 4.3) ve konuk tarafı davranışlarının anlaşılması için referanstır.


## 6. Önerilen Mimari: ControlManager v2.5 API İZLE Paneli


### 6.1 Aşama 1: debugStub istemcisi (yaklaşık bir gün)

Aşama 1, ControlManagerUI içine bir GDB uzak istemcisi ve yeni bir panel ekler. Dört iş parçası vardır. Birincisi, .vmx otomasyonu: VM kapatılıyken debugStub satırlarını ekleyen ve kaldıran bir düğme (dosya üzerine okuma-yazma, x1 panelindeki VM listesinden seçilen .vmx yoluyla). İkincisi, istemci: WS2_32 üzerinde TCP 127.0.0.1:8864 bağlantısı; donanım kesme noktası kurma, yazmaç okuma, bellek okuma ve devam komutlarından oluşan küçük bir GDB-uzak protokol katmanı; isabetlerde olay halkasına yazma. Üçüncüsü, sembol çözümleme: pdbguid boru hattı (bölüm 5.2) ntoskrnl ve ntdll için isimle-adres dönüşüm tablosu üretir; kesme noktası adresleri API isimlerinden gelir. Dördüncüsü, x6 paneli: hedef süreç seçimi (x2'den), izlenecek API listesi (örnek: NtWriteFile, NtCreateFile, NtQuerySystemInformation, NtAllocateVirtualMemory), canlı olay akışı (zaman, süreç, API, argümanlar) ve dört donanım kesme noktası yuvasının doluluk göstergesi.


### 6.2 Aşama 2: konuk-içi stub ve halka tampon (2-3 gün)

Aşama 2, bölüm 4.2'deki izleyici stub'ını üretimleştirir. Tanım: halka tampon kaydı 64 bayt (zaman, ProcessId, API numarası, dört argüman, taşma sayacı), tampon 1024 kayıt, stub gövdesi konak mağarasına yazılan konumdur. Host pollingi 10-50 Hz'de çalışır ve halkanın kuyruk göstergesini okuyarak sadece yeni kayıtları çeker. Doğrulama ölçütleri şunlardır: birincisi, Test_64 açıkken NtWriteFile akışının panelde bir saniyenin altında gecikmeyle görünmesi; ikincisi, halka taşma sayacının yüzde birin altında kalması; üçüncüsü, konuk kararlılığının korunması (ölçüt olarak msgbox op testindeki yöntem: hijack sonrası explorer'ın aynı EPROCESS ile yaşaması).


### 6.3 Aşama 3: araştırma ucu

EPT (L3) ve vCPU durum cerrahisi, izleme isteminin en görünmez ucu olarak ayrı bir rapor ve ayrı bir iş paketi olarak tutulur; VMware sürüm bağımlılığı ve sayfa tablosu formatındaki değişimler nedeniyle v2.5 kapsamına alınmaz. Yol haritası Tablo 5'te özetlendi.

**Tablo 5: v2.5 yol haritası**

| Aşama | İş | Çıktı | Doğrulama ölçütü |
|---|---|---|---|
| 1 | debugStub istemcisi + .vmx otomasyonu + sembol tablosu + x6 paneli | Canlı API akışı, sürücüsüz | NtWriteFile akışı < 1 sn gecikme; 4 DR yuvası panelde |
| 2 | Konuk-içi izleyici stub + halka tampon + host polling | Yüksek hacim modu (yüz binlerce/sn) | Taşma < %1; konuk stabil |
| 3 | EPT (L3) araştırması | Ayrı rapor | VMware bağımlılık analizi |


## 7. Sonuç

Sorunun tek cümlelik cevabı: canlı API izlemeyi laptop tarafında sürücüsüz ve konuğa görünmez yapmak isteyen doğru teknoloji, VMware'in kendi GDB sunucusudur (debugStub); yüksek olay hacmi gerektiğinde ikinci katman, motorun mevcut mağara/hijack altyapısı üzerine kurulan konuk-içi izleyici stub ve host tarafında RAM'den okunan halka tampondur. Her iki katman da aynı taşıyıcıyı kullanır: konuk RAM'inin vmware-vmx.exe belleğindeki düz eşlemesi.

Sembol meselesi GUID ile konuğun kendisinden çözülür: 1909 içinde her bakım sürümü farklı PDB taşır ama yapı ofsetleri dal içinde stabildir; boru hattı (GUID oku, PDB indir, ofset çıkar) depoda sahada çalışmış haldedir. SSDT yolu PatchGuard kanıtıyla reddedildi; vProbes mevcut üründe yok; ETW zengin ama agentsiz ilkeyi gevşetir ve tamamlayıcı kalır; VIX süreç seçimi deneyimi agentsız x2 panelinde zaten karşılanmıştır.

Benimsenen plan v2.5 Aşama 1'dir: debugStub paneli. Ölçüm ve doğrulama, 1 Aralık'ta kanıtlanmış yöntemle (ntfy köprüsünden uzaktan kurulum ve canlı op testi) yapılacaktır; Aşama 1'in tamamlanma ölçütü, Test_64 açıkken seçilen API'lerin akışının panelde canlı görülmesi ve aynı çağrıların RAM'den bağımsız doğrulamasıdır.


## 8. Kaynakça

1. xakcop.com — Debugging the Linux kernel with VMware (debugStub.listen.guest64, port 8864): https://xakcop.com/post/vmw-kernel-debugging
2. Sysprogs — Making breakpoints work with VMWare gdb stub (hideBreakpoints: DR yazmaçları, 4 sınırı, int3 kipi): https://sysprogs.com/w/making-breakpoints-work-with-vmware-gdb-stub
3. OSDev Forum — Debug with VMware and gdb (port 8864/8832 doğrulaması): https://f.osdev.org/viewtopic.php?t=40964
4. Broadcom Communities — Remote debugging cannot connect to GDB Stub (Workstation 15.5.0 build 14665864): https://community.broadcom.com/communities/community-home/digestviewer/viewthread?GroupId=7171&MessageKey=90c845de-d3b4-45d1-886e-3a9c60434f13&CommunityKey=fb707ac3-9412-4fad-b7af-018f5da56d9f
5. Hex-Rays — Debugging Linux Kernel under VMWare using IDA GDB debugger: https://docs.hex-rays.com/9.1/user-guide/debugger/debugger-tutorials/gdb_linux_vmware
6. Broadcom TechDocs — Syntax of vmrun Commands (konuk işlemleri Tools + geçerli konuk girişi ister): https://techdocs.broadcom.com/us/en/vmware-cis/desktop-hypervisors/workstation-pro/17-0/using-vmware-workstation-pro/using-the-vmrun-command-to-control-virtual-machines/running-vmrun-commands/syntax-of-vmrun-commands.html
7. VMware (GitHub) — open-vm-tools (konuk tarafı açık kaynak): https://github.com/vmware/open-vm-tools
8. VMware Archive — vprobe-toolkit (geliştirme sona erdi): https://github.com/vmware-archive/vprobe-toolkit
9. VMware VMTN Blog — Introducing VProbes (Workstation 6.5, 2008): https://blogs.vmware.com/vmtn/2008/06/introducing-vpr.html
10. Microsoft sembol sunucusu (PDB indirme): https://msdl.microsoft.com/download/symbols
11. LeechCore — Device_VMWare viki (Workstation 15.5+, okuma/yazma modu): https://github.com/ufrisk/LeechCore/wiki/Device_VMWare
12. Depo içi — vmxgate/docs/vmware_konuk_erisimi_arastirma_raporu.md (29.11 konuk erişim raporu)
13. Depo içi — DEEPWork/07_gercek_saha_raporu.md (PatchGuard 2,5-4 dk BSOD saha kanıtı)
14. Depo içi — DEEPWork/tools/pdb_offsets.py, symbols/pdbguid.py, DEEPWork/tools/guest_offsets_1909.hpp (sembol boru hattı)
15. Depo içi — vmxgate/docs/DEPTH_ROADMAP.md (L0-L5 katman planı, L3 EPT)

