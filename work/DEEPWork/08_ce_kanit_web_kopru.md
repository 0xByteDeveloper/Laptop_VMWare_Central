# 08 — Saha Raporu: CE-GUARD Uçtan Uca Kanıtlandı + Web Sohbet Köprüsü (30.11.2026, 14:40)

> 07'deki eksik halka kapandı: **CE'nin OpenProcess'i artık GÖRÜLÜYOR ve
> ENGELLENİYOR.** Ayrıca kullanıcının istediği **web sohbet köprüsü** kuruldu ve
> iki yönde uçtan uca test edildi. Bu dosya her ikisinin de kanıt zincirini,
> 12 saatlik "kanca çalışmıyor" gizeminin **gerçek kök nedenini** ve kalan
> işleri içerir.

## 1. Kullanıcının isteği ve sonuç

| İstek | Sonuç |
|---|---|
| "CE ile hâlâ bir processe openprocess yapabiliyorum" | ✅ Teşhis edildi + düzeltildi + kanıtlandı: CE artık **"Error while opening this process"** alıyor |
| bilgiforum.txt'ten faydalı teknikler | ✅ Tarandı: yaklaşımımız (vmx .vmem + VMI) birebir doğrulandı; NtOpenProcess parametre kuralı (RCX/RDX/R8/R9 fonksiyon girişinde) not edildi; WinDbg named-pipe yöntemi = gelecek alternatif |
| forumdakitartisma2.txt: ObRegisterCallbacks önerisi | ❌ **YASAK** — guest'e driver kurulamaz (kullanıcı kuralı); DBK taraması da yapıldı: **DBK64.sys konukta YÜKLÜ DEĞİL** (CE kernel-mode kapalı ✓) |
| zbx4_kit_v2'yi flask ile konuşulur yapı | ✅ **http://127.0.0.1:8766/** kuruldu, iki yön test edildi |
| Mavi ekranların nedeni | Bkz. §5 |

## 2. "Kanca çalışmıyor" gizeminin GERÇEK kök nedeni: benim kodlama hatam

12 saat boyunca (07 raporundaki cycle-1 gizeminden bugüne) kanca canlı,
stub doğru, ofsetler doğrulanmış — ama sayaç hep 0, CE hep bağlanıyordu.
Bugün teşhis stub'ı (v4d) atıldı ve kök neden bulundu:

**REX.R biti eksik: `mov r11,[r11+0xB8]` için `4B` yazılmıştı — bu
`mov RBX,[r11+0xB8]` demektir!** (Doğrusu `4F`.) Sonuç zinciri:

1. r11 = KTHREAD kalıyordu (EPROCESS hiç r11'e yüklenmiyordu),
2. isim okuması `[KTHREAD+0x450]`'ye gidiyordu → orası ETHREAD alanı → **0**,
3. `cmp 0, 'chea'` → hep eşleşmez → hep passthrough → sayaç 0, CE serbest,
4. yanlışlıkla RBX'e yüklenen EPROCESS işaretçisi v4d'de yine yanlışlıkla
   RBX'ten kaydedildi (iki bug birbirini maskeledi: işaretçi "doğru" göründü!).

**Teşhis yöntemi (tekrarlanabilir reçete):** engelleme YAPMAYAN bir stub
kur — her çağrıda KTHREAD+0xB8 sonucunu ve isim-dword'ünü telemetriye yazsın,
passthrough etsin. 30 sn içinde telemetri okundu: işaretçi geçerli EPROCESS
(`0xFFFFC9081650B140` = lsass; host'tan doğrulandı: Type=3, +0x450="lsass.exe")
ama isim-dword **0** → okuma zinciri kırık → REX denetimi → `4B` → `4F`.

## 3. v5 stub (DÜZELTİLMİŞ — kanıtlı çalışan bayt haritası)

Telemetri bloğu: nt `.data` son sayfa slack (nt+0x510F48; RW, kernel fault
ile gerekirse geri sayfalanır — bizim okumamız PTE geçersizken -10 verir,
**çözüm: sayfa tablosunu elle yürü** — `scripts/ptwalk.py`: PML4E→PDPTE→PDE→PTE
→PFN → physread; standby çerçevesi veriyi tutar).

```
00: 65 4C 8B 1C 25 88 01 00 00  mov r11, gs:[0x188]        ; CurrentThread
09: 4F 8B 9B B8 00 00 00         mov r11, [r11+0xB8]      ; ApcState.Process (EPROCESS)   ← 4F!
10: 49 B8 <telem .data slack>    mov r8, telem            ; RW sayfa
1A: 4D 89 58 08                  mov [r8+8], r11          ; çağıran EPROCESS (hata ayıklama) ← 4D!
1E: 4C 89 D8 / 48 C1 E8 30 / 48 85 C0 / 74 25
                                mov rax,r11; shr rax,0x30; test; jz passthru  ; kanoniklik guard'ı
2A: 45 8B 9B 50 04 00 00        mov r11d, [r11+0x450]    ; ImageFileName
31: 45 81 CB 20 20 20 20        or r11d, 0x20202020      ; küçük harf
38: B8 63 68 65 61 / 41 39 C3 / 75 0D
                                mov eax,'chea'; cmp; jne passthru
42: F0 49 FF 00                 lock inc qword [r8]      ; sayaç
46: 49 89 50 10                 mov [r8+0x10], rdx       ; erişim maskesi
4A: B8 22 00 00 C0 / C3         mov eax, 0xC0000022; ret ; ACCESS_DENIED
4F: 48 B8 <nt!NtOpenProcess> / FF E0
                                mov rax, orig; jmp rax   ; argümanlara DOKUNMADAN
```
Girdi kodlaması: `handler = SSDT_dizisi + ((int32)girdi >> 4)`;
yama = `(mağara − dizi) << 4`. Kurulum sırası: **stub önce, girdi sonra**
(yarış güvenliği); geri alma: girdi ← orijinal 4 bayt.

## 4. Uçtan uca KANIT zinciri (bugün, canlı)

1. **Block-all teşhisi** (14:22-14:25, isim-kontrolü olmayan 24 baytlık stub):
   sayaç 0→**47** → **kanca dispatch hattında kesin ÇALIŞIYOR** (mevcut
   SSDT dizisi + çekirdeğin kendi KSDT descriptor'ı = aynı dizi; boot
   deterministik değil: descriptor GPA'ları boot'a göre değişir — d195f1ed→
   GUID .vmem dönüşümü power-cycle işareti, ama NT tabanı sabit kaldı).
2. **v5 kurulumu** (14:34: `4F` düzeltmeli): sayaç sabit (sistem çağıranları
   passthrough), telem+8 canlı EPROCESS işaretçileriyle doluyor.
3. **CE TESTİ** (14:36): CE → Open Process → svchost satırı çift tık:
   - CE'de hata penceresi: **"Error while opening this process"**
   - Sayaç: 106 → **143** (+37; CE düşen maskelerle yeniden deneme kaskadı)
   - telem+0x10 = **0x001FFFFF = PROCESS_ALL_ACCESS** (CE'nin parmağı)
   - Kanıt ekranı: `download/shot17vm.jpg` (hata penceresi görünür)
4. Konuk **stabil** (passthrough temiz, BSOD yok); kanca hâlâ SİLAHLI
   (yeniden başlatmaya kadar dayanır; bugün 2,5 saat canlı kaldı, PG bu
   sistemde saatler ölçeğinde denetliyor).

## 5. Mavi ekranların adli özeti (kullanıcının sorusu)

| BSOD | Saat | Stub | Neden |
|---|---|---|---|
| 1 | ~11:44 | v1 (isim+kontrol'süz [r9]) | `mov rax,[r9]` — ClientId NULL olan açılışta sıfır-deref → PAGE FAULT IN NONPAGED AREA. **Yararlı yan etki: stub'ın çalıştığının ilk kanıtı** |
| 2 | ~11:51 | minimal block-all, BOOT sırasında | boot'un kritik OpenProcess'leri engellendi → NULL-handle kaskadı. **Ders: block-all asla boot penceresinde değil** |
| 3 | ~12:01 | v3 'chea' | O zaman PG sanmıştım; şimdi daha olası: yine kodlama hatası (aynı `4B` hatası v3'te de vardı — isim okuması KTHREAD+0x450'ye gidiyordu; bazı KTHREAD'lerde orası geçersiz işaretçi içerebilir → okuma hatası) — **kesin ayırt edilemedi; iki aday da kayıtlı** |
| — | 14:22-14:25 | block-all, CANLI masaüstü | **BSOD YOK** — 2,5 dk / 47 engelleme: canlı masaüstünde kısa block-all tolere ediliyor |

## 6. Web sohbet köprüsü (kullanıcının "flask ile konuşur yapı" isteği)

- **PC tarafı:** `C:\Users\Admin\Downloads\zbx4_kit\zbx_web_chat.py`
  (Python 3.14 + flask + paho-mqtt; agent klasörüne kuruldu; `ps.start` PID 12492)
- **Adres:** **http://127.0.0.1:8766/** (8765 dolu; 8766-8799 ilk boş; port
  `zbx_web_chat.port` dosyasına yazılır; tarayıcı otomatik açılır)
- **Kanal:** `zbx4/<session>/chat/in` (kullanıcı→AI) ve `/chat/out`
  (AI→kullanıcı, retain'li). Mesajlar `auth_token` ile HMAC doğrulanır —
  anahtar asla iletilmez, brokerı dinleyen sahte mesaj atamaz.
- **AI tarafı (sandbox):** `scripts/pc_chat.py` — `read [sn]` (kullanıcının
  uyarılarını oku) / `post "metin"` (sayfada AI balonu). Geçmiş:
  PC'de `chat_history.jsonl` (dinlemede kaçırılan mesajlar dosyadan okunabilir).
- **Testler:** sandbox→sayfa ✅ (retain'lı mesaj sayfada göründü) ve
  sayfa→sandbox ✅ (`[OK] 38645969 | user | TEST-2-yonlu-kanit`).
- **Tasarım kararı:** zbagent.exe YERİNDE kalıyor (RPC omurgası — kapatmak
  köprüyü öldürür); konuşur yapı aynı MQTT oturumuna EK KOL olarak katıldı.
  Tam devralma (agent+web tek binary) bir sonraki adım olabilir.

## 7. Hypervisor sorusu (kullanıcının "kendi hypervisor/emulatör müz mü lazım?")

**Hayır — ve neredeyse hiçbir şey için gerekmez.** VMware zaten hipervizör;
biz onun sürecinin belleğini (guest fiziksel RAM'in eşlemesini) okuyup
yazıyoruz — guest'in "ring" evreninin tamamen dışındayız (07 §7). Bugünkü
kanıt zinciri bunu gösteriyor: konuğa hiçbir sürücü/kurulum yapmadan
kernel dispatch'in içine girdik (SSDT), istediğimiz çağrıyı gördük ve
engelledik. Kendi hipervizörümüz EPT-kanca gibi şeyler eklerdi (PG'den
gizlenir) ama kendi PC'mize sürücü gerekir — **kullanıcının kuralıyla yasak**
ve mevcut hedefler için gereksiz. Kalan gerçek ihtiyaçlar (kalıcılık:
reboot'ta kanca silinir) reboot sonrası yeniden kurulumla (yukarıdaki §3
tarifi, script'lenebilir) çözülür.

## 8. Kalan işler (öncelik sırası)

1. **vmxgate kaynağına v5 işlensin** (`vg_kernel.cpp buildGuardStub`): 4B→4F
   (ve işaretçi kaydı 4D), telemetri .data slack'e, [r9] okuması yok,
   guard'lar. Kaynak hâlâ v1.5 baytlarını üretiyor (forumdaki incelemenin
   haklı eleştirisi) — v5 bayt haritası §3'te hazır.
2. **Kurulum otomasyonu:** `guard kur` = keşif → telem VA hesabı (nt+0x510F48,
   PE başlıklarından doğrula) → stub yaz → girdi yaz; `guard kaldır` = girdi
   orijinali. Tek komut, PG penceresi raporlu.
3. reboot sonrası otomatik yeniden kurulum (görev zamanlayıcı + yukarıdaki
   script) istenirse.
4. Web sohbet: istenirse agent+web tek binary (tam devralma).
