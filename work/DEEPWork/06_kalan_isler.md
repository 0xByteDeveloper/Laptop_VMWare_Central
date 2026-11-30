# 06 — Kalan İşler: CE Testi, Self-Update, İzleme Yol Haritası

> Chat'tin son mesajındaki yarım maddelerin (x2/x3.1/xp) ve "daha neler
> yapılabilir?" sorusunun (mesaj 6, ts=1795958708) kapanmış kalmayan
> cevap planları. Her madde: hedef → yöntem → doğrulama zinciri.

---

## 1. Forum JSON'undan öğrenileceklerin özeti (x2 — tamamlandı)

`bi_forumdaki_tartisma_belki_bilgi_vardir.json` (75 KB, ChatGPT aktarımı,
"Proje analizi açıklaması") çözüldü (özet 01 §4). Teknik kalan iki taşınabilir
ders:

1. **"CE-içi DLL" senaryosu** (videodaki orijinal teknik): DLL'i Cheat
   Engine'e enjekte edip `.vmem` okuma — bizim versiyonumuz bunu
   **agentless** yaptı (CE'ye enjekte edilen hiçbir şey yok). CE testi
   (aşağıda) bu iki düzlemi karşılaştırır.
2. **BÖLÜM 9-10'un haritası** (handle tabloları, VA→GPA→host çevirimi)
   = 03 §6 + 03 sayfa gezintisi — forumda teori kalan kısımlar depoda
   **kanıtlanmış** durumda (v1.5 handles/regions).

## 2. Cheat Engine testi (x3.1 — plan, hâlâ koşulmadı)

**Amaç:** CE (konukta) ile vmxgate (hostta) aynı hedefte ölçüm yaparsa
sonuçlar birebir örtüşmeli + CE'nin VM/bellek erişim davranışı
CE-GUARD telemetrisiyle görünmeli.

**Test planı (adım adım):**

1. **Hazırlık:** konukta `Test_64.exe` açık; CE kurulu (veya taşınabilir).
   CE-GUARD (SSDT NtOpenProcess kancası + MessageBox telemetrisi) KURULU
   değilken taban ölçümü al (CE ne açar?).
2. **T1 — değer bulma çapraz doğrulaması:** CE'de `g_px/g_py/g_lives`
   (ImageBase+0x4000 civarı — vmctl adresleri) değerleri taranır; vmxgate
   `read` aynı anda okur → iki düzlem aynı adres/değer dönmeli (bizim
   8/8 kanıt zincirimizin CE'li tekrarı).
3. **T2 — yazma yarışı:** CE bir değeri değiştirirken vmxgate aynı
   adresten okur; sıra disiplini (önce CE, doğrula; sonra vmxgate)
   çakışma olmadığını gösterir. Ters yönde de (vmxgate yazar, CE okur).
4. **T3 — "yeni thread" tespiti:** CE'nin `OpenProcess` + handle
   davranışı CE-GUARD kurulunca telemetri penceresi olarak görünür
   (CE-GUARD kanıtlandı; test CE'yi filtre hedefi olarak kullanır —
   `gs:0x188` caller-filtresi CE süreç adına bağlanır).
5. **T4 — CE'nin göremediği:** vmxgate'in CE'den bağımsız olarak
   **psscan gizli süreç** ve **fiziksel tarama** yapıp CE'nin
   toolhelp32 tabanlı listesinde olmayanı göstermesi (izolasyon
   avantajımızın ölçümü).
6. **T5 — anti-VM yüzeyi:** CE açılışında VMAware-sınıfı tespitler
   (kayıt defteri MAC'leri, `vmtoolsd.exe`) — lab notu olarak kaydedilir;
   VMware-Hidden-Mode/VmwareHardenedLoader referanslarıyla karşılaştırılır.

**Beklenen çıktı:** `evidence/CE_testi_*.txt` + varsaysalarsa CE-GUARD
MessageBox kronolojisi. CE hâlâ **denemedik** — tek açık madde buydu;
bu plan koşulduğu an x3.1 kapanır.

## 3. zbagent self-update (xp — tasarım)

**İstenen:** AI (sandbox) köprü üzerinden agent'ı **kendisi** güncellesin;
yenisi açılırken eskisi düşmesin (bağlantı ayarları taşınmalı).

**Protokol (proposed `sys.update`):**

```
1. sandbox: yeni zbagent.exe derler (mingw), MD5 hesaplar
2. sandbox→agent: fs.write b64 chunk'ları → C:\ZaiBridgeFolder\.zbnewNNN (mevcut hatta)
3. sandbox→agent: sys.update {"parts":[...], "dst":"zbagent_v5.exe", "md5":"...",
                            "args":"C:\\ZaiBridgeFolder\\zbagent.exe"}
   → agent: (a) parçaları birleştir + MD5 doğrula
            (b) yeni EXE'yi AYRI dosyaya yaz (eskiyi ezmez — dosya kilitli)
            (c) config'i kopyala (aynı session/broker anahtarları)
            (d) kendini "handoff" moduna al: yeni süreci spawn et
                (CreateProcess, inherit yok, argüman: --resume-from <cfg>)
            (e) yeni süreç MQTT'e bağlanıp aynı session'a "hazir (v5)"
                mesajı yayınlayınca eski süreç temiz çıkış yapar
            (f) eski EXE'yi sil/kasaya taşı (.zbagent.bak)
4. sandbox: ping (yeni sürüm dizesi) → zincir kopmadan update bitti
```

**Kritik detaylar:** (a) MQTT retained "presence" mesajı iki süreç
arasında çift cevap üretmemeli — handoff sırasında eski süreç RPC
kabul etmeyi durdurmalı (drain); (b) aynı session kimliğiyle iki
agent kısa süre için online olabilir — CLI tarafı "en yeni versiyon
yanıtı" seçmeli; (c) yeni EXE imzası/AV — lab VM'inde sorun değil;
(d) güncelleme atomik değilse eski sürüm kalır — `.bak` kurtarma
kapısı zorunlu; (e) tek yönlü köprü kesintisi olursa (agent'a
ulaşılamazsa) self-update devre dışı: **asla kendini uçurma**.

## 4. "Daha neler yapılabilir?" — izleme/yol haritası (chat mesaj 6'nın tam cevabı)

Chat'te sorulan ve kısmen cevaplanan kabiliyet hattının kalan adımları:

| İstenen | Durum | Kalan / yöntem |
|---|---|---|
| Konukta usermode API çağrısı yapabilir miyiz? | ✅ calluser (WinExec, MessageBoxW, MovePlayer) | — |
| Tüm usermode çağrıları görebilir miyiz? | 🟡 | **int3-ızgara:** hedef modülün (ör. user32) export tablosundaki her fonksiyona 1 bayt `0xCC` + bellek-yazma izleme (kesinti çerçevesinde RIP yakala, kaydet, `0xCC`'yi geri koy, tek-adım) — DRAKVUF'un EPT modelinin bellek-yazma uyarlaması. Alternatif: modülün `.text`'ine kısa jmp-stub ağı yazmak (kanca başına 5-14 bayt) + host'a log. Maliyet: her kesinti bir VM-durdur/yaz/devam döngüsü — hızlı yol VM askı + toplu yama. |
| Kernel'den geçen tüm çağrıları görebilir miyiz? | 🟡 CE-GUARD tek syscall | **SSDT ızgarası:** aynı tekniği tüm SSDT girdilerine uygula; stub log + passthrough. Win32k (shadow SSDT) ayrı keşif (csrss/win32k bulb). |
| Tetikleyebilir miyiz (kendimiz)? | ✅ bu dosya + 05 (APC teslimi) | — |
| thread açmadan fonksiyon çağırma | ✅ trap-frame hijack; APC teslimi = daha temiz ikinci yol | 05 |
| Konukta dosya/dizin? | 🟡 fs.* köprü üzerinden (zbagent host'u) | **agentless VFS:** konuktan VAD/öntanır parse edip host'tan konuk dosya sistemini okuma (NTFS in-guest parse — büyük iş; öncelik düşük çünkü zbagent var). |
| Ekran görmek? | ✅ screen.shot + VLM (zbagent) | **agentless ekran:** DWM'den/ekran yüzey bellekten taranabilir (araştırma maddesi) ya da vmrun captureScreen. |
| Ağ? | ❌ | konuk NIC/arsiv bellekten paket yakalama — kapsam dışı (etik not ile uyumlu değil). |

## 5. Öncelik sırası (önerilen)

1. **05 Yol A (SSDT-stub APC proxy)** — ENTER sorunlarını kökten kapatır;
   CE-GUARD altyapısını yeniden kullanır; en yüksek getiri.
2. **x3.1 CE testi** — plan hazır (§2); kanıt üretimi hızlı.
3. **xp self-update** — protokol §3'te; köprü kesintisiz büyümenin önünü açar.
4. debugStub (04 §5) — hızlı alternatif kanal keşfi.
5. SSDT ızgarası (§4) — "tüm kernel çağrılarını görme"nin tamamlanması.
6. usermode hook ızgarası — en pahalı; DRAKVUF referansıyla ilerlenir.

Etik çerçeve değişmedi: kendi lab'ımız (kendi makinemiz + klonu),
savunma araştırması; kapsam dışı sınırlar depo README'sinde duruyor.
