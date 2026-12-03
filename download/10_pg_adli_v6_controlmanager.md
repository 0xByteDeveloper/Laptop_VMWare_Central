# 10 — PatchGuard Adli Kanıtı + v6 Anında Aç/Kapa + ControlManager (30.11.2026, 18:30)

> Bu oturum: kullanıcının "CE açtığımda mavi ekran" bulgusunun ADLİ ÇÖZÜMÜ,
> v6 guard (anında aç/kapa + izleme modu + seen/caught sayaçları) ve
> kullanıcı için tek dosyalık **ControlManager** aracı.

## 1. a1: BSOD = PatchGuard — kanıt zinciri (RAM'den adli)

Kullanıcı CE açtı → mavi ekran → reboot. Soru: bizim hatamız mı?
**Hayır — kanıt:** konuk RAM'inde "bugcheck" UTF-16 taraması (18 eşleşme) →
olay kayıtları okundu:
```
0x00000109 (0xa3a01de39a903535, 0xb3b72a69ed123ece, 0xfffff8025623fcc0, 0)
0x00000109 (..., 0xfffff80030ed0cc0, ...)
0x00000109 (..., 0xfffff805310d6cc0, ...)
```
- **0x109 = CRITICAL_STRUCTURE_CORRUPTION = PatchGuard** (3 ayrı boot!)
- **Parametre 3 = PG'nin yakaladığı değiştirilmiş adres: üçü de o boot'un
  SSDT DİZİSİ** (0xfffff8025623fcc0 = NT+0x424CC0 vb. — bizim yamaladığımız
  girdinin dizisi!). Stub hatası olsaydı sistem KURULUMDAN SONRA saniyeler
  içinde çökerdi (sistem geneli OpenProcess sürekli); oysa her seferinde
  dakikalar/saatler sorunsuz çalıştı + sayaçlar temiz arttı.
- Ders: SSDT girdi yaması PG penceresinde (gözlem: 5 dk - 2,5 sa) yakalanır.
  Kalıcı çözüm yolları: ObRegisterCallbacks (sürücü — PG'den muaf), EPT
  (hypervisor), ya da "reboot → yeniden kur" akışı (ControlManager menü 6, ~15 sn).

## 2. v6: anında AÇ/KAPA + İZLEME — stub artık veriden okuyor

v5.2 iskeleti korunarak (`4F`/`CB`/R10/[r9] yasak dersleri):
- **Önek ve MOD artık TELEM bloğundan okunur** — `mov eax,[r10+0x10]`
  (önek) + `cmp dword [r10+0x14],1` (mod). Aç/kapa = telem'e 4 bayt yazmak,
  kanca yeniden kurulmaz.
- Telem düzeni: `+0x00 seen` (TÜM çağrılar!) `+0x08 caught` (engellenen)
  `+0x10 önek | +0x14 mod (0=izleme,1=enforce)` `+0x18 son çağıran EPROCESS`
  `+0x20 son erişim maskesi` — nt `.data` son sayfa slack'inde (RW).
- Modlar: **İZLEME (0)** = kimse engellenmez ama her çağrı sayılır/kaydedilir
  ("izlendi"); **ENFORCE (1)** = önek eşleşenler ACCESS_DENIED ("yakalandı").

## 3. Saha bug'ları (bu oturumda bulunup düzeltildi)

1. **`F0 49 FF 4A 08` = lock DEC!** — ModRM 4A: reg=001 → /1 → DEC. Sayaç
   DÜŞÜYORDU (kullanıcının A/B testi: caught -91→-198 açığa çıkardı).
   Doğrusu **42**: `F0 49 FF 42 08` = lock INC. Kaynağa işlendi + canlı
   mağarada tek bayt düzeltildi + doğrulandı.
2. **DLL iç `installed` durumu yalnız KURAN süreçte** — başka süreçten
   `vgGuardStats/SetMode/SetPrefix` sessizce boş döndü. Çözüm: **çapraz
   süreç API** (`vgGuardReadTelem/SetMode2/SetPrefix2` — state dosyasındaki
   telemVa ile; kurmayan süreçten de çalışır).
3. **DTB yalnız süreç taramasından doluyor** — ControlManager taramasız
   açılınca tüm VA okuma/yazmaları sessizce boş (cli_guard'taki eski ders;
   `ensureDtb()` eklendi).
4. **Telem sayfası standby'a inince** VA okuması -10/boş → gevşek PTE
   yürüyüşü (present VEYA transition, bit 11) + doğrudan fiziksel okuma.
5. `write` komutu PID alıyor (`write 4 <va> <hex>`: PID 4 = kernel uzayı;
   `write 1` = "PID 1 bulunamadı" hatası — saha notu).

## 4. ControlManager (a2.1) — kullanıcının aracı

`C:\ZaiBridgeFolder\ControlManager\` (ControlManager.exe + vmxgate3.dll):
- İnteraktif menü: [1] KORUMA AÇIK [2] KAPALI (izleme sürer) [3] önek
  değiştir [4] durum/istatistik [5] canlı izleme (debug log, sonsuz)
  [6] kur [7] kaldır [8] çık.
- Argüman modu (otomasyon/test): `ControlManager.exe [--vmid <pid>]
  on|off|prefix XXXX|status|watch [sn]|install|remove`.
- State dosyası vmxgate4 ile aynı format/ad → birlikte çalışır.
- Kaynak: `ControlManager/ControlManager.cpp` (tek dosya, DLL üstü) — repoda.

## 5. Kullanıcının canlı A/B'si (telem kayıtlarıyla)

Kullanıcı ControlManager'ı kendi açtı (ekranda konsolu görüldü) + kendi
test etti: telem zaman serisi seen 18→69→97→164→203→548→1547; kullanıcı
[2] KAPALI'ya bastı (mod=0 okundu) + CE testleri yaptı; caught sayacı
(düzeltme öncesi DEC yazdığı için) -91→-198 sayaçsal kanıt verdi:
**engelleme yalnız ENFORCE'ta artıyor = aç/kapa çalışıyor.** Düzeltme
sonrası sayaç 0'dan doğru sayacak (son durum: KORUMA AÇIK bırakıldı).

## 6. Bu oturumun dağıtımları (MD5 doğrulamalı)

vmxgate3.dll v6 (mod/prefix-telem + çapraz API + INC düzeltmesi) → hem
`C:\ZaiBridgeFolder\` hem `ControlManager\`; vmxgate4.exe (CLI fazları);
ControlManager.exe (2 sürüm düzeltmesi). 8 dağıtım + 7 asılı süreç temizliği.

## 7. Ayrıca

- `YAPABILDIKLERIMIZ.md`: yetenek kataloğu (her yöntem NASIL + kanıt yeri) —
  istenen "tam liste" (pslist/TEB-PEB açıklaması, isim değiştirme, bellek
  oku/yaz, MovePlayer trap-frame hijack, MessageBox mekanizması, kernel/
  usermode görünürlüğü, PDB, sohbet izleme).
- forumyeni_tartisma1/2.txt kullanıcıya ulaştı (upload yok) — yeniden istendi.
- Sohbet izleme (a3): aktifken periyodik + pasifken chat_history.jsonl'den
  yakalama (10 kayıt okundu).

## 8. Oturum sonu: PG VURUŞU #4 + canlılık doğrulaması (güvenlik dersi)

- Kullanıcı testleri sırasında konuk YİDE reboot aldı (NT=0xFFFFF8042DAB4000;
  aynı 0x109 deseni) — PG penceresi bu kez ~25 dk idi. **Bayat VA'ya yazma
  riski gerçekleşti**: reboot'u bilmeden "on" yazdım → yeni boot'un rastgele
  kernel belleğine 4 bayt gitti (sistem şansla ayakta kaldı).
- **Koruma (ControlManager'a eklendi):** her işlem öncesi girdi canlı mı
  doğrulanır (`girdi == ((stub − dizi) << 4 | orig&0xF)`, dizi = girdi −
  index×genişlik) — bayatsa "[!] GUARD OLMUŞ — tekrar KUR" + YAZMA İPTAL.
  install da bayat state'i tanır ("kayıtlı guard ölmüş — temiz kuruluyor").
- Son durum: guard yeni boot'ta KURULU + 'chea' + ENFORCE + sayaçlar canlı
  (seen=11+); kullanıcı ControlManager'ı kendi kullanıyor (menü 1/2).
