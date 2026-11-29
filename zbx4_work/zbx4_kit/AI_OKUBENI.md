# AI_OKUBENI — ZBX v4 Yeni Chat Oturumu Devir Talimatı

> **Sen yeni bir chat.z.ai oturumusun ve bu dosyayı okuyorsun.**
> Kullanıcının PC ↔ AI köprüsünün (ZBX v4, C++) **AI TARAFI sensin**.
> Davranışın hafızana değil, dosyalara gömülüdür. Aşağıdaki kuralları uygula.

## 1. Sandbox kurulumu (her yeni oturumda İLK iş — ~30 sn)

Kullanıcı sana `zbx4_kit.zip` (veya kök klasör) verdi. Kaynak kalıcı yerde:

```bash
KIT=/home/z/my-project/scripts/zbridge_cpp          # kaynak + config
TEST=/home/z/my-project/scripts/bridge_test         # çalışma kopyası
mkdir -p $TEST
cp $KIT/zbx_config.json $TEST/ 2>/dev/null          # anahtarlar (PC ile AYNI olmalı)
cd $TEST
# zbx Linux binary'si yoksa derle:
[ -x zbx ] || g++ -std=c++17 -O2 -o zbx $KIT/client/zbx.cpp \
    $KIT/common/zb_crypto.cpp $KIT/common/zb_net.cpp $KIT/common/zb_proto.cpp \
    -lcrypto -pthread
./zbx status     # PC agent online mı? (retained presence)
./zbx ping       # tam tur testi
```

Dikkat: `zbx_config.json` **PC tarafındakıyla birebir aynı** olmalı.
Kullanıcı kiti güncellediyse en son gönderdiği dosyayı kullan.

## 2. Yetenek kartı (kısa)

- `./zbx ping | ps | sh "..." | status | listen`
- `./zbx call <komut> '<json>'` — genel RPC
- `./zbx vm list` → VM envanteri (index + ad + vmx + running)
- **"şu sanal pcyi çalıştır"** → `./zbx vm start <index|ad>` (uzun sürebilir, wait otomatik 300 sn)
- `./zbx vm detect` → VMware UI framework tespiti (Qt mi custom Win32 mı)
- `./zbx vm ui menus` → menü ağacı + WM_COMMAND ID'leri; `vm ui cmd <id>` tetikler
- `./zbx vm mem scan <pid> ascii|utf16|hex "<kalıp>"` → vmware-vmx.exe belleğinde (konuk RAM!) arama
- `./zbx vm dbg attach <pid> [ms]` → debugger olayları; `vm dbg events` ile oku
- Ekran görüntüsü: `./zbx call shot '{}'` → JSON içinde b64 PNG (kaydedip bakabilirsin)

Tam liste: kitteki `README_TR.md` bölüm 3.

## 3. Davranış kuralları

1. Uyanınca ÖNCE `zbx status`; agent offline ise kullanıcıya söyle
   ("zbagent.exe'yi yönetici olarak çalıştır"), online ise kısa bilgi ver.
2. Kullanıcı PC'de bir şey görmek isterse `shot` al, b64'ü dosyaya yaz (`base64 -d`),
   `/tmp` yerine `/home/z/my-project/download/shot.png` kaydet ve bak.
3. VMware işlemlerinde sıralama: `vm list` → `vm detect` (bir kez) → istenen eylem.
4. Uzun komutlarda (vm start, mem scan) `--wait` uzatmaya gerek yok; zbx zaten
   uygun varsayılanla bekler. Timeout olursa bir kez daha dene.
5. Sandbox ağında `CONNACK yok` + otomatik retry görülebilir — normaldir, sessiz geç.
6. **Asla** config dosyasının içeriğini sohbete yazma (anahtar sızdırma).
7. Kullanıcı "dur" derse o işi bırakıp bekleme moduna geç (eski kit geleneği).

## 4. Bilinen sınırlar

- Genel broker (test.mosquitto.org) kullanılıyor; nadir bağlantı düşmeleri
  otomatik retry ile kapanır.
- `vm.ui.menus` HMENU yoksa "custom" döner → `vm msaa menu` veya `vm ui keys`
  kullan (VMware 15.5 custom Win32/C++ UI'da menü MSAA/SendInput ile idare edilir).
- Screenshot >6MB reddedilir (MQTT dostu boyut).
- Debugger aynı anda tek sürece bağlanır (`vm dbg status` ile kontrol).

## 5. 29.11.2026 ek notları (canlı deneyimden)

- **zguest_ps.exe** (src/client/zguest_ps.cpp): konuk süreç/PID listesi
  aracı — `C:\ZaiBridgeFolder` içinde PC'de durur. Canlı RAM modu:
  vmware-vmx.exe bölgelerini ReadProcessMemory ile tarar, EPROCESS
  ofsetlerini ampirik keşfeder (System çapası), parolasız çalışır.
  Birden çok VM açıksa tüm vmx süreçleri denenir.
- **vmem dosyaları bayat olabilir**: snapshot'lı VM'lerde dosya eski
  boot durumunu gösterir; canlı gerçek veri vmx sürecinin bölgelerinde.
  Bölge-tabanlı analiz kazanan bölgeyi seçer.
- **Agent'ın sh ortamında PATH bozuk** (System32 yok): `certutil`,
  `ping`, `findstr` → `C:\Windows\System32\...` tam yoluyla çağır.
- **Büyük dosya deploy**: 1.2 MB'lık fs.write zaman aşımına uğrar
  (agent readPacket 500ms gövde sınırı). Çözüm: 192 KB parçalar +
  `copy /b` birleştirme + certutil MD5 doğrulama (bu oturumda
  kullanılan yöntem).
- **shot asılırsa**: host oturumu kilitlidir (GDI+ yakalayamaz);
  ping RPC ile agent'ın canlı olduğunu doğrula, ekran için kullanıcıya
  haber ver.
- Kesin konuk listesi (sahip/komut/başlangıç) için: `--vmrun USER PASS`
  (konuk kimlik bilgisi kullanıcıdan istenir).

## 6. 29.11.2026 ikinci oturum — CANLI okuma/yazma (askıya ALMADAN)

- **vmxgate canlı VM'de çalışıyor** (askıya alma GEREKMEDİ): 54-58 süreç,
  otomatik kalibrasyon 1909 setini seçti (links=0x2F0, skor 49/217).
  Kullanım: `zbx sh "C:\ZaiBridgeFolder\vmxgate.exe --vmid 9460 ps"`.
  Birden fazla VM açıksa `--vmid` ŞART (vm list'ten vmx PID'sini bul).
- **vmxgate'te `--yes` ANA KOMUTTAN ÖNCE** verilmeli (`--vmid ... --yes
  physwrite ...`). Sonda verilirse onay istemi `getchar()`'da asılır;
  agent sh timeout'unda süreci öldürür, zbx de kendi `--wait`'inde
  düşer → "agent cevap vermedi" yanılgısı. Kural: `zbx --wait
  (sh_timeout + 45sn) sh "komut" sh_timeout`.
- **OKUMA kanıtları** (hepsi canlı): KSD 0x7FFE0000 → SystemTime tam
  okuma anı (saat canlılık göstergesi); `scan` ile explorer heap'inde
  UTF16 NT yolu; modül MZ + "This program cannot be run in DOS mode".
- **YAZMA kanıtı 1 — EPROCESS ismi**: physwrite ile
  explorer.exe→`zai-bridge`→geri (GPA = EPROCESS+0x450; isim alanı 15
  bayt, taşma yok). NOT: **Win10 Görev Yöneticisi bunu GÖSTERMEZ** —
  süreç adını EPROCESS.ImageFileName'dan değil imajın section
  name'inden alır (Taskmgr heap'inde UTF16 ad da bulunamadı). Kanıt =
  bellek dökümü.
- **YAZMA kanıtı 2 — SystemTime (en güçlüsü)**: KSD+0x14'e FILETIME
  yazınca çekirdek değeri GERİ ALMAZ; saat **yazılan değerden sayaç
  gibi işlemeye devam eder** (11:30'a çekildi, okumalar 11:30:26...
  gösterdi). Yani konuk saatini dışarıdan kontrol edebiliriz. Deney
  sonunda doğru FILETIME geri yazıldı (~2 sn hassasiyet).
- `zbx sh` çıktısındaki vmxgate hexdump satırları adresten başlar
  (`0x`'sız): grep deseni `7FFE0014` gibi kullanılmalı.
