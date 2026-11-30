# ZBX v4 — C++ PC ↔ AI Köprüsü + VMware Kontrolcüsü

> **Proje 1:** AI sandbox'ından senin PC'nize bağlanan C++ köprü — süreç listesi
> (PID dahil), pencere yönetimi, klavye/fare, ekran görüntüsü, pano, dosya
> sistemi, kabuk komutları.
> **Proje 2:** VMware Workstation 15.5 Pro kontrolcüsü — UI framework tespiti
> (Qt mi, custom Win32/C++ mi), VM listeleme/başlatma/durdurma (vmrun),
> menü/pencere otomasyonu (HMENU + MSAA + WM_COMMAND), bellek okuma/yazma/
> tarama (ReadProcessMemory) ve mini-debugger (attach + INT3).

Tamamı **C++ (tek dil)**, harici kütüphane bağımlılığı yok (MQTT 3.1.1 ve
JSON elle kodlandı; şifreleme işletim sisteminin kendi kütüphanesinden:
Windows **CNG/bcrypt**, Linux **OpenSSL**).

---

## 1. Kurulum (PC tarafı — 2 dakika)

1. Bu klasörü PC'nizde bir yere açın (örn. `C:\zbx4\`).
2. **`zbagent.exe`'yi sağ tık → "Yönetici olarak çalıştır"**
   - Yönetici yetkisi: VMware süreçlerinin belleğini okumak ve SeDebugPrivilege
     için önerilir (zorunlu değil; normal çalıştırma da olur, bellek komutları
     sınırlı olabilir).
   - Windows SmartScreen "bilinmeyen yayıncı" derse: **Daha fazla bilgi →
     Yine de çalıştır**. (exe sandbox'ta MinGW ile derlendi, imzasız.)
3. Konsolda şu satırı görmeniz gerekir:
   ```
   [agent] ZBX v4 — config: zbx_config.json (session=1d252ea8be30, broker=test.mosquitto.org:1883)
   [agent] hazir (role=pc, session=1d252ea8be30)
   ```
4. Chat'e yazın: *"agent çalışıyor"* — AI tarafı `zbx status` / `zbx ping` ile
   doğrular ve tüm komutlar kullanıma açılır.

`zbx_config.json` dosyası **aynı klasörde** kalmalıdır (anahtarları içerir).
Başlangıçta otomatik başlatma isterseniz: `zbagent.exe` için bir kısayol
oluşturup `shell:startup` klasörüne koyabilirsiniz.

## 2. Bağlantı mimarisi

```
┌─────────────┐    MQTT (test.mosquitto.org:1883)    ┌──────────────────┐
│  AI sandbox │◄────────────────────────────────────► │   Senin PC'n     │
│  zbx (C++)  │   zbx4/<session>/pc_cmd  → komut      │  zbagent.exe     │
│             │   zbx4/<session>/pc_evt  ← cevap      │  (C++ agent)     │
└─────────────┘   zbx4/<session>/presence (kalp atışı)└──────────────────┘
```

- **Şifreleme:** her mesaj gövdesi **AES-256-GCM** (nonce 12B + tag 16B) ile
  şifrelenir; anahtar `zbx_config.json`'daki 64 haneli hex.
- **İkinci sır:** zarf içinde `auth_token` doğrulaması (anahtarı bilen ama
  token'ı bilmeyen biri komut üretemez).
- **Ekran görüntüsü, dosya içerikleri, komut çıktıları** — hepsi şifreli
  kanaldan geçer. Broker açık olduğundan yalnızca **trafik metaverisi**
  (mesaj boyutu/zamanı) dışarıdan görünür; kritik veri görünmez.
- Broker değiştirmek için `zbx_config.json` içindeki `broker`/`port` alanını
  değiştirin (her iki taraftaki dosya aynı olmalı). Alternatifler:
  `broker.hivemq.com`, `broker.emqx.io` veya kendi Mosquitto sunucunuz.
  Daha güçlü gizlilik isterseniz kendi broker'ınızı TLS ile kurmanız önerilir.

## 3. Komut kartı (AI'ın kullandığı zbx arayüzü)

### Sistem (Proje 1)
| Komut | Ne yapar |
|---|---|
| `zbx ping` | canlılık + PC bilgisi (host, OS, kullanıcı, uptime) |
| `zbx ps [filtre]` | süreç listesi: PID, ad, tam yol |
| `zbx sh "komut"` | PC'de kabuk komutu, çıktı geri döner |
| `zbx call ps.start '{"exe":"notepad.exe"}'` | program başlatır (PID döner) |
| `zbx call ps.kill '{"pid":1234}'` | süreç sonlandırır |
| `zbx call win.list '{"filter":"vmware"}'` | pencere listesi (hwnd, başlık, sınıf, konum) |
| `zbx call win.focus/close/min/max/restore/move` | pencere yönetimi |
| `zbx call input.keys '{"hwnd":"0x..","keys":"{CTRL}s"}'` | tuş gönderimi (SendInput) |
| `zbx call input.type '{"hwnd":"0x..","text":"merhaba"}'` | unicode yazı yazar |
| `zbx call input.click '{"x":500,"y":300}'` | tıklama (çift/sağ tık destekli) |
| `zbx call shot '{}'` | ekran görüntüsü (PNG, base64) — `{"hwnd":"0x.."}` ile tek pencere |
| `zbx call clip.get / clip.set` | pano oku/yaz |
| `zbx call fs.ls/read/write/mkdir/rm/mv/copy` | dosya sistemi |
| `zbx listen [sn]` | köprü trafiğini canlı izler |

### VMware (Proje 2) — "şu sanal pcyi çalıştır" için
| Komut | Ne yapar |
|---|---|
| `zbx vm list` | VM envanteri (inventory.vmls + vmrun list: isim, vmx yolu, çalışıyor mu) |
| `zbx vm detect` | **UI framework tespiti**: Qt mi / MFC mi / custom Win32 C++ mı + kanıtlar (yüklü modüller, pencere sınıfları, menü tipi) |
| `zbx vm start <index\|ad>` | **sanal pcyi çalıştırır** (vmrun start, `--nogui` ile arka planda) |
| `zbx vm stop/suspend/reset/pause/unpause <index\|ad>` | güç yönetimi (`hard` ile zorla) |
| `zbx vm run <ad> snapshot "ismi"` | genel vmrun köprüsü (snapshot, guest dosya kopyalama, runProgramInGuest...) |
| `zbx vm open <ad>` | VMware arayüzünde VM sekmesini açar |
| `zbx vm info <ad>` | vmx ayarları (RAM, CPU, guestos, disk) |
| `zbx vm vmx get/set` | vmx ayar oku/değiştir (.bak yedekli) |

### VMware UI otomasyonu (UniversalMVPUIAlgorithm_QT'nin Win32 karşılığı)
| Komut | Ne yapar |
|---|---|
| `zbx vm ui tree` | vmware.exe pencere ağacı (class, metin, konum) |
| `zbx vm ui menus` | **menü ağacı + komut ID'leri** (HMENU tabanlıysa) |
| `zbx vm ui cmd <id>` | menü komutunu `WM_COMMAND` ile tetikler |
| `zbx vm ui keys "{ALT}f"` | VMware penceresine tuş gönderir |
| `zbx vm ui click <x> <y>` | VMware penceresinde tıklar |
| `zbx vm msaa [menu\|client]` | MSAA erişilebilirlik ağacı (custom UI'larda) |
| `zbx vm msaa action 0 1 2` | erişilebilirlik öğesini "tıklar" (accDoDefaultAction) |

### Bellek + Debug (vmware.exe ve vmware-vmx.exe)
| Komut | Ne yapar |
|---|---|
| `zbx vm mem modules <pid>` | modül listesi + base adresleri |
| `zbx vm mem read <pid> 0xADDR 256` | bellek oku (hex + ascii döküm) |
| `zbx vm mem write <pid> 0xADDR <hex>` | bellek yaz |
| `zbx vm mem regions <pid>` | bellek bölgeleri (boyut/koruma) |
| `zbx vm mem scan <pid> ascii "Windows 10"` | **bellek tarama** — vmware-vmx.exe'te konuk RAM'inde arama! (ascii/utf16/hex) |
| `zbx vm dbg attach <pid> [ms]` | debugger bağlanır; modül yüklemeleri, thread'ler, istisnalar, OutputDebugString günlüğü |
| `zbx vm dbg bp <pid> 0xADDR` | INT3 breakpoint (tek atış) |
| `zbx vm dbg events` | toplanan debug olayları |
| `zbx vm dbg status` | oturum durumu |

## 4. Kaynaktan derleme (isteğe bağlı)

Hazır `zbagent.exe` zaten derlidir. Kendin derlemek istersen:

**MinGW-w64 (önerilen):**
```bat
build_windows.bat
```

**MSVC (Visual Studio 2019/2022 x64 Native Tools):**
```bat
cl /std:c++17 /EHsc /O2 /Fe:zbagent.exe ^
   agent\agent_main.cpp agent\caps_fs.cpp agent\caps_sys.cpp ^
   agent\vmware_ctl.cpp agent\vmware_ui.cpp agent\vmware_mem.cpp ^
   common\zb_crypto.cpp common\zb_net.cpp common\zb_proto.cpp ^
   /I. ws2_32.lib bcrypt.lib user32.lib gdi32.lib gdiplus.lib psapi.lib ^
   shell32.lib ole32.lib oleaut32.lib oleacc.lib advapi32.lib uuid.lib
```
(CMakeLists.txt de vardır: `cmake -B build && cmake --build build --config Release`)

**Linux (test agent + istemci):** `bash build_linux.sh`

## 5. Dosya haritası

| Dosya | Açıklama |
|---|---|
| `zbagent.exe` | PC agent (Windows x64, statik) — Proje 1 + 2 |
| `zbx.exe` | Windows CLI istemci (PC üzerinden de komut verilebilir) |
| `zbx_config.json` | oturum anahtarı + AES anahtarı + broker — **gizli tut** |
| `src/common/` | ortak çekirdek: JSON, AES-256-GCM (CNG/OpenSSL), MQTT 3.1.1, protokol |
| `src/agent/` | yetenek modülleri: caps_sys (Proje 1), caps_fs, vmware_ctl/ui/mem (Proje 2) |
| `src/client/` | zbx CLI |
| `AI_OKUBENI.md` | yeni chat oturumlarına AI tarafı devir talimatı |

## 6. Güvenlik ve dikkat edilcekler

- `zbx_config.json` = şifreli kanalın anahtarı. Kimseyle paylaşma; sızarsa
  `zbx keygen` ile yenileyip her iki tarafa koy (eski anahtar geçersiz olur).
- Bu araç PC'nizde **tam yetkili** çalışır (süreç, dosya, girdi, ekran).
  Amacı senin kendi makinelerini AI'a yönettirmek; başka makinede çalıştırma.
- Genel MQTT broker'ı kullanılır; IP'n broker'a görünür (trafiğin içeriği şifreli).
- `vm.dbg.attach` hedef süreci kısa süreli duraklatabilir; üretim VM'i üzerinde
  dikkatli kullan.

## 7. Sorun giderme

| Belirti | Çözüm |
|---|---|
| `CONNACK yok` sonra tekrar bağlanıyor | normal — broker/ağ gecikmesi, otomatik tekrar dener |
| `zbx status` → `online:false` | agent kapalı; `zbagent.exe`'yi çalıştır |
| `vm.list` boş | VMware Workstation hiç açılmamış olabilir; önce `zbx vm exec` |
| bellek komutları "erisim reddedildi" | agent'ı **yönetici olarak** çalıştır |
| `vm.ui.menus` "custom" döner | VMware menüsü HMENU değil → `vm msaa menu` veya `vm ui keys` kullan |
