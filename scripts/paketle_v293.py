#!/usr/bin/env python3
# paketle_v27.py — v2.9.3: vmrun güç fiili öncesi .vmem bırakma + sürüm bannerı
import os, shutil, zipfile

REPO = "/home/z/my-project/work/laptop_vmware_central/ControlManager"
SRC_KURULUM = "/home/z/my-project/work/v26pkg/KURULUM.md"
OUT = "/home/z/my-project/work/v29pkg"
ZIP = "/home/z/my-project/download/ControlManager_v2.9.3_paket.zip"

os.makedirs(OUT, exist_ok=True)
kur = open(SRC_KURULUM, encoding="utf-8").read()
kur = kur.replace("# ControlManager Paketi — Kurulum ve Kullanım (v2.6, 02.12)",
                 "# ControlManager Paketi — Kurulum ve Kullanım (v2.9.3, 02.12)")

kur += """

## v2.9.3 (02.12) — x6 "0 stub" GERÇEK KÖKÜ: motor P=0 (geçiş/prototip) PTE'yi reddediyor
**Adli kanıt (17:31, uzak zbx4 köprüsüyle nokta testleri):** aynı dtb ile
`0x7FFE0000` (KUSER_SHARED_DATA) OK, ntdll BASE sayfası **MZ OK**, ama **bitişik**
`.text` sayfası (base+0x1000) FAIL. Motorun `vgVirt2Phys` sayfa yürüyüşü yalnız
Present=1 donanım PTE'lerini çözümlüyor; atıl konukta ntdll `.text` sayfaları
çalışma kümesinden atılmış → **GEÇİŞ PTE'si** (bit11=1, P=0, çerçeve RAM'de) →
motor "sayfa yok" diyor. (KTRAP taraması FİZİKSEL okuduğu için çalışıyordu.)
v2.8'in "17→143 okuma hatası" artışı de bu yüzden: 64KB parçalar sayfa sayfa
okununca geçiş sayfaları tek tek düşüyor.
**Düzeltme — kendi 4-düzey sayfa yürüyüşümüz (`awVa2Gpa`):**
- P=1 normal; 1GB/2MB büyük sayfa (PS biti);
- **geçiş** (P=0, T=1, proto=0): çerçeve doğrudan PTE'de → oku/yaz;
- **prototip** (P=0, bit10=1, paylaşılan image sayfaları): proto PTE'nin VA'sı
  PTE'de; `vgGetSystemDtb()` ile sistem dtb'nde çöz + proto PTE'yi oku.
- `rdV`/`wrV` artık **motor-önce, yedek-sonra**: motor reddederse kendi
  yürüyüşümüzle sayfa sayfa `rdP`/`wrP` (VM askıdayken yazmak güvenli —
  çerçeve RAM'de, misafir PTE aynı çerçeveyi göstermeye devam eder).
- Tani günlüğü: SSN taraması sonunda "yedek yürüyüş N rdV'de devrede | ilk
  PTE=0x... (P/T/proto bitleri)" — hâlâ düşen sayfa varsa PTE görünür.
Beklenti: ~440 SSN stub + export isimleri + tier-0 seçim + VirtualAlloc sayfası.
"""

open(os.path.join(OUT, "KURULUM.md"), "w", encoding="utf-8").write(kur)
shutil.copy(os.path.join(REPO, "bin", "ControlManagerUI.exe"), os.path.join(OUT, "ControlManagerUI.exe"))
shutil.copy(os.path.join(OUT, "..", "v25pkg", "ControlManager.exe"), os.path.join(OUT, "ControlManager.exe"))
shutil.copy(os.path.join(OUT, "..", "v25pkg", "vmxgate3.dll"), os.path.join(OUT, "vmxgate3.dll"))
shutil.copy(os.path.join(REPO, "ui.html"), os.path.join(OUT, "ui.html"))
if os.path.exists(ZIP):
    os.remove(ZIP)
with zipfile.ZipFile(ZIP, "w", zipfile.ZIP_DEFLATED) as z:
    for f in ("ControlManagerUI.exe", "ControlManager.exe", "vmxgate3.dll", "ui.html", "KURULUM.md"):
        z.write(os.path.join(OUT, f), f)
print("OK:", ZIP, os.path.getsize(ZIP), "bayt")
