#!/usr/bin/env python3
# paketle_v27.py — v2.8: vmrun güç fiili öncesi .vmem bırakma + sürüm bannerı
import os, shutil, zipfile

REPO = "/home/z/my-project/work/laptop_vmware_central/ControlManager"
SRC_KURULUM = "/home/z/my-project/work/v26pkg/KURULUM.md"
OUT = "/home/z/my-project/work/v28pkg"
ZIP = "/home/z/my-project/download/ControlManager_v2.8_paket.zip"

os.makedirs(OUT, exist_ok=True)
kur = open(SRC_KURULUM, encoding="utf-8").read()
kur = kur.replace("# ControlManager Paketi — Kurulum ve Kullanım (v2.6, 02.12)",
                 "# ControlManager Paketi — Kurulum ve Kullanım (v2.8, 02.12)")

kur += """

## v2.8 (02.12) — x6 "0 stub / VirtualAlloc=0x0" KÖK DÜZELTMESİ (vgReadVirt okuma sınırı)
**Belirti (16:52 saha oturumu):** Yol 2 KUR uçtan uca çöküşsüz koştu ama
`ntdll: 0 desen eslesmesi, 0 benzersiz stub, 17 okuma hatası` → SSN haritası 0 →
`VirtualAlloc = 0x0` → "sayfa yok (0 dondu)" → geri çekildi.
**Kanıt zinciri:** aynı oturumda ≤4KB sanal okumalar (PE başlığı, bölüm tablosu,
magara slack, 4'lik export taraması) hep ÇALIŞTI; 1MB FİZİKSEL okumalar
(KTRAP_FRAME taraması) ÇALIŞTI; yalnız >4KB TE ÇAĞRI sanal okumalar
(64KB SSN parçaları 17/17, export dizileri ~10KB) DÜŞTÜ → motor vgReadVirt
tek çağrıda büyük blok okumuyor.
**Zincir:** export dizileri okunamayınca `cuResolveNtName` isim çözemedi →
tier-0 (kendinden uyanan syscall parkı) frame seçimi düştü → uyanmayan thread'in
trap frame'ine yama → VirtualAlloc hiç yürümedi → sonuç yuvası 0 kaldı.
**Düzeltme:** `rdVPages()` — büyük blokları TEK SAYFAYI AŞMAYAN parçalara bölerek
okur (sayfa sınırı + ≤4096 ikisi de garanti), hatalı parçayı sıfır doldurur.
Kullanım noktaları: (1) SSN taraması (64KB parça içi sayfa-sayfa), (2) export
tabloları (cuResolveNtName), (3) magara pass-3 (256KB tek okuma → sayfa-sayfa,
hatada bölüm atlanır — sıfır dolgusu yanlış mağara üretmesin).
Beklenti: ~440 SSN stub + isim çözümlemesi geri gelir → tier-0 park seçimi
düzilir → VirtualAlloc gerçek sayfa döner.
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
