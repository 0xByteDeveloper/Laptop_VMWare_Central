#!/usr/bin/env python3
# paketle_v27.py — v2.7: vmrun güç fiili öncesi .vmem bırakma + sürüm bannerı
import os, shutil, zipfile

REPO = "/home/z/my-project/work/laptop_vmware_central/ControlManager"
SRC_KURULUM = "/home/z/my-project/work/v26pkg/KURULUM.md"
OUT = "/home/z/my-project/work/v27pkg"
ZIP = "/home/z/my-project/download/ControlManager_v2.7_paket.zip"

os.makedirs(OUT, exist_ok=True)
kur = open(SRC_KURULUM, encoding="utf-8").read()
kur = kur.replace("# ControlManager Paketi — Kurulum ve Kullanım (v2.6, 02.12)",
                 "# ControlManager Paketi — Kurulum ve Kullanım (v2.7, 02.12)")

kur += """

## v2.7 (02.12) — "SÜREÇ BİLE ÇEKMİYOR" KÖK DÜZELTMESİ (vmem tutamacı)
**Belirti (14:16–14:17 saha oturumu):** v2.6 kuruldu → `baglanti: YOK` → `.vmem destekli
konuk RAM bolgesi BULUNAMADI` → tüm süreç taramaları `vgInit cagrilmamis` ile öldü.
**Adli kanıt zinciri (uzak zbx4 köprüsüyle toplanmıştır):**
1. Dünkü vmx çöküşü (12:54:49) yetim .vmem'ler bıraktı (`Clone of Admib-d195f1ed.vmem`,
   `564d3ff8-...vmem` = uuid.bios adlı — her açılışta VMware'in istediği ad).
2. ControlManagerUI VM durunca otomatik DOSYA moduna geçti (14:17:21) → **GUID .vmem'i RW
   eşleme ile açık tuttu**.
3. 4 sn sonra VM açıldı (14:17:25) → vmware-0.log: **`[msg.mainMemWin32.createFileNamed]
   Could not create paging file (564d3ff8-...vmem) for 2048 MB: The process cannot access
   the file because it is being used by another process`** → VMware **'UNNAMED' anonim
   belleğe düştü** → motor .vmem bölgesi bulamıyor → hiçbir şey çalışmıyor.
4. Çöküşten SONRAKİ HER yeniden başlatma da aynı tuzağa düştü (yetim dosya + tutucu).
**Düzeltmeler:**
1. **`uiEngineDetach()`**: `vmrunExec` bir GÜÇ fiili (suspend/start/stop/reset/pause)
   içerdiğinde motor DOSYA modundaysa .vmem tutamacını **önce bırakır** (vgShutdown +
   kilit altında). Böylece VMware paging file'ı ve checkpoint yazımı asla paylaşım
   ihlaline düşmez (bu aynı zamanda dünkü "Internal checkpoint error" sınıfını da kapatır).
   Op akışları etkilenmez: her askı sonrası `uiReinitMode(true)` zaten yeniden bağlanır.
2. Sürüm bannerı düzeltildi ("v2.4 basladi" → v2.7; v2.2'den beri güncellenmemişti).
**Uzak onarım (zbx4 köprüsünden yapıldı — tekrar gerekirse elle de yapılır):**
1. ControlManagerUI'yi kapat (tutamaçlar bırakılır) → 2. **yetim** .vmem'leri sil
   (`<vmname>-*.vmem` ve `<uuid>.vmem`; **`<vmname>-Snapshot1.vmem` DOKUNMA** — anlık
   görüntü belleği!) → 3. VM'i durdur → 4. VM'i başlat → yeni .vmem oluşur →
   5. UI'yi başlat → `baglanti: canli (vmware-vmx)`.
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
