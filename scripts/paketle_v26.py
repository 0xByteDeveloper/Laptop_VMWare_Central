#!/usr/bin/env python3
# paketle_v26.py — v2.6 paketi: KURULUM.md'ye v2.6 saha-çöküşü değişiklik günlüğü + zip
import os, shutil, zipfile

REPO = "/home/z/my-project/work/laptop_vmware_central/ControlManager"
SRC_KURULUM = "/home/z/my-project/work/v25pkg/KURULUM.md"
OUT = "/home/z/my-project/work/v26pkg"
ZIP = "/home/z/my-project/download/ControlManager_v2.6_paket.zip"

os.makedirs(OUT, exist_ok=True)
kur = open(SRC_KURULUM, encoding="utf-8").read()
kur = kur.replace("# ControlManager Paketi — Kurulum ve Kullanım (v2.5, 02.12)",
                 "# ControlManager Paketi — Kurulum ve Kullanım (v2.6, 02.12)")

kur += """

## v2.6 (02.12) — SAHA ÇÖKÜŞÜ KÖK DÜZELTMESİ (adli: vmx 0xc0000005 + Internal checkpoint error)
**Belirti (12:51–12:55 saha oturumu):** Yol 2 op'u başladı → sonuç yok → kullanıcı
**MISC "Op Kurtarma"** düğmesine bastı (12:53:25) → ETW op'u **paralel** başladı (12:53:29) →
ikisi birden `vmrun suspend` + motor yazmaları yaptı → `.vmem` **sharing violation (gle=32)** →
"**Internal checkpoint error**" → yarışan motor bozuk `.vmem`'e yazdı →
**vmware-vmx.exe 0xc0000005 çöktü** (12:54:49, `vmware-0.log` backtrace). Kanıt zinciri
`ControlManagerUI.log`'da: 12:53:25 KURTARMA → 12:53:29 ikinci OP BASLADI → 12:53:32 gle=32 →
12:54:49 vmx panik.
**Kök nedenler + düzeltmeler:**
1. **Çift op yarışı** (KURTARMA canlı op'u ikiye böler): op thread'i artık TAKİP ediliyor —
   4 dakikadan **genç canlı op'ta KURTARMA REDDEDİLİR** (hata mesajı nedeni açıklar; gerçek
   asılmalarda 4 dk sonra yine açılır).
2. **İki örnek yarışı**: ikinci ControlManagerUI örneği **açılamaz** (tekil mutex + açık uyarı).
3. **Suspend başarısızken devam**: `vmrun suspend` başarısızsa (checkpoint hatası) op **anında
   durur** — çalışan VM'e .vmem dosya modundan yazmak vmx'i öldürür; artık bu yol kapalı
   (genel op zarfı + x6 askı/devam yardımcıları).
4. **Motor (vmxgate3.dll) yarışı**: rdV/wrV/rdP/wrP/v2pOK + vgScanProcs/vgInitKernel/
   vgScanThreads/vgEnumRegions/vgDumpHandles2/vgGuard* + mod geçişi (vgInit/vgShutdown)
   artık **motor kilidi** altında (CRITICAL_SECTION, aynı thread içinde serbest).
5. **SSN haritası 0 stub** (12:53:02 saha): stub'lar 16 bayt hizalı olmak ZORUNDA değil —
   hatalı hizalama varsayımı kaldırıldı; desen (`4C 8B D1 B8 <ssn> 0F 05 C3`) yeterli;
   tanı günlükleri eklendi (.text aralığı, ham eşleşme, okuma hatası sayısı).
6. **Op geri bildirimi**: uzun bekleme pencerelerinde 4 sn'de bir LOG satırı
   ("konuk çalışıyor... X/Y ms — KURTARMA'ya basmayın") — "astı mı?" kuşkusu kaldırıldı.
**Saha test akışı (yeniden):** VM'i başlat → x2 süreç çek → (VMware UI kapat) → x6 Yöntem seç
→ KUR/BAŞLAT → **LOG'da "=== OP BITTI" bitene kadar 2-4 dk bekle (KURTARMA'YA BASMA)** →
olaylar x6 tablosuna akmaya başlar. Yol 2 için Test_64.exe seçiliyken konukta işlem yap
(oyun tuşuna bas); Yol 3 için admin taşıyıcı süreç (ör. Test_64.exe admin olarak).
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
