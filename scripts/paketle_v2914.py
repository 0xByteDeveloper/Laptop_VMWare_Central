#!/usr/bin/env python3
# paketle_v27.py — v2.9.14: vmrun güç fiili öncesi .vmem bırakma + sürüm bannerı
import os, shutil, zipfile

REPO = "/home/z/my-project/work/laptop_vmware_central/ControlManager"
SRC_KURULUM = "/home/z/my-project/work/v26pkg/KURULUM.md"
OUT = "/home/z/my-project/work/v2914pkg"
ZIP = "/home/z/my-project/download/ControlManager_v2.9.14_paket.zip"

os.makedirs(OUT, exist_ok=True)
kur = open(SRC_KURULUM, encoding="utf-8").read()
kur = kur.replace("# ControlManager Paketi — Kurulum ve Kullanım (v2.6, 02.12)",
                 "# ControlManager Paketi — Kurulum ve Kullanım (v2.9.14, 02.12)")

kur += """

## v2.9.14 (02.12 akşam) — SSN KÖKÜ ÇÖZÜLDÜ: 18363 stub'unda KVAS testi
**Kök (v2.9.6):** 18363 (1909) ntdll stub yerleşimi:
`4C 8B D1 | B8 <SSN> | F6 04 25 08 03 FE 7F 01 | 75 03 | 0F 05 | C3 | CD 2E | C3`
SSN ile syscall arasındaki `F6 04 25 08 03 FE 7F 01 75 03` KVAS testi (0x7FFE0308)
1903+ ile eklendi. Eski desen `0F 05`'i SSN'den hemen sonra (+8) arıyordu —
1903-öncesi format — 18363'te imkânsız 0 eşleşme (her süreçte, sayfa durumundan
bağımsız). Düzeltme: `0F 05 C3` +8..+20 penceresinde aranır.
**Saha kanıtı:** SSN haritası 463 stub doluyor (Test_64 + csrss + dwm dtb'leriyle).
**v2.9.7-10 tanı aynaları:** [hj5] KTRAP tarama/aday/SECIM satırları + uyandı-denetimi,
tier-3 gevşetilmiş frame, stack cave NX düzeltmesi (awClearNx), AOB sayfa-sayıfa.
**Saha:** dwm'de 13 doğrulanmış frame; hijack tur-1 koştu. Test_64'ün tek frame'i
rip-2=CC CC (int3 istisnası — süreç çökmüş/askıda: YENİDEN BAŞLATILMALI).
**Test tarifi:** UI'yi kapat-aç (motor temiz yakalasın) → konukta Test_64'ü kapat-yeniden aç →
x2'den seç → x6 → Yol 2 → KUR. Beklenen: 463 stub + isimli park + VirtualAlloc≠0 +
'x6 YOL 2 KURULDU' + canlı akış. UI restart sonrası okumalar düşerse (flaky motor
yakalaması) UI'yi bir kez daha kapat-aç.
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
