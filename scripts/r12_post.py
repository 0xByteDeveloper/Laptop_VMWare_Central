#!/usr/bin/env python3
# r12_post.py — WPS uyumluluk son işlemesi: footer PAGE alanına \* arabic ekle,
# boş <w:pgNumType/> öğelerini kaldır (docx-js boş basar, WPS karıştırır).
import re, shutil, sys, zipfile, os

path = sys.argv[1] if len(sys.argv) > 1 else "/home/z/my-project/download/Rapor12_Surucusuz_Canli_API_Izleme.docx"
tmp = path + ".tmp"
zin = zipfile.ZipFile(path, "r")
zout = zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED)
patched_f, patched_d = 0, 0
for item in zin.namelist():
    data = zin.read(item)
    if re.match(r"word/footer\d*\.xml", item):
        txt = data.decode("utf-8")
        new = re.sub(r"(<w:instrText[^>]*>)\s*PAGE\s*(</w:instrText>)",
                     r"\1 PAGE \\* arabic \\* MERGEFORMAT \2", txt)
        if new != txt:
            patched_f += 1
        data = new.encode("utf-8")
    elif item == "word/document.xml":
        txt = data.decode("utf-8")
        new = txt.replace("<w:pgNumType/>", "")
        # --- TOC ilk-giris ikilemesi: docx-js alan paragrafindaki (begin+instr+
        # separate ile ayni paragraftaki) hyperlink girisi, yerlesim betiginin
        # gercek girisiyle (sayfa numarali) ikileniyor → alani tasiyan
        # paragraftaki hyperlink'i kaldir (giris listesi sonraki paragraftan
        # temiz baslar).
        j = new.find("TOC \\h \\o")
        if j > 0:
            k = new.find('fldCharType="separate"', j)
            h1 = new.find("<w:hyperlink", k)
            h2 = new.find("</w:hyperlink>", h1)
            if 0 < k < h1 < h2 and (h2 - h1) < 3000:
                new = new[:h1] + new[h2 + len("</w:hyperlink>"):]
                print("TOC ilk-giris ikilemesi kaldirildi")
        # --- TOC giris araligi: 26 giris x (before120+after60) tek sayfaya
        # sigmiyor → sikistir (yalniz yerlesim betiginin girdigi ozel dizilim).
        n_sp = new.count('<w:spacing w:before="120" w:after="60"/>')
        new = new.replace('<w:spacing w:before="120" w:after="60"/>',
                          '<w:spacing w:before="40" w:after="20"/>')
        if n_sp:
            print(f"TOC giris araligi sikistirildi: {n_sp} giris")
        if new != txt:
            patched_d += 1
        data = new.encode("utf-8")
    zout.writestr(item, data)
zin.close(); zout.close()
shutil.move(tmp, path)
print(f"OK: {patched_f} footer yamalandi, {patched_d} document.xml temizlendi -> {os.path.basename(path)}")
