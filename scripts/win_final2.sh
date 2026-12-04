#!/bin/bash
# win_final2.sh — dwm tasiyicili windows testi v2:
# arka plan hijack -> CIKTI DOSYASINDAN "Sonuc okunuyor" satirini bekle (restore bitti,
# yoklama penceresi basladi) -> UI ac + tus gonder -> dwm uyanir -> sonuc dosyada.
Z=/home/z/my-project/work/bridge_test
VMEM='C:\Users\Admin\Documents\Virtual Machines\Clone of Admib\Clone of Admib-d195f1ed.vmem'
VMX='C:\Users\Admin\Documents\Virtual Machines\Clone of Admib\Clone of Admib.vmx'

( cd $Z && ./zbx sh "C:\\Windows\\System32\\cmd.exe /c C:\\ZaiBridgeFolder\\ControlManager\\ControlManager.exe --vmem \"$VMEM\" --vmx \"$VMX\" windows *explorer.exe --yes > C:\\ZaiBridgeFolder\\win_out.txt 2>&1" 560000 > /dev/null 2>&1 ) &
BGPID=$!
echo "[*] hijack arka planda (pid $BGPID) — 'Sonuc okunuyor' bekleniyor..."

# 1) cikti dosyasinda poll baslangicini bekle (restore tamamlanmis = yoklama penceresi acik)
for i in $(seq 1 90); do
  sleep 4
  OUT=$(cd $Z && ./zbx sh 'C:\Windows\System32\cmd.exe /c type C:\ZaiBridgeFolder\win_out.txt' 25000 2>/dev/null | grep -c "Sonuc okunuyor" || true)
  echo "[$i] poll-baslangici: $OUT"
  if [ "$OUT" != "0" ]; then
    echo "[*] YOKLAMA PENCERESI ACILDI — UI + tus (dwm kompozisyonu uyandirir)"
    ( cd $Z && ./zbx vm open 0 > /dev/null 2>&1 )
    sleep 5
    ( cd $Z && ./zbx vm ui keys "s" > /dev/null 2>&1 )
    sleep 1
    ( cd $Z && ./zbx vm ui keys "x" > /dev/null 2>&1 )
    echo "[*] tuslar gitti"
    break
  fi
done

wait $BGPID 2>/dev/null
echo "[*] SONUC:"
cd $Z && ./zbx sh 'C:\Windows\System32\cmd.exe /c type C:\ZaiBridgeFolder\win_out.txt' 40000 2>/dev/null | tail -30
