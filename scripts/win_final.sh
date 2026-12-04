#!/bin/bash
# win_final.sh — dwm tasiyicili windows testi: hijack arka planda, vmx gorunince UI+tuş
# (30sn yoklama penceresi icinde dwm'i uyandir → sonuc dosyaya yazilir)
Z=/home/z/my-project/work/bridge_test/zbx
C=/home/z/my-project/work/bridge_test
VMEM='C:\Users\Admin\Documents\Virtual Machines\Clone of Admib\Clone of Admib-d195f1ed.vmem'
VMX='C:\Users\Admin\Documents\Virtual Machines\Clone of Admib\Clone of Admib.vmx'

# 1) arka planda windows testi (cikti dosyaya)
( cd $C && ./zbx sh "C:\\Windows\\System32\\cmd.exe /c C:\\ZaiBridgeFolder\\ControlManager\\ControlManager.exe --vmem \"$VMEM\" --vmx \"$VMX\" windows *dwm.exe --yes > C:\\ZaiBridgeFolder\\win_out.txt 2>&1" 560000 > /dev/null 2>&1 ) &
BGPID=$!
echo "[*] arka plan testi basladi (pid $BGPID) — vmx bekleniyor..."

# 2) vmx gorununce UI ac + tus gonder (dwm uyanir)
for i in $(seq 1 60); do
  sleep 4
  OUT=$(cd $C && ./zbx sh 'C:\Windows\System32\tasklist.exe /fi "imagename eq vmware-vmx.exe" /fo csv /nh' 25000 2>/dev/null | grep -c vmware-vmx || true)
  echo "[$i] vmx: $OUT"
  if [ "$OUT" != "0" ]; then
    echo "[*] VM devam etti — UI aciliyor + tus"
    ( cd $C && ./zbx vm open 0 > /dev/null 2>&1 )
    sleep 4
    ( cd $C && ./zbx vm ui keys "s" > /dev/null 2>&1 )
    ( cd $C && ./zbx vm ui keys "x" > /dev/null 2>&1 )
    echo "[*] tuslar gonderildi — poll penceresinde uyanma bekleniyor"
    break
  fi
done

# 3) arka plan isini bekle
wait $BGPID 2>/dev/null
echo "[*] tamam — sonuc:"
cd $C && ./zbx sh 'C:\Windows\System32\cmd.exe /c type C:\ZaiBridgeFolder\win_out.txt' 40000 2>/dev/null | tail -50
