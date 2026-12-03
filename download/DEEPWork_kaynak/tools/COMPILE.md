# DEEPWork/tools — Derleme Notları

Bu klasördeki dosyaların iki türü var:

## 1. Bağımsız derlenebilir: `vmem_map_ref.cpp`

Host (Windows 10, **ADMIN**) tarafında çalışan, LeechCore
`device_vmware.c` mantığıyla vmware-vmx içindeki `.vmem` bölgesini
**dosya adından kesin** bulan referans araç (bölge taraması değil):

```bash
# depodaki mevcut root'suz mingw çapraz derleyiciyle (scripts/setup_mingw64.sh):
M=~/mingw64  # veya scripts/mingw-setup/mingw64
$M/usr/bin/x86_64-w64-mingw32-g++-posix \
   -B$M/usr/lib/gcc/x86_64-w64-mingw32/14-posix/ \
   -std=c++17 -O2 -Wall -o vmem_map_ref.exe \
   DEEPWork/tools/vmem_map_ref.cpp -static -lpsapi
```

Kullanım:

```
vmem_map_ref.exe                      # vmx süreçleri + .vmem bölgesi
vmem_map_ref.exe <vmxPID> hexdump <GPAhex> <uzunluk>
vmem_map_ref.exe <vmxPID> write   <GPAhex> <hexbaytlar>   # konuğa fiziksel yazar
```

Notlar:
- `GetMappedFileNameW` için `-lpsapi` zorunlu.
- VM **TPM/SecureBoot**'luysa `.vmem` eşlemesi bulunamaz → bkz.
  [heeeyaaaa/vmem-decrypt](https://github.com/heeeyaaaa/vmem-decrypt)
  (DEEPWork 04 §1).
- 3–4 GB konuk bellek deliği (`0xC0000000–0x100000000`) haritada
  ayrıca işlenir; deliğe isabet eden GPA okumaları başarısız döner —
  bu davranış bilinçlidir (LeechCore ile aynı).

## 2. Kitaplık/reference: `apc_queue_stub.cpp` + `guest_offsets_1909.hpp`

Bunlar **tek başına derlenmez** (apc_queue_stub.cpp bir `main` test
iskeleti içerir ama asıl amacı DEEPWork 05'teki "Yol A" hattının kod
kitapçığı olması). Birleştirme noktaları:

- `guest_offsets_1909.hpp` — doğrudan `#include` edilebilir;
  ofset tablosu DEEPWork 03 ile birebir.
- `apc_queue_stub.cpp` BÖLÜM 1'deki akış, depodaki `vmxgate` CLI'sine
  (`src/cli/`) yeni bir `callapc` komutu olarak bağlanır: hedef
  doğrulama → code-cave shellcode üretimi → KAPC şablonu → SSDT-stub
  kurulumu (CE-GUARD altyapısını yeniden kullanır: SSDT keşfi + PTE
  yazma + geri sarma). BÖLÜM 2'deki çekirdek gövdesi position-independent
  bayt dizisi olarak üretilip yazılır.
- Stub'ın koşu ortamı **konuğun çekirdeğidir**; host tarafı yalnız
  bellek yazar. Açık RE ucu (18363'te special-user-APC'yi kuyruğa
  ekleme kodlaması) DEEPWork 05 §4'te listelenmiştir — canlı
  `KeInsertQueueApc` disasm'i ile mühürlenmeden BÖLÜM 2'nin 3. adımı
  "normal user APC" olarak yorumlanmamalı (aksi halde ENTER'siz
  davranış garanti değildir).

## Kaynak izleri

- `device_vmware.c` — ufrisk/LeechCore (BSD); DEEPWork 02 §1 kaynak incelemesi.
- KAPC/KAPC_STATE teslim zinciri — repnz "APC Series" + MS Learn
  `Types of APCs`/`QueueUserAPC2` (DEEPWork 05 §1).
- Ofsetler — Vergilius Project 1909 x64 (DEEPWork 03) + deponun canlı
  ampirik kalibrasyonu ile çapraz doğrulama.
