#!/usr/bin/env python3
"""Sandbox seccomp syscall prober: fork per syscall, rapor et."""
import ctypes, os, sys

libc = ctypes.CDLL("libc.so.6", use_errno=True)

# ntdll/wine'nin kullanabilecegi supheli modern syscall'lar
CANDIDATES = [
    ("close_range", 436), ("openat2", 437), ("faccessat2", 439),
    ("process_madvise", 440), ("epoll_pwait2", 441),
    ("futex_waitv", 449), ("clone3", 435), ("rseq", 293),
    ("memfd_create", 319), ("getrandom", 318), ("statx", 382),
    ("pidfd_open", 434), ("pidfd_send_signal", 424),
    ("io_uring_setup", 425), ("io_uring_enter", 426),
    ("mremap", 25), ("membarrier", 324), ("set_tid_address", 218),
    ("restart_syscall", 219), ("riscv_flush_icache", 259),
    ("map_shadow_stack", 453), ("futex_wake", 454), ("futex_wait", 455),
    ("futex_requeue", 456), ("statmount", 457), ("listmount", 458),
    ("lseek", 62), ("getdents64", 217), ("futimesat", 260),
    ("utimensat", 280), ["pselect6", 270],
]

def probe(name, num):
    pid = os.fork()
    if pid == 0:
        # cocuk: syscall'i cagir, sonucu dosyaya yaz
        try:
            # guvenli argumanlar (basarisiz olabilir ama syscall _egeriliyor_)
            r = libc.syscall(num, 0, 0, 0, 0, 0, 0)
            os._exit(10)          # syscall calisti (dondu)
        except Exception:
            os._exit(11)
        os._exit(12)
    # ebeveyn
    _, status = os.waitpid(pid, 0)
    if os.WIFSIGNALED(status):
        sig = os.WTERMSIG(status)
        print(f"{name:24s} #{num:<4} -> SIGNAL {sig}" + ("   <== BLOKLANDI (SIGSYS=31)" if sig == 31 else ""))
    else:
        code = os.WEXITSTATUS(status)
        # 10 = dondu, 11 = ctypes exception
        print(f"{name:24s} #{num:<4} -> ok (ret path {code})")

for c in CANDIDATES:
    probe(c[0], c[1])
print("done")
