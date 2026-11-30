# A066B / CVE-2026-98260

Build: A066BXXU8DZJ7, 6.18.21-android17-5-pc5d9a20-abogki, SPL 2026-10-05.

## Why not DirtyFrag or GhostLock
Both are backported into this build. DirtyFrag reaches
"patch: crash_dump64 verification failed / DEVICE NOT VULNERABLE" (write lands,
does not survive read-back) — same result reported independently in
mitschud/DirtyFrag#188 on the identical build. GhostLock's fix floor sits below
6.18.21 upstream but is backported likewise.

Copy Fail (CVE-2026-31431) is unavailable: algif_aead is a module that is not
loaded, and SELinux denies AF_ALG socket creation to untrusted_app
(socket() -> EACCES).

## Why 98260
Fix is acb03d388181, "exec: Cleanup POSIX timers right after de_thread()".
Present in 6.18.54, above this build. Verified absent from the image: in
begin_new_exec the de_thread tail (exchange_tids, transfer_pid x3,
release_task) is followed by __io_uring_cancel, unshare_files,
dma_buf_begin_new_exec, set_mm_exe_file, exec_mmap, exec_task_namespaces and
only then posix_cpu_timers_exit + exit_itimers. The fixed layout puts those
two directly after release_task.

## Environment constraints
- /proc/kallsyms mode 0400 root-only; /proc/cmdline, /proc/modules,
  /proc/pagemap, /sys/kernel/btf/vmlinux and tracefs all denied by SELinux
- therefore: no runtime symbols, no BTF, no ftrace page-alloc oracle
- 4k pages, 52-bit VA, PAGE_OFFSET 0xffff800000000000
- symbols come from stock boot.img kallsyms via vmlinux-to-elf

## Verified offsets (deltas from _text)
offsets_a066b.h. Struct fields checked against init_task image bytes:
tasks 0x728, real_cred 0x900, cred 0x908, comm 0x918.
