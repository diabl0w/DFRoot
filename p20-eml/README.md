# Huawei P20 (EML-AL00 / EML-TL00) — DFRoot DirtyFrag port + KirinSU LKM carrier

Device under test: **HUAWEI P20 EML-AL00** · Kirin 970 · kernel **4.14.116** ·
HarmonyOS 3 (Android 10 base, non-GKI, `CONFIG_MODULES=y`, `# CONFIG_MODULE_SIG`,
`CONFIG_MODVERSIONS`, `CONFIG_CFI_CLANG`, Huawei vendor hardening).

This directory is a self-contained port of DFRoot's DirtyFrag trigger for that
device, carrying a **KirinSU LKM** (KernelSU UAPI v6 fork) instead of the
upstream GKI `dfroot-*.ko` images (4.14.116 non-GKI is out of upstream scope —
`read_device_versions()` rejects it — and the GKI modules can't load there).

Everything here was **verified on the real device** over 10 iterations; the
findings below may be useful for other Huawei Kirin 970/980 devices on 4.14.

## What works on the device (verified)

| Step | Status |
|---|---|
| `IpSecManager` UDP-encap + AES-CBC ESP → `vmsplice`/`splice` page-cache writes | ✅ KO written to `/vendor/lib64/libhiai_hcs.so+0` (64112 B), shellcode into `libc++.so` cave |
| `find_hook_target()` on `/system/lib64/libc++.so` (`ostream::sentry`) | ✅ `hook=0x7c0d4`, cave `payload=0xc1130` (3792 B slack), first insn `0x3900001f` |
| init (uid 0, tid 1) executes the hook shellcode | ✅ one-shot guard `/dev/dfNN` created every round |
| `/proc/self/attr/exec` → `u:r:vendor_modprobe:s0` then `execve` | ✅ `a1=0x16` (22 = ctx length); vendor_modprobe can `execve /vendor/bin/{insmod,modprobe,toybox_vendor}` but **not** `/vendor/bin/sh`, `/system/bin/insmod` (`avc: denied { execute }`, EACCES) |
| untrusted_app **reads** `/vendor/lib64` (and `/vendor/bin`) directly | ✅ no crash_dump64 bridge needed on this device |

## Findings worth keeping (from on-device kmsg / audit)

1. **`vendor_modprobe` cannot write init-created pipes**
   (`avc: denied { write } comm="insmod" path="pipe:[...]"`). Any stderr/stdout
   capture through `pipe2` + `dup3` in the exec'd child comes back **empty** —
   Huawei's toybox does print, SELinux just blocks the pipe. Capture evidence
   from the **`/dev/kmsg` delta** instead (open + `lseek(SEEK_END)` before the
   probes, read records after; publish via `__property_set`-style socket writes
   to `/dev/socket/property_service`, which init domain may do).

2. **audit flooding hides the interesting denial**: `audit_rate_limit=5`,
   `audit_backlog_limit=64`, `audit_lost=3968` (cumulative). A pipe-write
   denial loop inside `insmod` crowds out any `module_load` record. Kill the
   noise at the source (close fd 1/2 in the child → EBADF, no avc) before
   reading kmsg.

3. **Keep init's main thread minimal.** Running probes / `wait4` / property
   publishing **inside the init main thread** (3.3–3.5 of our iterations)
   ended in device panic (`Attempted to kill init!`), reproducible across
   variants. The safe architecture (all rounds since): main thread does
   `guard → version → bitmap → clone(worker) → return`, everything else runs
   in the forked worker. Also: do **not** restore the shellcode cave in
   cleanup — stale i-cache lines on other CPUs branch into it; leave it
   resident (it is guarded and idempotent), restore only the 16-byte
   trampoline.

4. **`/vendor/bin/insmod` is a symlink to `toybox_vendor`** and exits 1
   silently from the caller's view. `/vendor/bin/bcc` (47184 B) is the only
   `/vendor/bin` binary ≥ 20 KB on this build.

5. Kernel semantics (4.14 `security/selinux/hooks.c`):
   `init_module` (memory buffer) checks `allow <domain> <domain>:system
   module_load` (self rule); `finit_module` additionally checks `fd:use` when
   the fd was opened by another domain, then `<file label>:system module_load`.
   arm64 syscall numbers: `finit_module=273`, `init_module=105`.

## The Plan-B loader (`src/loader.c`)

A 1776-byte static nostdlib aarch64 ELF that exp writes **into the page cache
of exec-allowed `/vendor/bin` files** (`bcc`, `toybox_vendor`). When the
vendor_modprobe child `execve`s them, it runs our code instead of Huawei's
toybox:

```
openat(ko) → finit_module(fd,"",0)   else:
read exact KO size → init_module(buf,size,"")
exit(0 | errno)
```

The worker's `wait4` status low byte then **is the kernel verdict**
(`0` loaded · `1` EPERM · `13` EACCES policy · `22/8` format (vermagic/CRC/
trailing bytes) · `211` cannot read the file), and the `/dev/kmsg` delta plus
the first bytes of `/proc/modules` (`df9.p0/p1`) provide the kernel-side
evidence. Carriers are restored in `cleanup()`; the cave is left resident.

## Files

```
p20-eml/
├── README.md                  this file
├── p20-v40-vs-upstream.patch  full diff vs app/src/main/jni (exp.c, elf_parser.c, libcxx.S)
├── src/
│   ├── exp.c                  DFRoot exp + P20 patches (direct vendor reads, size-aware
│   │                          KO carrier scan, kmsg/publishing markers, loader carriers)
│   ├── libcxx.S               hook shellcode: detached worker, /dev/df40 guard, probes,
│   │                          kmsg delta, /proc/modules check, property publishing
│   ├── loader.c               Plan-B static loader (finit_module/init_module, exit=errno)
│   ├── elf_parser.c, splicehelper.c, aes256.h, include.inc   (upstream, unmodified)
│   └── build.sh               zig 0.13 + aarch64 binutils build script
└── ko/                        put kernelsu-p20.ko here before building (see below)
```

## KO provenance (`ko/kernelsu-p20.ko`, 64104 B)

Built for **exactly** this device from:
- [ryanleezh-cn/noh-an01-temproot](https://github.com/ryanleezh-cn/noh-an01-temproot)
  `kit/ksu/src/ksu_noh.c` (KirinSU, KernelSU UAPI v6) + P20 additions
  (self-deploy of `su`/`ksud` from `/data/media/0/Download/df9`, `deploy.log`,
  allow-uid staging);
- Huawei's published kernel source `EML_AL00_TL00_02_HM_opensource`
  (4.14.116), `modules_prepare`, vermagic
  `4.14.116 SMP preempt mod_unload modversions aarch64`, `__cfi_check` in a
  page-aligned `.text.cfi`, no `MODULE_SIG`.

Place the built module at `p20-eml/ko/kernelsu-p20.ko` and run
`src/build.sh` (zig 0.13.0 + aarch64 binutils).

## Status / license

Trigger chain verified end-to-end on device; the last mile (kernel accepting
the module) is being diagnosed with the v40 self-loader + kmsg-delta method
described above — the tooling in this directory is exactly what produces the
verdict (`df9.s*` errno, `df9.k*/z*` kmsg records, `df9.p*` /proc/modules).

DFRoot-derived sources remain **GPL-2.0** (see `LICENSE-DFRoot`); the loader
and the port notes are contributed under the same license. Not affiliated
with Huawei; for educational/research use on your own device.
