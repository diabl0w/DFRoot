/* P20 v40 Plan-B loader: static, nostdlib, aarch64.
 *
 * exp() writes this ELF into the page cache of exec-allowed /vendor/bin files
 * (bcc, toybox_vendor).  When the vendor_modprobe child execve()s one of them,
 * THIS code runs inside the vendor_modprobe domain instead of Huawei's silent
 * toybox, attempts to load the KernelSU KO and reports the outcome via the
 * process exit code (published by the worker as df9.s<d>, low byte at (s>>8)):
 *
 *   0        loaded (finit_module or init_module succeeded)
 *   1        EPERM  - kernel refused (module load locked out)
 *   13       EACCES - SELinux denied module_load / read
 *   22/8     EINVAL/ENOEXEC - module format rejected (vermagic/CRC/trailing)
 *   210      usage: argc < 2
 *   211      openat(ko path) failed: vendor_modprobe cannot read the file
 *
 * argv: [<exec path>, <ko path>, [ko size]]
 */

asm(
".global _start\n"
"_start:\n"
"    ldr x0, [sp]\n"
"    add x1, sp, #8\n"
"    b main\n"
);

static char kobuf[65536];
static const char empty_arg[] = "";

static inline long sys6(long n, long a, long b, long c, long d, long e, long f) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d;
    register long x4 __asm__("x4") = e;
    register long x5 __asm__("x5") = f;
    __asm__ volatile ("svc #0"
                      : "+r"(x0)
                      : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                      : "memory");
    return x0;
}

static void xexit(long code) {
    sys6(93, code, 0, 0, 0, 0, 0);
    for (;;) {}
}

__attribute__((noreturn)) void main(int argc, char **argv) {
    if (argc < 2) xexit(210);

    long fd = sys6(56, -100, (long)argv[1], 0, 0, 0, 0);      /* openat O_RDONLY */
    if (fd < 0) xexit(211);

    /* 1) finit_module: needs vendor_modprobe -> <ko label> system:module_load
     *    (fd opened in the same domain, so no fd:use check).  On success the
     *    module loads right here and KirinSU deploys su/ksud. */
    long r = sys6(273, fd, (long)empty_arg, 0, 0, 0, 0);
    if (r == 0) xexit(0);

    /* 2) fallback init_module with the exact KO size (the carrier file
     *    libhiai_hcs.so is kernelsu.ko + 272 B of trailing original bytes;
     *    init_module with the exact length avoids trailing-garbage issues and
     *    uses the self->self system:module_load rule instead). */
    long size = 64112;
    if (argc >= 3) {
        long v = 0;
        const char *s = argv[2];
        while (*s >= '0' && *s <= '9') { v = v * 10 + (*s - '0'); s++; }
        if (v > 0 && v <= 65536) size = v;
    }
    long off = 0;
    while (off < size) {
        long rr = sys6(63, fd, (long)(kobuf + off), size - off, 0, 0, 0);
        if (rr <= 0) break;
        off += rr;
    }
    sys6(57, fd, 0, 0, 0, 0, 0);                              /* close */

    if (off > 0) {
        r = sys6(105, (long)kobuf, off, (long)empty_arg, 0, 0, 0);
        if (r == 0) xexit(0);
        xexit(-r);
    }
    xexit(r < 0 ? -r : 22);
}
