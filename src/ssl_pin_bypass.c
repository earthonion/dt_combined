/*
 * ssl_pin_bypass — minimal TLS-verify neuter for PS5 HTTPS clients.
 *
 * Goal: make every HTTPS client accept mitmproxy's cert so traffic can be
 * intercepted.  Only the pieces needed for that — no pairing/PSN machinery.
 *
 * How libSceHttp/libSceHttp2 build an SSL context:
 *       sceSslDisableOptionInternalInsecure(0x3DFF)   // strip verify bits
 *       sceSslEnableOptionInternal(ctx, template_opts) // restore them
 * We zero the second call's argument (mov esi,[base+off] -> xor esi,esi) so
 * the restore is a no-op and the verify bits stay cleared.
 *
 * libcurl's SSL_CTX_set_verify(ctx, verifypeer & 1, NULL): patch `and r15d,1`
 * -> `and r15d,0` (mode always 0), and the post-handshake
 * `test rax,rax` on SSL_get_verify_result -> `xor rax,rax`.
 *
 * X509_verify_cert (libSceLibreSsl*) stubbed to `mov eax,1; ret` for apps
 * that link LibreSSL directly instead of going through libSceHttp.
 *
 * Patches are applied by known offset but VERIFIED against expected bytes
 * before writing; if the firmware shifted the site, we fall back to a
 * unique-pattern scan.  Nothing is written blindly.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <sys/syscall.h>
#include <sys/mman.h>
#include <ps5/kernel.h>
#include <ps5/mdbg.h>

int sceKernelGetProcessName(int pid, char *name);

/* ---- ptrace helpers (auth-elevated) ---- */
static int do_ptrace(int request, pid_t pid, caddr_t addr, int data) {
    uint8_t privcaps[16];
    memset(privcaps, 0xff, 16);
    pid_t me = getpid();
    uint8_t caps[16];
    uint64_t authid = kernel_get_ucred_authid(me);
    kernel_get_ucred_caps(me, caps);
    kernel_set_ucred_authid(me, 0x4800000000010003L);
    kernel_set_ucred_caps(me, privcaps);
    int ret = (int)__syscall(SYS_ptrace, request, pid, addr, data);
    kernel_set_ucred_authid(me, authid);
    kernel_set_ucred_caps(me, caps);
    return ret;
}
static int ptrace_attach(pid_t pid) {
    if (do_ptrace(PT_ATTACH, pid, 0, 0)) return -1;
    waitpid(pid, 0, 0);
    return 0;
}
static void ptrace_detach(pid_t pid) { do_ptrace(PT_DETACH, pid, 0, 0); }
static int ptrace_write(pid_t pid, intptr_t addr, const void *buf, size_t len) {
    struct ptrace_io_desc iod = {
        .piod_op = PIOD_WRITE_D, .piod_offs = (void *)addr,
        .piod_addr = (void *)buf, .piod_len = len,
    };
    return do_ptrace(PT_IO, pid, (caddr_t)&iod, 0);
}

static int write_patch(pid_t pid, intptr_t addr, const uint8_t *bytes, size_t len) {
    if (kernel_set_vmem_protection(pid, addr & ~0x3FFFLL, 0x4000,
                                   PROT_READ | PROT_WRITE | PROT_EXEC) != 0)
        return -1;
    if (ptrace_write(pid, addr, bytes, len) != 0) return -1;
    uint8_t verify[64];
    if (len > sizeof(verify) || mdbg_copyout(pid, addr, verify, len) != 0)
        return -1;
    return memcmp(verify, bytes, len) == 0 ? 0 : -1;
}

/* ---- unique-pattern scan over a module (fallback when offset moved) ---- */
#define SCAN_CHUNK 0x10000
#define SCAN_MAX   0x200000
static intptr_t find_unique(pid_t pid, intptr_t base, const uint8_t *pat, size_t len) {
    uint8_t *buf = malloc(SCAN_CHUNK + 32);
    if (!buf) return 0;
    intptr_t found = 0; int n = 0;
    for (size_t off = 0; off < SCAN_MAX; off += SCAN_CHUNK) {
        for (size_t p = 0; p < SCAN_CHUNK; p += 0x4000)
            kernel_set_vmem_protection(pid, base + off + p, 0x4000,
                                       PROT_READ | PROT_WRITE | PROT_EXEC);
        if (mdbg_copyout(pid, base + off, buf, SCAN_CHUNK + 32)) break;
        for (size_t i = 0; i + len <= SCAN_CHUNK + 32 && i < SCAN_CHUNK; i++)
            if (memcmp(buf + i, pat, len) == 0) { if (!n) found = base + off + i; n++; }
    }
    free(buf);
    return (n == 1) ? found : 0;
}

/* ---- patch definitions ---- */
static const uint8_t HTTP_PAT[7]    = {0x41,0x8B,0xB6,0x50,0x01,0x00,0x00};
static const uint8_t HTTP_FIX[7]    = {0x31,0xF6,0x0F,0x1F,0x44,0x00,0x00};
static const uint8_t HTTP2_PAT[4]   = {0x41,0x8B,0x75,0x60};
static const uint8_t HTTP2_FIX[4]   = {0x31,0xF6,0x66,0x90};

static const uint8_t CURL_PAT[9]    = {0x41,0x83,0xE7,0x01,0x31,0xD2,0x44,0x89,0xFE};
static const uint8_t CURL_FIX[9]    = {0x41,0x83,0xE7,0x00,0x31,0xD2,0x44,0x89,0xFE};
static const uint8_t VR_PAT[9]      = {0x48,0x89,0x41,0x70,0x48,0x85,0xC0,0x0F,0x84};
static const uint8_t VR_FIX[9]      = {0x48,0x89,0x41,0x70,0x48,0x31,0xC0,0x0F,0x84};

static const uint8_t X509_STUB[6]   = {0xB8,0x01,0x00,0x00,0x00,0xC3};

/* libSceSsl Sony-hostname pin gate: `orb $0x21,0x4d(%r14)` sets the sticky
 * 0x100 pin bit for Sony hostnames (p.*, ps5.*.playstation.net).  While set,
 * DisableOptionInternalInsecure *preserves* the verify bits, so libSceSsl's
 * own internal verifier still runs and rejects the mitm CA.  NOP it. */
static const uint8_t PIN_PAT[5]     = {0x41,0x80,0x4E,0x4D,0x21};
static const uint8_t PIN_NOP[5]     = {0x0F,0x1F,0x44,0x00,0x00};

typedef struct {
    const char *lib, *label;
    intptr_t off;                 /* known 13.60 offset from lib base */
    const uint8_t *expect; int elen;
    const uint8_t *fix;    int flen;
} gate_t;

static const gate_t GATES[] = {
    { "libSceHttp.sprx",  "libSceHttp enable gate",
      0xfb3c, HTTP_PAT, 7, HTTP_FIX, 7 },
    { "libSceHttp2.sprx", "libSceHttp2 enable gate",
      0x61b3, HTTP2_PAT, 4, HTTP2_FIX, 4 },
    { "libSceSsl.sprx",   "libSceSsl sony pin gate",
      0x828,  PIN_PAT,  5, PIN_NOP,  5 },
    { "libcurl.sprx",     "libcurl verify gate",
      0,      CURL_PAT, 9, CURL_FIX, 9 },      /* offset 0 -> scan only */
    { "libcurl.sprx",     "libcurl vresult gate",
      0,      VR_PAT,   9, VR_FIX,   9 },
};

static intptr_t lib_base(pid_t pid, const char *lib) {
    unsigned int h = 0;
    if (kernel_dynlib_handle(pid, lib, &h) != 0 || !h) return 0;
    return kernel_dynlib_mapbase_addr(pid, h);
}

static int gate_pass(pid_t pid, intptr_t addr, const uint8_t *expect, int elen) {
    uint8_t cur[16];
    if (elen > (int)sizeof cur) return 0;
    return mdbg_copyout(pid, addr, cur, elen) == 0 && memcmp(cur, expect, elen) == 0;
}

static int patch_gate(pid_t pid, const gate_t *g) {
    intptr_t base = lib_base(pid, g->lib);
    if (!base) return 0;

    intptr_t addr = 0;
    if (g->off) {
        addr = base + g->off;
        if (!gate_pass(pid, addr, g->expect, g->elen))
            addr = 0;                       /* offset moved -> scan */
    }
    if (!addr)
        addr = find_unique(pid, base, g->expect, g->elen);
    if (!addr) {
        printf("    %s: NOT FOUND\n", g->label);
        return 0;
    }
    if (write_patch(pid, addr, g->fix, g->flen) == 0) {
        printf("    %s @ +0x%lx: PATCHED\n", g->label, addr - base);
        return 1;
    }
    printf("    %s @ 0x%lx: write failed\n", g->label, addr);
    return -1;
}

static int patch_process(pid_t pid, const char *name) {
    /* any TLS lib present? */
    intptr_t anybase = 0;
    for (unsigned i = 0; i < sizeof(GATES)/sizeof(GATES[0]); i++)
        if ((anybase = lib_base(pid, GATES[i].lib))) break;
    intptr_t b_lssl  = lib_base(pid, "libSceLibreSsl3.sprx");
    intptr_t b_lssl2 = lib_base(pid, "libSceLibreSsl.sprx");
    if (!anybase && !b_lssl && !b_lssl2) return 0;

    printf("  %s (pid=%d):\n", name, pid);
    if (ptrace_attach(pid) != 0) {
        printf("    attach failed: %s\n", strerror(errno));
        return 0;
    }

    int any = 0;
    for (unsigned i = 0; i < sizeof(GATES)/sizeof(GATES[0]); i++) {
        int r = patch_gate(pid, &GATES[i]);
        if (r == 1) any++;
    }

    const char *ssl_libs[] = { "libSceLibreSsl3.sprx", "libSceLibreSsl.sprx", NULL };
    for (int i = 0; ssl_libs[i]; i++) {
        intptr_t base = (i == 0) ? b_lssl : b_lssl2;
        if (!base) continue;
        unsigned int h = 0;
        kernel_dynlib_handle(pid, ssl_libs[i], &h);
        uint64_t sym = (uint64_t)kernel_dynlib_dlsym(pid, h, "X509_verify_cert");
        if (sym && write_patch(pid, (intptr_t)sym, X509_STUB, sizeof(X509_STUB)) == 0) {
            printf("    %s X509_verify_cert @ 0x%lx: PATCHED\n", ssl_libs[i], sym);
            any++;
        }
    }

    ptrace_detach(pid);
    return any;
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("ssl_pin_bypass (minimal): libSceHttp/2 + libcurl + X509 stub\n");

    pid_t me = getpid();
    kernel_set_ucred_authid(me, 0x4800000000000010ULL);
    uint8_t caps[16];
    kernel_get_ucred_caps(me, caps);
    caps[7] |= 0x40;
    kernel_set_ucred_caps(me, caps);
    setuid(0);

    int patched = 0, touched = 0;
    for (pid_t pid = 1; pid <= 400; pid++) {
        if (pid == me) continue;
        char name[256] = {0};
        if (sceKernelGetProcessName(pid, name) != 0 || !name[0]) continue;
        int r = patch_process(pid, name);
        if (r) { patched += r; touched++; }
    }
    printf("\ndone: %d patches across %d processes\n", patched, touched);
    return 0;
}
