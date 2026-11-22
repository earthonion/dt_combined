#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <sys/sysctl.h>
#include <ps5/kernel.h>

static pid_t find_pid(const char *name) {
    int mib[4] = {1, 14, 8, 0};
    size_t size;
    if (sysctl(mib, 4, NULL, &size, NULL, 0))
        return -1;
    unsigned char *buf = malloc(size);
    if (sysctl(mib, 4, buf, &size, NULL, 0)) {
        free(buf);
        return -1;
    }
    pid_t pid = -1;
    for (unsigned char *p = buf; p < buf + size;) {
        int len = *(int *)p;
        if (len <= 0)
            break;
        if (!strcmp((char *)(p + 447), name)) {
            pid = *(pid_t *)(p + 72);
            break;
        }
        p += len;
    }
    free(buf);
    return pid;
}

static pid_t g_pid;

static int patch(uint64_t addr, const void *bytes, int size, const char *name) {
    uint8_t old[8] = {0};
    kernel_proc_copyout(g_pid, addr, old, size);
    printf("[*] %-24s @ %#lx  %02x %02x -> ", name, addr, old[0], old[1]);
    if (kernel_proc_copyin(g_pid, bytes, addr, size)) {
        puts("WRITE FAIL");
        return 0;
    }
    kernel_proc_copyout(g_pid, addr, old, size);
    printf("%02x %02x\n", old[0], old[1]);
    return 1;
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    g_pid = find_pid("SceShellCore");
    if (g_pid < 0) {
        puts("[!] no SceShellCore");
        return 1;
    }
    uint32_t handle;
    kernel_dynlib_handle(g_pid, "SceShellCore.elf", &handle);
    uint64_t base = kernel_dynlib_mapbase_addr(g_pid, handle);
    printf("[*] SceShellCore base=%#lx\n", base);
    static const uint8_t XORET[3] = {0x31, 0xc0, 0xc3};
    static const uint8_t TRUE_RET[6] = {0xb8, 1, 0, 0, 0, 0xc3};
    int ok = 0;
    ok += patch(base + 0x5798a0, XORET, 3, "CheckSystemUpdate->pass");
    ok += patch(base + 0x579980, XORET, 3, "CheckPfAuth->pass");
    ok += patch(base + 0x1742d50, TRUE_RET, 6, "WaitLinkUp->pass");
    printf("[*] %d network gates neutralized\n", ok);
    return ok == 3 ? 0 : 1;
}
