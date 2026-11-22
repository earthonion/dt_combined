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

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    pid_t pid = find_pid("SceShellCore");
    if (pid < 0) {
        puts("[!] no SceShellCore");
        return 1;
    }
    uint32_t handle;
    kernel_dynlib_handle(pid, "SceShellCore.elf", &handle);
    uint64_t base = kernel_dynlib_mapbase_addr(pid, handle);
    uint64_t address = base + 0x50a680;
    static const uint8_t return_true[6] = {0xb8, 1, 0, 0, 0, 0xc3};
    uint8_t old[6] = {0};
    kernel_proc_copyout(pid, address, old, sizeof(old));
    printf("[*] SceShellCore base=%#lx hardware check=%02x %02x\n", base, old[0], old[1]);
    if (kernel_proc_copyin(pid, return_true, address, sizeof(return_true))) {
        puts("[!] hardware-check patch failed");
        return 1;
    }
    kernel_proc_copyout(pid, address, old, sizeof(old));
    printf("[*] hardware check patched=%02x %02x\n", old[0], old[1]);
    return old[0] == 0xb8 && old[1] == 1 ? 0 : 1;
}
