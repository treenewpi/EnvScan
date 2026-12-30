#include "risk_checks.h"

/*
 * Detection Point 68: Anonymous RWX trampoline / (deleted) executable mapping check
 * Vendors:
 *   - 02_爱加密 (libexec.so @ 0x1008d8..0x1009e0):
 *     Scans /proc/self/maps excluding legitimate /system, /vendor, /apex, and
 *     dalvik-jit-code-cache regions to catch anonymous rwxp hook trampolines
 *     and unlinked "(deleted)" injected .so/.dex/.oat payloads.
 */
int check_rwx_anonymous_or_deleted_exec_maps(void)
{
    FILE *fp = fopen("/proc/self/maps", "r");
    char line[1024];

    if (fp == NULL) {
        return RISK_ERROR;
    }

    while (fgets(line, (int)sizeof(line), fp) != NULL) {
        const char *sp = strchr(line, ' ');
        const char *perms;
        const char *path_col;
        size_t nlen;

        if (sp == NULL) {
            continue;
        }
        while (*sp == ' ') {
            ++sp;
        }
        perms = sp;
        if (strlen(perms) < 4U || perms[2] != 'x') {
            continue;
        }

        /* Exempt legitimate ART JIT code cache mappings */
        if (strstr(line, "dalvik-jit-code-cache") != NULL ||
            strstr(line, "jit-cache") != NULL ||
            strstr(line, "jit-zygote-cache") != NULL) {
            continue;
        }

        nlen = strcspn(line, "\r\n");
        line[nlen] = '\0';
        path_col = strchr(perms, '/');
        if (path_col == NULL) {
            path_col = strchr(perms, '[');
        }

        /* 1. Anonymous RWX memory slab (Frida Gum / inline-hook code allocator) */
        if (perms[0] == 'r' && perms[1] == 'w' && perms[2] == 'x' &&
            path_col == NULL) {
            fclose(fp);
            return RISK_DETECTED;
        }

        /* 2. Executable file mapping unlinked from filesystem ("(deleted)") */
        if (strstr(line, "(deleted)") != NULL &&
            strstr(line, "/dev/ashmem") == NULL &&
            strstr(line, "memfd:") == NULL) {
            fclose(fp);
            return RISK_DETECTED;
        }

        /* 3. Executable mapping staged out of /data/local/tmp/ */
        if (path_col != NULL && strncmp(path_col, "/data/local/tmp/", 16) == 0) {
            fclose(fp);
            return RISK_DETECTED;
        }
    }

    fclose(fp);
    return RISK_CLEAN;
}
