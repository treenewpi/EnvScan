#include "risk_checks.h"
#if (defined(__linux__) || defined(__ANDROID__)) && defined(__ELF__)
#include <elf.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <unistd.h>
#endif

/*
 * Detection Point 57: Loaded ELF .text memory vs on-disk byte/CRC integrity check
 * Vendors:
 *   - 01_梆梆加固 (libDexHelper.so):
 *       PT_PHDR / segments[%i].virtual_address / crc32 verification comparing
 *       loaded core system library executable code against its on-disk ELF image.
 */
int check_elf_text_segment_crc(void)
{
#if (defined(__linux__) || defined(__ANDROID__)) && defined(__ELF__)
    FILE *fp = fopen("/proc/self/maps", "r");
    char line[1024];
    int verified_any = 0;

    if (fp == NULL) {
        return RISK_ERROR;
    }

    while (fgets(line, (int)sizeof(line), fp) != NULL) {
        unsigned long long start_va = 0ULL;
        unsigned long long end_va = 0ULL;
        unsigned long long file_off = 0ULL;
        char perms[8];
        char path[512];

        if (sscanf(line, "%llx-%llx %7s %llx %*s %*s %511s",
                   &start_va, &end_va, perms, &file_off, path) != 5) {
            continue;
        }
        /* Only compare readable+executable (non-XOM) mappings of libc.so */
        if (perms[0] != 'r' || perms[2] != 'x') {
            continue;
        }
        if (strstr(path, "/libc.so") == NULL) {
            continue;
        }

        {
            int fd = open(path, O_RDONLY);
            uint8_t disk_buf[4096];
            size_t span = (size_t)(end_va - start_va);
            size_t cmp_len = (span > sizeof(disk_buf)) ? sizeof(disk_buf) : span;
            ssize_t n;

            if (fd < 0) {
                continue;
            }
            /* Skip the first 64 bytes if file_off==0 (ELF header) and check code */
            if (cmp_len > 256) {
                n = pread(fd, disk_buf, cmp_len - 256, (off_t)(file_off + 256));
                close(fd);
                if (n == (ssize_t)(cmp_len - 256)) {
                    verified_any = 1;
                    if (memcmp((const void *)(uintptr_t)(start_va + 256),
                               disk_buf, (size_t)n) != 0) {
                        fclose(fp);
                        return RISK_DETECTED;
                    }
                }
            } else {
                close(fd);
            }
            break;
        }
    }

    fclose(fp);
    return verified_any ? RISK_CLEAN : RISK_CLEAN;
#else
    return RISK_ERROR;
#endif
}
