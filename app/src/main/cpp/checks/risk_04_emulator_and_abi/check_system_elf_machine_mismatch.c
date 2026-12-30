#include "risk_checks.h"
#include <fcntl.h>
#include <stdint.h>
#include <unistd.h>

/*
 * Detection Point 38: System ELF e_machine x86/x86_64 mismatch under ARM runtime
 * Vendors:
 *   - 02_爱加密 (libijm-emulator.so @ 0x10bd8 / 0x11030):
 *       Opens /system/lib/libc.so, /system/bin/adbd, /system/bin/getprop,
 *       /system/bin/cat, /system/bin/installd and checks ELF e_machine (offset 0x12)
 *       for EM_386 (3) or EM_X86_64 (62) to detect x86 emulators running ARM translation.
 */
int check_system_elf_machine_mismatch(void)
{
    static const char *const sys_bins[] = {
        "/system/lib/libc.so",
        "/system/lib64/libc.so",
        "/system/bin/adbd",
        "/system/bin/getprop",
        "/system/bin/cat",
        "/system/bin/installd"
    };
    size_t i;
    int checked_any = 0;

    for (i = 0; i < sizeof(sys_bins) / sizeof(sys_bins[0]); ++i) {
        uint8_t hdr[20];
        int fd = open(sys_bins[i], O_RDONLY);
        ssize_t n;

        if (fd < 0) {
            continue;
        }
        n = read(fd, hdr, sizeof(hdr));
        close(fd);
        if (n < (ssize_t)sizeof(hdr)) {
            continue;
        }
        if (hdr[0] != 0x7fU || hdr[1] != 'E' || hdr[2] != 'L' || hdr[3] != 'F') {
            continue;
        }
        checked_any = 1;
#if defined(__aarch64__) || defined(__arm__)
        {
            uint16_t e_machine =
                (uint16_t)((uint16_t)hdr[18] | ((uint16_t)hdr[19] << 8));
            /* EM_386 = 3, EM_X86_64 = 62 */
            if (e_machine == 3U || e_machine == 62U) {
                return RISK_DETECTED;
            }
        }
#endif
    }

    return checked_any ? RISK_CLEAN : RISK_ERROR;
}
