#include "risk_checks.h"

/*
 * Detection Point 32: Goldfish virtual serial driver in /proc/tty/drivers
 * Vendors:
 *   - 02_爱加密 (libexec.so): /proc/tty/drivers -> "goldfish"
 */
int check_qemu_tty_goldfish_driver(void)
{
    FILE *fp = fopen("/proc/tty/drivers", "r");
    char line[512];
    int detected = RISK_CLEAN;

    if (fp == NULL) {
        return RISK_ERROR;
    }

    while (fgets(line, (int)sizeof(line), fp) != NULL) {
        if (strstr(line, "goldfish") != NULL) {
            detected = RISK_DETECTED;
            break;
        }
    }

    fclose(fp);
    return detected;
}
