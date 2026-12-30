#include "risk_checks.h"
#include <ctype.h>
#include <stddef.h>

/*
 * Detection Point 62: Bogus / zeroed hardware serial & UUID blacklist (DEVICES_REUSE)
 * Vendors:
 *   - 01_梆梆加固 (libbangcle_risk.so MessagePack pool):
 *       000000, 00000000, 00000000-0000-0000-0000-000000000000,
 *       000000000000000000, 111111, 111111111111111111, 123456, 12345678
 */
int check_bogus_device_serial_uuid(void)
{
    static const char *const serial_props[] = {
        "ro.serialno",
        "ro.boot.serialno"
    };
    static const char *const bogus_ids[] = {
        "000000",
        "00000000",
        "000000000000000000",
        "00000000-0000-0000-0000-000000000000",
        "111111",
        "111111111111111111",
        "123456",
        "12345678",
        "9774d56d682e549c",
        "android"
    };
    char val[128];
    FILE *fp;
    size_t i;

    for (i = 0; i < sizeof(serial_props) / sizeof(serial_props[0]); ++i) {
        size_t j;
        RISK_GET_PROP(serial_props[i], val, sizeof(val));
        if (val[0] == '\0') {
            continue;
        }
        for (j = 0; val[j] != '\0'; ++j) {
            val[j] = (char)tolower((unsigned char)val[j]);
        }
        if (strncmp(val, "emulator", 8) == 0) {
            return RISK_DETECTED;
        }
        for (j = 0; j < sizeof(bogus_ids) / sizeof(bogus_ids[0]); ++j) {
            if (strcmp(val, bogus_ids[j]) == 0) {
                return RISK_DETECTED;
            }
        }
    }

    fp = fopen("/proc/sys/kernel/random/boot_id", "r");
    if (fp != NULL) {
        if (fgets(val, (int)sizeof(val), fp) != NULL) {
            val[strcspn(val, " \t\r\n")] = '\0';
            if (strcmp(val, "00000000-0000-0000-0000-000000000000") == 0) {
                fclose(fp);
                return RISK_DETECTED;
            }
        }
        fclose(fp);
    }

    return RISK_CLEAN;
}
