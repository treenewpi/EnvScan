#include "risk_checks.h"
#include <stdlib.h>

/*
 * Detection Point 17: Wireless / TCP ADB port enabled (service.adb.tcp.port / 5555)
 * Vendors:
 *   - 01_梆梆加固 (libbangcle_risk.so): tcp_adb
 */
int check_tcp_adb_port(void)
{
    char val[128];
    static const char *const tcp_tables[] = {
        "/proc/net/tcp",
        "/proc/net/tcp6"
    };
    size_t i;

    RISK_GET_PROP("service.adb.tcp.port", val, sizeof(val));
    if (val[0] != '\0' && atoi(val) > 0) {
        return RISK_DETECTED;
    }

    RISK_GET_PROP("persist.adb.tcp.port", val, sizeof(val));
    if (val[0] != '\0' && atoi(val) > 0) {
        return RISK_DETECTED;
    }

    for (i = 0; i < sizeof(tcp_tables) / sizeof(tcp_tables[0]); ++i) {
        FILE *fp = fopen(tcp_tables[i], "r");
        char line[512];
        if (fp == NULL) {
            continue;
        }
        while (fgets(line, (int)sizeof(line), fp) != NULL) {
            unsigned int local_port = 0;
            unsigned int state = 0;
            if (sscanf(line, " %*d: %*64[0-9A-Fa-f]:%X %*64[0-9A-Fa-f]:%*X %X",
                       &local_port, &state) == 2) {
                if (local_port == 5555U && state == 0x0AU) {
                    fclose(fp);
                    return RISK_DETECTED;
                }
            }
        }
        fclose(fp);
    }

    return RISK_CLEAN;
}
