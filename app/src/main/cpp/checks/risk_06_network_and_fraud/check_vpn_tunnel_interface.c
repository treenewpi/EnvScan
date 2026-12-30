#include "risk_checks.h"
#include <ctype.h>
#include <stdlib.h>

/*
 * Detection Point 47: Active VPN tunnel network interface (tun / ppp / tap / wg)
 * Vendors:
 *   - 01_梆梆加固 (libbangcle_risk.so): VPNPROXY / vpnproxy
 */
int check_vpn_tunnel_interface(void)
{
    FILE *fp = fopen("/proc/net/dev", "r");
    char line[512];
    int detected = RISK_CLEAN;

    if (fp == NULL) {
        return RISK_ERROR;
    }

    while (fgets(line, (int)sizeof(line), fp) != NULL) {
        char *colon = strchr(line, ':');
        char *name;
        if (colon == NULL) {
            continue;
        }
        *colon = '\0';
        name = line;
        while (*name != '\0' && isspace((unsigned char)*name)) {
            ++name;
        }

        if (strncmp(name, "tun", 3) == 0 ||
            strncmp(name, "ppp", 3) == 0 ||
            strncmp(name, "tap", 3) == 0 ||
            strncmp(name, "wg", 2) == 0) {
            char flags_path[128];
            FILE *ffp;
            snprintf(flags_path, sizeof(flags_path),
                     "/sys/class/net/%s/flags", name);
            ffp = fopen(flags_path, "r");
            if (ffp != NULL) {
                char fbuf[32];
                if (fgets(fbuf, (int)sizeof(fbuf), ffp) != NULL) {
                    unsigned long flags = strtoul(fbuf, NULL, 0);
                    if ((flags & 0x1UL) != 0UL) { /* IFF_UP */
                        fclose(ffp);
                        detected = RISK_DETECTED;
                        break;
                    }
                }
                fclose(ffp);
            } else {
                unsigned long long rx_bytes = 0ULL;
                if (sscanf(colon + 1, " %llu", &rx_bytes) == 1 && rx_bytes > 0ULL) {
                    detected = RISK_DETECTED;
                    break;
                }
            }
        }
    }

    fclose(fp);
    return detected;
}
