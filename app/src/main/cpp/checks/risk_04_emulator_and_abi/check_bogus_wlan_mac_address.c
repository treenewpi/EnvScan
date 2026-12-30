#include "risk_checks.h"
#include <ctype.h>
#include <stddef.h>

/*
 * Detection Point 42: Emulator & device-farm spoofed WLAN MAC address blacklist
 * Vendors:
 *   - 01_梆梆加固 (libbangcle_risk.so LZ4+MessagePack string pool):
 *       00:00:00:00:00, 00:00:00:80:00:00, 00:02:00:00:00:00, 00:11:22:33:*,
 *       02:00:00:00:00:00, 04:00:00:50:54:04, 10:00:00:00:00:12, 11:22:33:44*,
 *       32:12:31:23:32:32, 66:00:44:40:06:66, 6a:aa:6a:aa:6a:6a, aa:bb:cc:dd*,
 *       c0:00:00:00:00:d0, f2:0f:f0:02:f0:22
 */
int check_bogus_wlan_mac_address(void)
{
    static const char *const mac_files[] = {
        "/sys/class/net/wlan0/address",
        "/sys/class/net/eth0/address"
    };
    static const char *const bogus_prefixes[] = {
        "00:00:00:00:00",
        "00:00:00:80:00:00",
        "00:02:00:00:00:00",
        "02:00:00:00:00:00",
        "00:11:22:33:",
        "04:00:00:50:54:04",
        "10:00:00:00:00:12",
        "11:22:33:44",
        "32:12:31:23:32:32",
        "66:00:44:40:06:66",
        "6a:aa:6a:aa:6a:6a",
        "aa:bb:cc:dd",
        "c0:00:00:00:00:d0",
        "f2:0f:f0:02:f0:22",
        "52:54:00:", /* QEMU default OUI */
        "08:00:27:"  /* VirtualBox default OUI */
    };
    size_t i;
    int read_any = 0;

    for (i = 0; i < sizeof(mac_files) / sizeof(mac_files[0]); ++i) {
        FILE *fp = fopen(mac_files[i], "r");
        char mac[64];
        size_t j;

        if (fp == NULL) {
            continue;
        }
        if (fgets(mac, (int)sizeof(mac), fp) != NULL) {
            mac[strcspn(mac, " \t\r\n")] = '\0';
            for (j = 0; mac[j] != '\0'; ++j) {
                mac[j] = (char)tolower((unsigned char)mac[j]);
            }
            read_any = 1;
            for (j = 0; j < sizeof(bogus_prefixes) / sizeof(bogus_prefixes[0]); ++j) {
                if (strncmp(mac, bogus_prefixes[j], strlen(bogus_prefixes[j])) == 0) {
                    fclose(fp);
                    return RISK_DETECTED;
                }
            }
        }
        fclose(fp);
    }

    return read_any ? RISK_CLEAN : RISK_ERROR;
}
