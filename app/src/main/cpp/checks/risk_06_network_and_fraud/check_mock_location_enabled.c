#include "risk_checks.h"
#include <ctype.h>
#include <stddef.h>
#include <unistd.h>

/*
 * Detection Point 49: Mock location setting & fake-GPS module detection
 * Vendors:
 *   - 01_梆梆加固 (libbangcle_risk.so): MOC_DEV / mock_location / setTestProviderStatus
 */
int check_mock_location_enabled(void)
{
    static const char *const mock_pkgs[] = {
        "/data/data/com.lexa.fakegps",
        "/data/data/com.lerist.fakelocation",
        "/data/data/ru.gavrikov.mocklocations",
        "/data/data/com.incorporateapps.fakegps.fre"
    };
    char val[128];
    FILE *fp;
    char line[1024];
    size_t i;

    RISK_GET_PROP("ro.allow.mock.location", val, sizeof(val));
    if (strcmp(val, "1") == 0) {
        return RISK_DETECTED;
    }

    for (i = 0; i < sizeof(mock_pkgs) / sizeof(mock_pkgs[0]); ++i) {
        if (access(mock_pkgs[i], F_OK) == 0) {
            return RISK_DETECTED;
        }
    }

    fp = fopen("/proc/self/maps", "r");
    if (fp != NULL) {
        while (fgets(line, (int)sizeof(line), fp) != NULL) {
            for (i = 0; line[i] != '\0'; ++i) {
                line[i] = (char)tolower((unsigned char)line[i]);
            }
            if (strstr(line, "fakelocation") != NULL ||
                strstr(line, "fakegps") != NULL ||
                strstr(line, "libfakeloc") != NULL) {
                fclose(fp);
                return RISK_DETECTED;
            }
        }
        fclose(fp);
    }

    return RISK_CLEAN;
}
