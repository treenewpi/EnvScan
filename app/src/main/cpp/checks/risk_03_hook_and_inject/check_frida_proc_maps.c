#include "risk_checks.h"
#include <ctype.h>

/*
 * Detection Point 23: Frida agent / gadget / linjector memory mappings
 * Vendors:
 *   - 01_梆梆加固 (libbangcle_risk.so): INJECT / is_inject
 *   - 03_娜迦加固 (libxloader.so): Frida ("Friday") memory scan
 */
int check_frida_proc_maps(void)
{
    FILE *fp = fopen("/proc/self/maps", "r");
    char line[1024];
    int detected = RISK_CLEAN;

    if (fp == NULL) {
        return RISK_ERROR;
    }

    while (fgets(line, (int)sizeof(line), fp) != NULL) {
        size_t i;
        for (i = 0; line[i] != '\0'; ++i) {
            line[i] = (char)tolower((unsigned char)line[i]);
        }
        if (strstr(line, "frida-agent") != NULL ||
            strstr(line, "frida-gadget") != NULL ||
            strstr(line, "frida-server") != NULL ||
            strstr(line, "re.frida.server") != NULL ||
            strstr(line, "linjector") != NULL) {
            detected = RISK_DETECTED;
            break;
        }
    }

    fclose(fp);
    return detected;
}
