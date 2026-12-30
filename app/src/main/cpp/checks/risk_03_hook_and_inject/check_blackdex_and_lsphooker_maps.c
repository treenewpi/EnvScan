#include "risk_checks.h"
#include <ctype.h>

/*
 * Detection Point 56: BlackDex memory unpacker, LspHooker & injected anonymous DEX
 * Vendors:
 *   - 01_梆梆加固 (libDexHelper.so): "BLACKDEXA", "Anonymous-DexFile", "AnoymousDex"
 *   - 03_娜迦加固 (libxloader.so): "cache/LspHooker", " extracted in memory from "
 */
int check_blackdex_and_lsphooker_maps(void)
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
        if (strstr(line, "blackdex") != NULL ||
            strstr(line, "lsphooker") != NULL ||
            strstr(line, "frida_dexdump") != NULL ||
            strstr(line, "anonymous-dexfile") != NULL ||
            strstr(line, "anoymousdex") != NULL ||
            strstr(line, "extracted in memory from /data/local/tmp") != NULL) {
            detected = RISK_DETECTED;
            break;
        }
    }

    fclose(fp);
    return detected;
}
