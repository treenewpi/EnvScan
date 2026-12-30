#include "risk_checks.h"
#include <ctype.h>

/*
 * Detection Point 22: ByteHook / Dobby / Whale / ShadowHook native hook frameworks
 * Vendors:
 *   - 03_娜迦加固 (libnMg.so): libbytehook.so detection
 *   - 03_娜迦加固 (libxloader.so): dobby & _Z19WInlineHookFunctionPvS_PS_ checks
 */
int check_bytehook_dobby_maps(void)
{
    FILE *fp;
    char line[1024];
    int detected = RISK_CLEAN;

    if (dlsym(RTLD_DEFAULT, "bytehook_hook_single") != NULL ||
        dlsym(RTLD_DEFAULT, "DobbyHook") != NULL ||
        dlsym(RTLD_DEFAULT, "_Z19WInlineHookFunctionPvS_PS_") != NULL ||
        dlsym(RTLD_DEFAULT, "WInlineHookFunction") != NULL ||
        dlsym(RTLD_DEFAULT, "shadowhook_hook_sym_addr") != NULL) {
        return RISK_DETECTED;
    }

    fp = fopen("/proc/self/maps", "r");
    if (fp == NULL) {
        return RISK_ERROR;
    }

    while (fgets(line, (int)sizeof(line), fp) != NULL) {
        size_t i;
        for (i = 0; line[i] != '\0'; ++i) {
            line[i] = (char)tolower((unsigned char)line[i]);
        }
        if (strstr(line, "libbytehook.so") != NULL ||
            strstr(line, "libdobby.so") != NULL ||
            strstr(line, "libshadowhook.so") != NULL ||
            strstr(line, "libwhale.so") != NULL ||
            strstr(line, "libxhook.so") != NULL) {
            detected = RISK_DETECTED;
            break;
        }
    }

    fclose(fp);
    return detected;
}
