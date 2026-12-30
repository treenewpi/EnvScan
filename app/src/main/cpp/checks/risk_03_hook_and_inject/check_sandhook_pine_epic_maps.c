#include "risk_checks.h"
#include <ctype.h>

/*
 * Detection Point 69: ART Java-method hook engine check (SandHook/Pine/Epic/Whale/YAHFA/TaiChi)
 * Vendors:
 *   - 02_爱加密   (libexec.so @ 0xfd608, 0x108080): ART method hook & stack frame check
 *   - 03_娜迦加固 (libxloader.so): WInlineHookFunction / ART hook libraries
 *   - 01_梆梆加固 (libbangcle_risk.so): is_risk_frame Java hook framework check
 */
int check_sandhook_pine_epic_maps(void)
{
    static const char *const hook_syms[] = {
        "SandHook_hookMethod",
        "PineSetAndroidVersion",
        "yahfa_init",
        "epic_hook"
    };
    static const char *const map_tokens[] = {
        "libsandhook",
        "sandhook",
        "libpine.so",
        "top.canyie.pine",
        "libepic.so",
        "me.weishu.epic",
        "libwhale.so",
        "libyahfa.so",
        "me.weishu.exp",
        "taichi",
        "libalihook.so"
    };
    FILE *fp;
    char line[1024];
    size_t i;

    for (i = 0; i < sizeof(hook_syms) / sizeof(hook_syms[0]); ++i) {
        if (dlsym(RTLD_DEFAULT, hook_syms[i]) != NULL) {
            return RISK_DETECTED;
        }
    }

    fp = fopen("/proc/self/maps", "r");
    if (fp == NULL) {
        return RISK_ERROR;
    }

    while (fgets(line, (int)sizeof(line), fp) != NULL) {
        char lower[1024];
        size_t k;

        for (k = 0; line[k] != '\0' && k + 1U < sizeof(lower); ++k) {
            lower[k] = (char)tolower((unsigned char)line[k]);
        }
        lower[k] = '\0';

        for (i = 0; i < sizeof(map_tokens) / sizeof(map_tokens[0]); ++i) {
            if (strstr(lower, map_tokens[i]) != NULL) {
                fclose(fp);
                return RISK_DETECTED;
            }
        }
    }

    fclose(fp);
    return RISK_CLEAN;
}
