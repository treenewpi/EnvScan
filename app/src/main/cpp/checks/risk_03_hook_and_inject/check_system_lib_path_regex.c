#include "risk_checks.h"
#include <regex.h>

/*
 * Detection Point 27: POSIX regex verification of core Android system library paths
 * Vendors:
 *   - 01_梆梆加固 (libDexHelper.so):
 *       regcomp/regexec validating libart.so, libartbase.so, libperfetto_hprof.so,
 *       libandroid_runtime.so, libbinder.so, libcutils.so, libutils.so originate
 *       strictly from ^/(system|apex)/ and not redirected sandbox/hook paths.
 */
int check_system_lib_path_regex(void)
{
    static const char *const core_libs[] = {
        "/libart.so",
        "/libartbase.so",
        "/libperfetto_hprof.so",
        "/libandroid_runtime.so",
        "/libbinder.so",
        "/libcutils.so",
        "/libutils.so"
    };
    FILE *fp = fopen("/proc/self/maps", "r");
    regex_t trusted_re;
    char line[1024];
    int detected = RISK_CLEAN;

    if (fp == NULL) {
        return RISK_ERROR;
    }
    if (regcomp(&trusted_re,
                "^/(system|apex|system_ext)/.*/lib(art|artbase|perfetto_hprof|"
                "android_runtime|binder|cutils|utils)\\.so$",
                REG_EXTENDED | REG_NOSUB) != 0) {
        fclose(fp);
        return RISK_ERROR;
    }

    while (fgets(line, (int)sizeof(line), fp) != NULL) {
        char *slash = strchr(line, '/');
        size_t i;
        if (slash == NULL) {
            continue;
        }
        slash[strcspn(slash, " \t\r\n")] = '\0';
        for (i = 0; i < sizeof(core_libs) / sizeof(core_libs[0]); ++i) {
            size_t plen = strlen(slash);
            size_t llen = strlen(core_libs[i]);
            if (plen >= llen && strcmp(slash + plen - llen, core_libs[i]) == 0) {
                if (regexec(&trusted_re, slash, 0, NULL, 0) != 0) {
                    detected = RISK_DETECTED;
                }
                break;
            }
        }
        if (detected == RISK_DETECTED) {
            break;
        }
    }

    regfree(&trusted_re);
    fclose(fp);
    return detected;
}
