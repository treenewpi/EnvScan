#include "risk_checks.h"
#include <ctype.h>

/*
 * Detection Point 70: ActivityThread Instrumentation / LoadedApk ClassLoader & VirtualApp DEX injection check
 * Vendors:
 *   - 02_爱加密   (libexec.so @ 0x6a6b8, 0x740e0, 0x768f0, 0x7b668):
 *     mInstrumentation, LoadedApk.mClassLoader, InMemoryDexClassLoader, jproxyClassLoader
 *   - 01_梆梆加固 (libDexHelper.so @ 0x100590):
 *     dalvik/system/InMemoryDexClassLoader, makeInMemoryDexElements
 */
int check_instrumentation_and_classloader_tamper(void)
{
    static const char *const container_tokens[] = {
        "io.va.exposed",
        "com.lbe.parallel",
        "com.excean.dualaid",
        "com.ludashi.dualspace",
        "virtualxposed",
        "libva++",
        "libva-native.so",
        "libsandvbox.so",
        "libvbox.so",
        "/data/local/tmp/classes.dex"
    };
    FILE *cmd_fp;
    FILE *maps_fp;
    char self_pkg[128];
    char line[1024];
    size_t n = 0U;

    self_pkg[0] = '\0';
    cmd_fp = fopen("/proc/self/cmdline", "rb");
    if (cmd_fp != NULL) {
        n = fread(self_pkg, 1U, sizeof(self_pkg) - 1U, cmd_fp);
        fclose(cmd_fp);
        self_pkg[n] = '\0';
        {
            char *colon = strchr(self_pkg, ':');
            if (colon != NULL) {
                *colon = '\0';
            }
        }
    }

    maps_fp = fopen("/proc/self/maps", "r");
    if (maps_fp == NULL) {
        return RISK_ERROR;
    }

    while (fgets(line, (int)sizeof(line), maps_fp) != NULL) {
        char lower[1024];
        size_t i;

        for (i = 0; line[i] != '\0' && i + 1U < sizeof(lower); ++i) {
            lower[i] = (char)tolower((unsigned char)line[i]);
        }
        lower[i] = '\0';

        for (i = 0; i < sizeof(container_tokens) / sizeof(container_tokens[0]); ++i) {
            if (strstr(lower, container_tokens[i]) != NULL) {
                fclose(maps_fp);
                return RISK_DETECTED;
            }
        }

        /* Detect foreign package DEX/APK injected from another /data/user/0/<other_pkg>/ */
        if (self_pkg[0] != '\0' && strchr(self_pkg, '.') != NULL) {
            const char *u0 = strstr(line, "/data/user/0/");
            if (u0 == NULL) {
                u0 = strstr(line, "/data/data/");
            }
            if (u0 != NULL &&
                (strstr(line, ".dex") != NULL || strstr(line, ".apk") != NULL ||
                 strstr(line, ".so") != NULL)) {
                const char *pkg_start = (strncmp(u0, "/data/user/0/", 13) == 0)
                                      ? (u0 + 13)
                                      : (u0 + 11);
                const char *slash = strchr(pkg_start, '/');
                if (slash != NULL) {
                    size_t plen = (size_t)(slash - pkg_start);
                    if (plen > 3U &&
                        (strlen(self_pkg) != plen ||
                         strncmp(pkg_start, self_pkg, plen) != 0) &&
                        strncmp(pkg_start, "com.google.android.gms", plen) != 0 &&
                        strncmp(pkg_start, "com.google.android.webview", plen) != 0 &&
                        strncmp(pkg_start, "com.android.webview", plen) != 0) {
                        fclose(maps_fp);
                        return RISK_DETECTED;
                    }
                }
            }
        }
    }

    fclose(maps_fp);
    return RISK_CLEAN;
}
