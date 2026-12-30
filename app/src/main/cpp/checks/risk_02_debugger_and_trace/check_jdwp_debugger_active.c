#include "risk_checks.h"
#include <stdbool.h>

/*
 * Detection Point 54: ART / Dalvik JDWP Java debugger active connection check
 * Vendors:
 *   - 01_梆梆加固 (libDexHelper.so): android/os/Debug
 *   - 02_爱加密   (libexec.so): dalvik/system/VMDebug.isDebuggerConnected
 *   - 03_娜迦加固 (libxloader.so): dalvik/system/VMDebug.isDebuggerConnected
 */
int check_jdwp_debugger_active(void)
{
    typedef bool (*art_is_dbg_fn)(void);
    void *sym = dlsym(RTLD_DEFAULT, "_ZN3art3Dbg16IsDebuggerActiveEv");
    FILE *fp;
    char line[512];

    if (sym != NULL) {
        art_is_dbg_fn fn = (art_is_dbg_fn)0;
        memcpy(&fn, &sym, sizeof(fn));
        if (fn()) {
            return RISK_DETECTED;
        }
    }

    /* Inspect /proc/self/maps for loaded JDWP transport agents */
    fp = fopen("/proc/self/maps", "r");
    if (fp == NULL) {
        return (sym != NULL) ? RISK_CLEAN : RISK_ERROR;
    }
    while (fgets(line, (int)sizeof(line), fp) != NULL) {
        if (strstr(line, "libjdwp.so") != NULL ||
            strstr(line, "libdt_socket.so") != NULL) {
            fclose(fp);
            return RISK_DETECTED;
        }
    }
    fclose(fp);

    return RISK_CLEAN;
}
