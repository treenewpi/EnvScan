#include "risk_checks.h"
#include <ctype.h>
#include <unistd.h>

/*
 * Detection Point 18: Parent process command line debugger/tracer inspection
 * Vendors:
 *   - 01_梆梆加固 (libDexHelper.so): getppid() + /proc/%d/cmdline
 *   - 03_娜迦加固 (libnMg.so): /proc/%d/cmdline check
 */
int check_parent_process_debugger(void)
{
    char path[64];
    char cmdline[256];
    FILE *fp;
    size_t n;
    size_t i;

    snprintf(path, sizeof(path), "/proc/%d/cmdline", (int)getppid());
    fp = fopen(path, "r");
    if (fp == NULL) {
        return RISK_ERROR;
    }

    n = fread(cmdline, 1, sizeof(cmdline) - 1, fp);
    fclose(fp);
    cmdline[n] = '\0';

    for (i = 0; i < n; ++i) {
        if (cmdline[i] == '\0') {
            cmdline[i] = ' ';
        } else {
            cmdline[i] = (char)tolower((unsigned char)cmdline[i]);
        }
    }

    if (strstr(cmdline, "gdb") != NULL ||
        strstr(cmdline, "lldb") != NULL ||
        strstr(cmdline, "strace") != NULL ||
        strstr(cmdline, "ltrace") != NULL ||
        strstr(cmdline, "frida") != NULL ||
        strstr(cmdline, "android_server") != NULL ||
        strstr(cmdline, "ida") != NULL) {
        return RISK_DETECTED;
    }

    return RISK_CLEAN;
}
