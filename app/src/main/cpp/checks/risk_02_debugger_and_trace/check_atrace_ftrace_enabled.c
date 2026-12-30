#include "risk_checks.h"
#include <stdlib.h>

/*
 * Detection Point 15: Android atrace / ftrace active tracing detection
 * Vendors:
 *   - 01_梆梆加固 (libDexHelper.so):
 *       debug.atrace.tags.enableflags,
 *       /sys/kernel/debug/tracing/trace_marker,
 *       /sys/kernel/tracing/trace_marker
 */
int check_atrace_ftrace_enabled(void)
{
    char val[128];
    static const char *const tracing_on_paths[] = {
        "/sys/kernel/debug/tracing/tracing_on",
        "/sys/kernel/tracing/tracing_on"
    };
    size_t i;

    RISK_GET_PROP("debug.atrace.tags.enableflags", val, sizeof(val));
    if (val[0] != '\0' && strtoull(val, NULL, 0) != 0ULL) {
        return RISK_DETECTED;
    }

    for (i = 0; i < sizeof(tracing_on_paths) / sizeof(tracing_on_paths[0]); ++i) {
        FILE *fp = fopen(tracing_on_paths[i], "r");
        if (fp != NULL) {
            int ch = fgetc(fp);
            fclose(fp);
            if (ch == '1') {
                return RISK_DETECTED;
            }
        }
    }

    return RISK_CLEAN;
}
