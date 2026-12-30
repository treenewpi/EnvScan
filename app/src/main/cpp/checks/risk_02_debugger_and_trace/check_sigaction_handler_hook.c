#include "risk_checks.h"
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>

/*
 * Detection Point 67: Signal handler hijacking check (SIGTRAP / SIGILL / SIGSEGV)
 * Vendors:
 *   - 02_爱加密 (libexec.so @ 0x106208..0x106270):
 *     Queries sigaction / sigaction64 and cross-checks handler PC against
 *     /proc/self/maps to detect Frida GumExceptor / Stalker / breakpoint hooks.
 */
int check_sigaction_handler_hook(void)
{
    static const int sigs[3] = { SIGTRAP, SIGILL, SIGSEGV };
    FILE *test_maps = fopen("/proc/self/maps", "r");
    size_t s;

    if (test_maps == NULL) {
        return RISK_ERROR;
    }
    fclose(test_maps);

    for (s = 0; s < sizeof(sigs) / sizeof(sigs[0]); ++s) {
        struct sigaction sa;
        uintptr_t handler_pc = 0U;
        FILE *fp;
        char line[1024];
        int found_region = 0;

        memset(&sa, 0, sizeof(sa));
        if (sigaction(sigs[s], NULL, &sa) != 0) {
            continue;
        }
        if ((sa.sa_flags & SA_SIGINFO) != 0) {
            if (sa.sa_sigaction == NULL) {
                continue;
            }
            memcpy(&handler_pc, &sa.sa_sigaction, sizeof(handler_pc));
        } else {
            if (sa.sa_handler == SIG_DFL || sa.sa_handler == SIG_IGN ||
                sa.sa_handler == NULL) {
                continue;
            }
            memcpy(&handler_pc, &sa.sa_handler, sizeof(handler_pc));
        }
        if (handler_pc == 0U) {
            continue;
        }

        fp = fopen("/proc/self/maps", "r");
        if (fp == NULL) {
            continue;
        }
        while (fgets(line, (int)sizeof(line), fp) != NULL) {
            char *dash = strchr(line, '-');
            char *endp = NULL;
            unsigned long long lo;
            unsigned long long hi;
            const char *path_col;

            if (dash == NULL) {
                continue;
            }
            lo = strtoull(line, &endp, 16);
            if (endp != dash) {
                continue;
            }
            hi = strtoull(dash + 1, &endp, 16);
            if ((unsigned long long)handler_pc < lo ||
                (unsigned long long)handler_pc >= hi) {
                continue;
            }

            found_region = 1;
            path_col = strchr(line, '/');
            if (path_col == NULL) {
                /* Anonymous executable slab handling SIGTRAP/SIGILL/SIGSEGV */
                fclose(fp);
                return RISK_DETECTED;
            }
            if (strstr(path_col, "frida") != NULL ||
                strstr(path_col, "gum") != NULL ||
                strstr(path_col, "gadget") != NULL ||
                strstr(path_col, "substrate") != NULL ||
                strstr(path_col, "dobby") != NULL ||
                strstr(path_col, "sandhook") != NULL ||
                strstr(path_col, "/data/local/tmp/") != NULL ||
                (sigs[s] == SIGTRAP &&
                 strncmp(path_col, "/system/", 8) != 0 &&
                 strncmp(path_col, "/apex/", 6) != 0 &&
                 strncmp(path_col, "/vendor/", 8) != 0)) {
                fclose(fp);
                return RISK_DETECTED;
            }
            break;
        }
        fclose(fp);

        if (!found_region) {
            return RISK_DETECTED;
        }
    }

    return RISK_CLEAN;
}
