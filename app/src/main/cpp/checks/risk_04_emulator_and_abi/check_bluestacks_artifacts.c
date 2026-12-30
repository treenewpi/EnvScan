#include "risk_checks.h"
#include <ctype.h>
#include <stddef.h>
#include <unistd.h>

/*
 * Detection Point 35: BlueStacks emulator files and build.prop signatures
 * Vendors:
 *   - 01_梆梆加固 (libDexHelper.so): "bluestacks" check
 */
int check_bluestacks_artifacts(void)
{
    static const char *const bst_paths[] = {
        "/data/bluestacks.prop",
        "/data/.bluestacks.prop",
        "/data/data/com.bluestacks.appmart",
        "/data/data/com.bluestacks.home",
        "/data/data/com.bluestacks.settings",
        "/system/bin/bstfolderd",
        "/system/lib/hw/gralloc.bst.so"
    };
    FILE *fp;
    char line[512];
    size_t i;

    for (i = 0; i < sizeof(bst_paths) / sizeof(bst_paths[0]); ++i) {
        if (access(bst_paths[i], F_OK) == 0) {
            return RISK_DETECTED;
        }
    }

    fp = fopen("/system/build.prop", "r");
    if (fp != NULL) {
        while (fgets(line, (int)sizeof(line), fp) != NULL) {
            for (i = 0; line[i] != '\0'; ++i) {
                line[i] = (char)tolower((unsigned char)line[i]);
            }
            if (strstr(line, "bluestacks") != NULL) {
                fclose(fp);
                return RISK_DETECTED;
            }
        }
        fclose(fp);
    }

    return RISK_CLEAN;
}
