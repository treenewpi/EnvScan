#include "risk_checks.h"
#include <stddef.h>
#include <unistd.h>

/*
 * Detection Point 52: Root & Hook Manager App Packages (Magisk Delta / KernelSU / LSPosed)
 * Vendors:
 *   - 01_梆梆加固 (libbangcle_risk.so):
 *       checkMagiskDeltaRiskStatus, INSTALLED_PACKAGES, getPackageListByShell
 */
int check_root_hook_manager_packages(void)
{
    static const char *const pkg_dirs[] = {
        "/data/data/com.topjohnwu.magisk",
        "/data/data/io.github.vvb2060.magisk",     /* Magisk Delta / Kitsune */
        "/data/data/io.github.huskydg.magisk",     /* Magisk Delta / Kitsune Mask */
        "/data/data/me.weishu.kernelsu",           /* KernelSU */
        "/data/data/me.bmax.apatch",               /* APatch */
        "/data/data/eu.chainfire.supersu",
        "/data/data/com.noshufou.android.su",
        "/data/data/com.kingroot.kinguser",
        "/data/data/org.lsposed.manager",
        "/data/data/org.meowcat.edxposed.manager",
        "/data/data/de.robv.android.xposed.installer",
        "/data/user_de/0/com.topjohnwu.magisk",
        "/data/user_de/0/io.github.vvb2060.magisk",
        "/data/user_de/0/me.weishu.kernelsu",
        "/data/user_de/0/org.lsposed.manager"
    };
    size_t i;

    for (i = 0; i < sizeof(pkg_dirs) / sizeof(pkg_dirs[0]); ++i) {
        if (access(pkg_dirs[i], F_OK) == 0) {
            return RISK_DETECTED;
        }
    }
    return RISK_CLEAN;
}
