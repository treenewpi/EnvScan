#include "core_probe_support.h"

int probe_apexd_boot(char *detail, size_t cap)
{
    char boot[PROP_VALUE_MAX];
    char zyg[PROP_VALUE_MAX];
    char svc[PROP_VALUE_MAX];
    char dap[PROP_VALUE_MAX];
    char upd[PROP_VALUE_MAX];
    int hit;

    cp_init_detail(detail, cap);
    cp_get_prop("ro.boottime.apexd", boot, sizeof(boot));
    cp_get_prop("ro.boottime.zygote", zyg, sizeof(zyg));
    cp_get_prop("init.svc.apexd", svc, sizeof(svc));
    cp_get_prop("Dapexd.status", dap, sizeof(dap));
    cp_get_prop("ro.apex.updatable", upd, sizeof(upd));

    hit = (boot[0] != '\0' || dap[0] != '\0') ? 1 : 0;

    cp_appendf(detail, cap,
               "%s init.svc.apexd=%s zygote=%s Dapexd.status=%s updatable=%s",
               (boot[0] == '\0') ? "ro.boottime.apexd=" : boot,
               svc, zyg,
               (dap[0] == '\0') ? "-" : dap,
               upd);
    if (hit) {
        cp_append(detail, cap, "\nFind Apexd Boot Time");
    } else {
        cp_append(detail, cap, "\nno apexd boottime");
    }
    return hit ? CP_HIT : CP_CLEAN;
}
