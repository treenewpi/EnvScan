#include "core_probe_support.h"

int probe_fingerprint(char *detail, size_t cap)
{
    char fp[PROP_VALUE_MAX];
    char rel[PROP_VALUE_MAX];
    char cpu[4096];
    ssize_t n;

    cp_init_detail(detail, cap);
    cp_get_prop("ro.build.fingerprint", fp, sizeof(fp));
    cp_get_prop("ro.build.version.release", rel, sizeof(rel));

    cpu[0] = '\0';
    n = cp_read_file_buf("/proc/cpuinfo", cpu, sizeof(cpu));
    if (n > 400) {
        cpu[400] = '\0';
    }

    cp_appendf(detail, cap, "%s %s\n%s",
               fp, rel,
               (n > 0 && cpu[0] != '\0') ? cpu : "cpuinfo empty");
    return CP_CLEAN;
}
