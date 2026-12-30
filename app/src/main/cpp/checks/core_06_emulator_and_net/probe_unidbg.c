#include "core_probe_support.h"

int probe_unidbg(char *detail, size_t cap)
{
    char *maps;
    char cpu[2049];
    ssize_t cpu_n;
    long nproc;
    char hw[PROP_VALUE_MAX];
    unsigned long aux;
    int hit = 0;

    cp_init_detail(detail, cap);
    maps = cp_read_file_alloc("/proc/self/maps", 1024U * 1024U, NULL);
    cpu[0] = '\0';
    cpu_n = cp_read_file_buf("/proc/cpuinfo", cpu, sizeof(cpu));

    if (maps != NULL && strstr(maps, "unidbg") != NULL) {
        hit = 1;
        cp_append(detail, cap, "maps unidbg\n");
    }
    free(maps);

    if (cpu_n <= 0 || cpu[0] == '\0') {
        hit = 1;
        cp_append(detail, cap, "empty cpuinfo\n");
    }
    if (!cp_path_visible("/sys/devices/system/cpu")) {
        hit = 1;
        cp_append(detail, cap, "no cpu sysfs\n");
    }
    if (!cp_path_visible("/proc/self/fd")) {
        hit = 1;
        cp_append(detail, cap, "no /proc/self/fd\n");
    }

    nproc = sysconf(_SC_NPROCESSORS_CONF);
    cp_get_prop("ro.hardware", hw, sizeof(hw));
    if (strstr(hw, "unidbg") != NULL || strstr(hw, "goldfish") != NULL) {
        hit = 1;
        cp_appendf(detail, cap, "hw=%s\n", hw);
    }

    aux = getauxval(AT_RANDOM);
    if (aux == 0UL) {
        hit = 1;
        cp_append(detail, cap, "AT_RANDOM=0\n");
    }

    if (!hit) {
        cp_appendf(detail, cap, "nproc=%ld hw=%s no unidbg marks", nproc, hw);
    }
    return hit ? CP_HIT : CP_CLEAN;
}
