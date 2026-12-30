#include "core_probe_support.h"

int probe_others_process(char *detail, size_t cap)
{
    DIR *d;
    struct dirent *e;
    int hits = 0;
    char names[256];

    cp_init_detail(detail, cap);
    cp_init_detail(names, sizeof(names));

    d = opendir("/proc");
    if (d == NULL) {
        cp_set_str(detail, cap, "/proc unreadable");
        return CP_NA;
    }

    while ((e = readdir(d)) != NULL) {
        char path[64];
        char cmd[128];
        ssize_t n;
        ssize_t k;

        if (e->d_name[0] < '1' || e->d_name[0] > '9') {
            continue;
        }
        snprintf(path, sizeof(path), "/proc/%s/cmdline", e->d_name);
        n = cp_read_file_buf(path, cmd, sizeof(cmd));
        if (n <= 0) {
            continue;
        }
        for (k = 0; k < n; ++k) {
            if (cmd[k] == '\0') {
                cmd[k] = ' ';
            }
        }
        cp_trim_right(cmd);
        if (strstr(cmd, "magisk") != NULL || strstr(cmd, "ksud") != NULL ||
            strstr(cmd, "apatch") != NULL || strstr(cmd, "zygisk") != NULL) {
            ++hits;
            if (strlen(names) < 200U) {
                cp_appendf(names, sizeof(names), "%s ", cmd);
            }
        }
    }
    closedir(d);

    if (hits > 0) {
        cp_appendf(detail, cap, "Find Others Process %s", names);
        return CP_HIT;
    }
    cp_set_str(detail, cap, "no extra root processes");
    return CP_CLEAN;
}
