#include "core_probe_support.h"

int probe_app_launch(char *detail, size_t cap)
{
    char cmd[256];
    ssize_t n = cp_read_file_buf("/proc/self/cmdline", cmd, sizeof(cmd));

    cp_init_detail(detail, cap);
    cp_appendf(detail, cap, "cmdline=%s", (n <= 0 || cmd[0] == '\0') ? "?" : cmd);
    return CP_CLEAN;
}
