#include "core_probe_support.h"

int probe_vpn(char *detail, size_t cap)
{
    DIR *d;
    int hit = 0;

    cp_init_detail(detail, cap);
    if (cp_path_visible("/sys/class/net/tun0")) {
        hit = 1;
        cp_append(detail, cap, "tun0 ");
    }
    if (cp_path_visible("/sys/class/net/ppp0")) {
        hit = 1;
        cp_append(detail, cap, "ppp0 ");
    }

    d = opendir("/sys/class/net");
    if (d != NULL) {
        struct dirent *e;
        while ((e = readdir(d)) != NULL) {
            if (strncmp(e->d_name, "tun", 3) == 0 || strncmp(e->d_name, "ppp", 3) == 0) {
                hit = 1;
                if (detail == NULL || strstr(detail, e->d_name) == NULL) {
                    cp_appendf(detail, cap, "%s ", e->d_name);
                }
            }
        }
        closedir(d);
    }

    if (!hit) {
        cp_set_str(detail, cap, "no tun/ppp");
    }
    return hit ? CP_HIT : CP_CLEAN;
}
