#include "core_probe_support.h"

static int parse_anchor_dev(const char *pack, const char *key, unsigned int *maj, unsigned int *minv)
{
    const char *pos;
    unsigned int id = 0U;
    unsigned int m = 0U;
    unsigned int n = 0U;

    if (pack == NULL || key == NULL) {
        return 0;
    }
    pos = strstr(pack, key);
    if (pos == NULL) {
        return 0;
    }
    if (sscanf(pos + strlen(key), "%u|%u:%u", &id, &m, &n) < 3) {
        return 0;
    }
    *maj = m;
    *minv = n;
    return 1;
}

int probe_mount_ns(char *detail, size_t cap)
{
    static const char *const keys[] = { "apex=", "system=", "vendor=", NULL };
    char main_pack[384];
    const char *iso;
    const char *ip;
    char iso_slice[256];
    int drift = 0;
    int i;

    cp_init_detail(detail, cap);
    cp_mount_ns_pack(main_pack, sizeof(main_pack));
    iso = cp_isolate_snap();

    iso_slice[0] = '\0';
    if (iso != NULL && iso[0] != '\0') {
        ip = strstr(iso, "ns=");
        if (ip != NULL) {
            size_t sl = strlen(ip);
            if (sl > 240U) {
                sl = 240U;
            }
            memcpy(iso_slice, ip, sl);
            iso_slice[sl] = '\0';
        } else {
            size_t sl = strlen(iso);
            if (sl > 180U) {
                sl = 180U;
            }
            memcpy(iso_slice, iso, sl);
            iso_slice[sl] = '\0';
        }
    }

    cp_appendf(detail, cap, "main=%s\nisolated=%s\n", main_pack, iso_slice);

    if (iso == NULL || iso[0] == '\0' || strstr(iso, "timeout") != NULL || strstr(iso, "bind_fail") != NULL) {
        cp_append(detail, cap, "Mount Namespace Drift Unavailable");
        return CP_NA;
    }

    for (i = 0; keys[i] != NULL; ++i) {
        unsigned int mm = 0U;
        unsigned int mn = 0U;
        unsigned int im = 0U;
        unsigned int in = 0U;
        int a = parse_anchor_dev(main_pack, keys[i], &mm, &mn);
        int b = parse_anchor_dev(iso, keys[i], &im, &in);
        if (a && b && (mm != im || mn != in)) {
            drift = 1;
            cp_appendf(detail, cap, "%s main=%u:%u isolated=%u:%u\n", keys[i], mm, mn, im, in);
        }
    }

    if (drift) {
        cp_append(detail, cap,
                  "Main process and isolated process have different mount anchors.\nMount Namespace Anchor Drift");
        return CP_HIT;
    }

    cp_append(detail, cap, "Mount Namespace Drift Clean");
    return CP_CLEAN;
}
