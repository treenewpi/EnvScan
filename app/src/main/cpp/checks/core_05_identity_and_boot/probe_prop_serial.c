#include "core_probe_support.h"

typedef struct {
    uint32_t serial;
    char val[92];
    int ok;
} PropSer;

#ifdef __ANDROID__
extern void __system_property_read_callback(
    const prop_info *pi,
    void (*callback)(void *cookie, const char *name, const char *value, uint32_t serial),
    void *cookie) __attribute__((weak));

static void prop_ser_cb(void *cookie, const char *name, const char *value, uint32_t serial)
{
    PropSer *s = (PropSer *)cookie;
    (void)name;
    s->serial = serial;
    s->ok = 1;
    if (value != NULL) {
        size_t n = strlen(value);
        if (n > 91U) {
            n = 91U;
        }
        memcpy(s->val, value, n);
        s->val[n] = '\0';
    } else {
        s->val[0] = '\0';
    }
}
#endif

static int read_prop_serial(const char *key, PropSer *out)
{
    if (out != NULL) {
        memset(out, 0, sizeof(*out));
    }
    if (key == NULL || out == NULL) {
        return 0;
    }
#ifdef __ANDROID__
    if (__system_property_read_callback == NULL) {
        return 0;
    }
    {
        const prop_info *pi = __system_property_find(key);
        if (pi == NULL) {
            return 0;
        }
        __system_property_read_callback(pi, prop_ser_cb, out);
        return out->ok;
    }
#else
    return 0;
#endif
}

int probe_prop_serial(char *detail, size_t cap)
{
    static const char *const keys[] = {
        "ro.boot.flash.locked",
        "ro.boot.vbmeta.device_state",
        "ro.boot.verifiedbootstate",
        "vendor.boot.vbmeta.device_state",
        "vendor.boot.verifiedbootstate",
        "ro.build.fingerprint",
        "ro.build.tags",
        "ro.debuggable",
        NULL
    };
    static const char *const gpkeys[] = {
        "ro.build.fingerprint",
        "ro.boot.flash.locked",
        "ro.boot.verifiedbootstate",
        "ro.boot.vbmeta.device_state",
        NULL
    };
    DIR *dir;
    char rp_detail[CP_DETAIL_CAP];
    int i;
    int hit = 0;

    cp_init_detail(detail, cap);

    for (i = 0; keys[i] != NULL; ++i) {
        PropSer s;
        uint32_t pi_serial;
        if (!read_prop_serial(keys[i], &s)) {
            cp_appendf(detail, cap, "%s unreadable\n", keys[i]);
            continue;
        }
        pi_serial = s.serial;
#ifdef __ANDROID__
        {
            const prop_info *pi = __system_property_find(keys[i]);
            if (pi != NULL) {
                memcpy(&pi_serial, pi, 4U);
            }
        }
#endif
        cp_appendf(detail, cap, "%s serial=0x%x pi=0x%x slen=%u val=%s\n",
                   keys[i], s.serial, pi_serial, s.serial >> 24, s.val);
        if (cp_prop_serial_abnormal(s.serial, s.val) ||
            cp_prop_serial_abnormal(pi_serial, s.val) ||
            pi_serial != s.serial) {
            hit = 1;
            cp_appendf(detail, cap, "Abnormal prop serial for: %s\n", keys[i]);
        }
    }

    errno = 0;
    dir = opendir("/dev/__properties__");
    if (dir == NULL) {
        cp_appendf(detail, cap, "/dev/__properties__ unreadable errno=%d\n", errno);
    } else {
        int areas = 0;
        int holes = 0;
        int remains = 0;
        int active = 0;
        struct dirent *de;

        while ((de = readdir(dir)) != NULL) {
            char path[320];
            struct stat st;
            int fd;
            size_t sz;
            void *mm;
            CpPropAreaWalk w;

            if (de->d_name[0] == '.') {
                continue;
            }
            snprintf(path, sizeof(path), "/dev/__properties__/%s", de->d_name);
            memset(&st, 0, sizeof(st));
            if (stat(path, &st) != 0) {
                continue;
            }
            if ((st.st_mode & 0222) != 0) {
                hit = 1;
                cp_appendf(detail, cap, "Abnormal permission for prop area: %s mode=0%o\n",
                           de->d_name, (unsigned int)(st.st_mode & 0777));
            }
            if (!S_ISREG(st.st_mode) || st.st_size < 128 || st.st_size > (off_t)(2U << 20)) {
                continue;
            }
            fd = open(path, O_RDONLY | O_CLOEXEC);
            if (fd < 0) {
                continue;
            }
            sz = (size_t)st.st_size;
            mm = mmap(NULL, sz, PROT_READ, MAP_SHARED, fd, 0);
            close(fd);
            if (mm == MAP_FAILED) {
                continue;
            }

            (void)cp_walk_prop_area((const uint8_t *)mm, sz, &w);
            if (w.valid) {
                areas++;
                active += w.active;
                if (w.hole) {
                    holes++;
                    hit = 1;
                    cp_appendf(detail, cap, "Found hole in prop area: %s\n", de->d_name);
                }
                if (w.remains) {
                    remains++;
                    hit = 1;
                    cp_appendf(detail, cap, "Abnormal prop remains for: %s\n", de->d_name);
                }
                for (i = 0; keys[i] != NULL; ++i) {
                    uint32_t raw = 0U;
                    char val[92];
                    PropSer s;
                    int cb;

                    memset(val, 0, sizeof(val));
                    if (!cp_prop_area_lookup((const uint8_t *)mm, sz, keys[i], &raw, val, sizeof(val))) {
                        continue;
                    }
                    cb = read_prop_serial(keys[i], &s);
                    if (cp_prop_serial_abnormal(raw, val)) {
                        hit = 1;
                        cp_appendf(detail, cap, "Abnormal prop serial for: %s (mmap)\n", keys[i]);
                    }
                    if (cb && (raw != s.serial || strcmp(val, s.val) != 0)) {
                        hit = 1;
                        cp_appendf(detail, cap,
                                   "Abnormal prop serial for: %s mmap=0x%x val=%s cb=0x%x val=%s\n",
                                   keys[i], raw, val, s.serial, s.val);
                    }
                }
            }
            (void)munmap(mm, sz);
        }
        closedir(dir);
        cp_appendf(detail, cap, "activeEntries=%d areas=%d holes=%d remains=%d\n",
                   active, areas, holes, remains);
    }

    cp_init_detail(rp_detail, sizeof(rp_detail));
    if (probe_resetprop(rp_detail, sizeof(rp_detail)) == CP_HIT) {
        hit = 1;
        cp_appendf(detail, cap, "%s\n", rp_detail);
    }

    for (i = 0; gpkeys[i] != NULL; ++i) {
        char a[PROP_VALUE_MAX];
        char cmd[128];
        char b[256];

        cp_get_prop(gpkeys[i], a, sizeof(a));
        snprintf(cmd, sizeof(cmd), "getprop %s", gpkeys[i]);
        cp_popen_str(cmd, b, sizeof(b));
        cp_trim_right(b);
        if (strncmp(b, "popen", 5) == 0 || strstr(b, "skip isolate") != NULL) {
            continue;
        }
        if (a[0] != '\0' && b[0] != '\0' && strcmp(a, b) != 0) {
            hit = 1;
            cp_appendf(detail, cap, "getprop vs sys_prop %s sys=%.60s popen=%.60s\n",
                       gpkeys[i], a, b);
        }
    }

    if (detail != NULL && cap > 0U && detail[0] == '\0') {
        cp_set_str(detail, cap, "prop serial ok");
    }
    if (hit) {
        cp_append(detail, cap, "Find Prop Modify Mark");
    }
    return hit ? CP_HIT : CP_CLEAN;
}
