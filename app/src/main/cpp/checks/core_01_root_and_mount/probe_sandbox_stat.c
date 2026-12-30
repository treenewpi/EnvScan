#include "core_probe_support.h"

static int covering_mount(const char *path, const char *mi, unsigned int *maj, unsigned int *minv)
{
    size_t best = 0U;
    unsigned int bm = 0U;
    unsigned int bn = 0U;
    const char *sp;
    size_t plen;

    if (path == NULL || mi == NULL) {
        return 0;
    }
    plen = strlen(path);
    sp = mi;
    while (*sp != '\0') {
        const char *nl = strchr(sp, '\n');
        size_t len = (nl != NULL) ? (size_t)(nl - sp) : strlen(sp);
        char line[768];
        unsigned int m = 0U;
        unsigned int n = 0U;

        if (len >= sizeof(line)) {
            len = sizeof(line) - 1U;
        }
        memcpy(line, sp, len);
        line[len] = '\0';

        if (sscanf(line, "%*d %*d %u:%u", &m, &n) >= 2) {
            int field = 0;
            char mp[256];
            const char *p = line;
            mp[0] = '\0';
            while (*p != '\0') {
                const char *s;
                while (*p == ' ') {
                    ++p;
                }
                s = p;
                while (*p != '\0' && *p != ' ') {
                    ++p;
                }
                if (field == 4) {
                    size_t fl = (size_t)(p - s);
                    if (fl >= sizeof(mp)) {
                        fl = sizeof(mp) - 1U;
                    }
                    memcpy(mp, s, fl);
                    mp[fl] = '\0';
                    break;
                }
                ++field;
                if (*p != '\0') {
                    ++p;
                }
            }
            if (mp[0] != '\0') {
                size_t mpl = strlen(mp);
                int match = (strcmp(path, mp) == 0) ||
                            (plen > mpl && strncmp(path, mp, mpl) == 0 &&
                             (strcmp(mp, "/") == 0 || path[mpl] == '/'));
                if (match && mpl >= best) {
                    best = mpl;
                    bm = m;
                    bn = n;
                }
            }
        }
        if (nl == NULL) {
            break;
        }
        sp = nl + 1;
    }

    if (best == 0U) {
        return 0;
    }
    *maj = bm;
    *minv = bn;
    return 1;
}

int probe_sandbox_stat(char *detail, size_t cap)
{
    char cmd[256];
    char paths[2][384];
    int path_cnt = 0;
    char *mi;
    int mismatch = 0;
    int checked = 0;
    int i;

    cp_init_detail(detail, cap);
    memset(cmd, 0, sizeof(cmd));
    (void)cp_read_file_buf("/proc/self/cmdline", cmd, sizeof(cmd));

    if (cmd[0] != '\0' && strchr(cmd, '/') == NULL && strchr(cmd, ':') == NULL) {
        snprintf(paths[0], sizeof(paths[0]), "/data/user/0/%s", cmd);
        snprintf(paths[1], sizeof(paths[1]), "/data/data/%s", cmd);
        path_cnt = 2;
    }

    mi = cp_read_file_alloc("/proc/self/mountinfo", 1024U * 1024U, NULL);
    for (i = 0; i < path_cnt; ++i) {
        struct stat st;
        unsigned int sm;
        unsigned int sn;
        unsigned int mm = 0U;
        unsigned int mn = 0U;
        int cov;

        memset(&st, 0, sizeof(st));
        if (stat(paths[i], &st) != 0) {
            continue;
        }
        ++checked;
        sm = (unsigned int)major(st.st_dev);
        sn = (unsigned int)minor(st.st_dev);
        cov = (mi != NULL) ? covering_mount(paths[i], mi, &mm, &mn) : 0;
        cp_appendf(detail, cap, "%s stat=%u:%u mountinfo=%s%u:%u\n",
                   paths[i], sm, sn, cov ? "" : "none/", mm, mn);
        if (mi != NULL && mi[0] != '\0' && (!cov || sm != mm || sn != mn)) {
            ++mismatch;
            cp_append(detail, cap,
                      "STAT/MOUNT INCONSISTENCY: app sandbox dir stat disagrees with mountinfo (spoof/redirect)\n");
        }
    }
    if (mi != NULL) {
        free(mi);
    }

    if (checked == 0) {
        cp_set_str(detail, cap, "stat failed");
        return CP_NA;
    }
    return (mismatch > 0) ? CP_HIT : CP_CLEAN;
}
