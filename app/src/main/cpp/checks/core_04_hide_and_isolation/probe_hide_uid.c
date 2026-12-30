#include "core_probe_support.h"

static int hide_uid_legal_isolated_appid(int ia)
{
    return ((ia >= 90000 && ia <= 98999) || (ia >= 99000 && ia <= 99999)) ? 1 : 0;
}

int probe_hide_uid(char *detail, size_t cap)
{
    uid_t uid = getuid();
    long uid_raw = cp_svc5(SYS_getuid, 0, 0, 0, 0, 0);
    char st[4096];
    int suid = -1;
    int aid = (int)uid % 100000;
    char se[256];
    int iso_ctx;
    const char *iso;
    int iuid;
    char ise[256];
    char pmaxs[32];
    long pmax;
    int hide_n = 0;
    char found[256];
    int pid;
    int hit = 0;

    if (cp_read_file_buf("/proc/self/status", st, sizeof(st)) > 0) {
        const char *us = strstr(st, "Uid:");
        if (us != NULL) {
            suid = atoi(us + 4);
        }
    }
    (void)cp_read_file_buf("/proc/self/attr/current", se, sizeof(se));
    iso_ctx = (strstr(se, "isolated_app") != NULL) ? 1 : 0;

    cp_init_detail(detail, cap);
    cp_appendf(detail, cap, "uid=%d raw=%ld status_Uid=%d appid=%d se=%s",
               (int)uid, uid_raw, suid, aid, se);

    if (suid >= 0 && (uid_t)suid != uid) {
        hit = 1;
        cp_append(detail, cap, "\ngetuid vs /proc/self/status Uid");
    }
    if (uid_raw >= 0L && uid_raw < 1000000000L && (uid_t)uid_raw != uid) {
        hit = 1;
        cp_append(detail, cap, "\ngetuid libc/raw");
    }
    if (iso_ctx && !hide_uid_legal_isolated_appid(aid)) {
        hit = 1;
        cp_append(detail, cap, "\nisolated_app uid not in 90000-99999");
    }

    iso = cp_isolate_snap();
    iuid = cp_snap_field(iso, "uid");
    (void)cp_snap_str(iso, "se", ise, sizeof(ise));
    if (iuid >= 0) {
        int ia = iuid % 100000;
        int iso_app = (strstr(ise, "isolated_app") != NULL) ? 1 : 0;
        cp_appendf(detail, cap, "\nisolate uid=%d se=%s", iuid, ise);
        if (iso_app && !hide_uid_legal_isolated_appid(ia)) {
            hit = 1;
            cp_append(detail, cap, " isolate isolated_app with illegal uid");
        }
        if (!iso_app && ia >= 90000 && ia <= 98999) {
            hit = 1;
            cp_append(detail, cap, " isolate hide-uid (not isolated_app)");
        }
    }

    (void)cp_read_file_buf("/proc/sys/kernel/pid_max", pmaxs, sizeof(pmaxs));
    pmax = atol(pmaxs);
    if (pmax <= 1L) {
        pmax = 32768L;
    }
    if (pmax > 65535L) {
        pmax = 65535L;
    }

    cp_init_detail(found, sizeof(found));
    for (pid = 1; pid <= (int)pmax; ++pid) {
        char sp[64];
        char body[256];
        int fd;
        ssize_t nr;
        const char *pos;
        int pu;
        int pa;

        snprintf(sp, sizeof(sp), "/proc/%d/status", pid);
        fd = open(sp, O_RDONLY | O_CLOEXEC);
        if (fd < 0) {
            continue;
        }
        nr = read(fd, body, sizeof(body) - 1U);
        close(fd);
        if (nr <= 0) {
            continue;
        }
        body[nr] = '\0';
        pos = strstr(body, "Uid:");
        if (pos == NULL) {
            continue;
        }
        pu = atoi(pos + 4);
        pa = pu % 100000;
        if (pa < 90000 || pa >= 99000) {
            continue;
        }
        if ((uid_t)pu == uid) {
            continue;
        }
        if (iuid >= 0 && pu == iuid) {
            continue;
        }
        ++hide_n;
        if (strlen(found) < 180U) {
            cp_appendf(found, sizeof(found), "%d=%d ", pid, pu);
        }
    }

    if (hide_n > 0) {
        hit = 1;
        cp_appendf(detail, cap, "\nproc hide-uid n=%d %s", hide_n, found);
    }
    if (hit) {
        cp_append(detail, cap, "\nFind Hide Uid");
    }
    return hit ? CP_HIT : CP_CLEAN;
}
