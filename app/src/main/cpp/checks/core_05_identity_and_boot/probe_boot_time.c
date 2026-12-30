#include "core_probe_support.h"

static double read_uptime_sec(void)
{
    const double k_max = 10.0 * 365.0 * 24.0 * 3600.0;
    struct timespec bt;
    struct sysinfo si;
    char up[128];
    double u = -1.0;

    memset(&bt, 0, sizeof(bt));
    if (clock_gettime(CLOCK_BOOTTIME, &bt) == 0) {
        u = (double)bt.tv_sec + (double)bt.tv_nsec / 1e9;
        if (u >= 0.0 && u < k_max) {
            return u;
        }
    }
    memset(&bt, 0, sizeof(bt));
    if (clock_gettime(CLOCK_MONOTONIC, &bt) == 0) {
        u = (double)bt.tv_sec + (double)bt.tv_nsec / 1e9;
        if (u >= 0.0 && u < k_max) {
            return u;
        }
    }
    memset(&si, 0, sizeof(si));
    if (sysinfo(&si) == 0 && si.uptime > 0 && (double)si.uptime < k_max) {
        return (double)si.uptime;
    }
    up[0] = '\0';
    if (cp_read_file_buf("/proc/uptime", up, sizeof(up)) > 0) {
        u = -1.0;
        if (sscanf(up, "%lf", &u) == 1 && u >= 0.0 && u < k_max) {
            return u;
        }
    }
    return -1.0;
}

int probe_boot_time(char *detail, size_t cap)
{
    const double k_max_uptime = 10.0 * 365.0 * 24.0 * 3600.0;
    char stat_buf[4096];
    const char *pos;
    int64_t btime = 0;
    double uptime;
    struct timespec ts;
    int64_t now = 0;
    int clocks_ok;
    int64_t derived = 0;
    int64_t delta = -1;
    char first[PROP_VALUE_MAX];
    int hit;

    cp_init_detail(detail, cap);
    stat_buf[0] = '\0';
    (void)cp_read_file_buf("/proc/stat", stat_buf, sizeof(stat_buf));
    pos = strstr(stat_buf, "btime ");
    if (pos != NULL) {
        btime = (int64_t)strtoll(pos + 6, NULL, 10);
    }

    uptime = read_uptime_sec();
    memset(&ts, 0, sizeof(ts));
    if (clock_gettime(CLOCK_REALTIME, &ts) == 0) {
        now = (int64_t)ts.tv_sec;
    }

    clocks_ok = (uptime >= 0.0 && uptime < k_max_uptime &&
                 now > 100000000LL && now < 4000000000LL) ? 1 : 0;
    if (clocks_ok) {
        derived = now - (int64_t)(uptime + 0.5);
        if (btime > 100000LL) {
            delta = (derived >= btime) ? (derived - btime) : (btime - derived);
        }
    }

    cp_get_prop("ro.runtime.firstboot", first, sizeof(first));
    hit = (clocks_ok && btime > 100000LL && delta > 3600LL) ? 1 : 0;

    cp_appendf(detail, cap,
               "btime=%lld now=%lld uptime=%.0f derived=%lld delta=%lld firstboot=%s",
               (long long)btime, (long long)now, uptime,
               (long long)derived, (long long)delta, first);
    return hit ? CP_HIT : CP_CLEAN;
}
