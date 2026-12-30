#include "core_probe_support.h"

#define CP_APATCH_PRCTL_MAGIC 0x11581158L

static CpTickStat bench_prctl(long opt, long cmd, int n)
{
    uint64_t v[48];
    int m = (n > 48) ? 48 : n;
    int32_t result = 0;
    int32_t ver = 0;
    int i;

    for (i = 0; i < m; ++i) {
        uint64_t a;
        uint64_t b;
        cp_sigsys_arm_reset();
        a = cp_ticks_now();
        (void)cp_svc5(SYS_prctl, opt, cmd, (long)&ver, 0, (long)&result);
        b = cp_ticks_now();
        (void)cp_sigsys_Consume();
        v[i] = b - a;
    }
    return cp_ticks_stat(v, m, 5);
}

static CpTickStat bench_getpid(int n)
{
    uint64_t v[48];
    int m = (n > 48) ? 48 : n;
    int i;

    for (i = 0; i < m; ++i) {
        uint64_t a = cp_ticks_now();
        (void)cp_svc5(SYS_getpid, 0, 0, 0, 0, 0);
        uint64_t b = cp_ticks_now();
        v[i] = b - a;
    }
    return cp_ticks_stat(v, m, 5);
}

static int tick_stable(const CpTickStat *t)
{
    return (t->avg > 0.0 && t->dev * 10.0 <= t->avg) ? 1 : 0;
}

int probe_ksu_sidechannel(char *detail, size_t cap)
{
    const int n = 24;
    int32_t ver = 0;
    int32_t ver_l = 0;
    int32_t result_svc = 0;
    int32_t result_libc = 0;
    int32_t umount = 0;
    int32_t mgr = 0;
    int32_t hook = 0;
    int32_t kpm = 0;
    int32_t r = 0;
    int cookie_svc;
    int cookie_libc;
    CpTickStat s0, s1, s2, s3, s4;
    int ok;
    double den;
    double ratio0 = 0.0;
    double ratio1 = 0.0;
    double ratio_ap = 0.0;
    int ksu_hi = 0;
    int ap_mid = 0;
    int raw_slow;
    int hit;
    const char *iso;

    cp_init_detail(detail, cap);

    cookie_svc = cp_ksuctl(CP_KSU_CMD_GET_VERSION, &ver, NULL, &result_svc);
    (void)prctl((int)CP_KSU_OPTION, CP_KSU_CMD_GET_VERSION, &ver_l, NULL, &result_libc);
    cookie_libc = (result_libc == (int32_t)CP_KSU_OPTION || ver_l > 0) ? 1 : 0;
    if (ver_l > 0 && ver == 0) {
        ver = ver_l;
    }

    (void)cp_ksuctl(CP_KSU_CMD_UID_SHOULD_UMOUNT, &umount, NULL, &r);
    (void)cp_ksuctl(CP_KSU_CMD_GET_MANAGER_UID, &mgr, NULL, &r);
    (void)cp_ksuctl(CP_KSU_CMD_HOOK_TYPE, &hook, NULL, &r);
    (void)cp_ksuctl(CP_KSU_CMD_IS_KPM_ENABLED, &kpm, NULL, &r);

    s0 = bench_getpid(n);
    s1 = bench_prctl(PR_GET_DUMPABLE, 0, n);
    s2 = bench_prctl((long)CP_KSU_OPTION, 2, n);
    s3 = bench_prctl((long)CP_KSU_OPTION, 1, n);
    s4 = bench_prctl(CP_APATCH_PRCTL_MAGIC, 0, n);

    ok = (tick_stable(&s0) && tick_stable(&s1) && tick_stable(&s2) && tick_stable(&s3)) ? 1 : 0;
    den = s1.avg - s0.avg;
    if (ok && den > s0.avg * 0.02) {
        ratio0 = (s2.avg - s0.avg) / den;
        ratio1 = (s3.avg - s0.avg) / den;
        ratio_ap = (s4.avg - s0.avg) / den;
        if (ratio0 > 2.2 && ratio1 > 2.2) {
            ksu_hi = 1;
        } else if (ratio0 > 1.4 && ratio1 > 1.4) {
            ap_mid = 1;
        }
        if (ratio_ap > 1.4 && tick_stable(&s4)) {
            ap_mid = 1;
        }
    }
    raw_slow = (s3.avg > s1.avg * 2.0 && s3.avg > s0.avg * 3.0 && tick_stable(&s3)) ? 1 : 0;

    hit = (cookie_svc || cookie_libc || umount != 0 || mgr > 0 || ksu_hi || ap_mid || raw_slow) ? 1 : 0;

    cp_appendf(detail, cap,
               "svc_cookie=%d libc_cookie=%d ver=%d umount=%d mgr=%d "
               "pid=%.0f dumpable=%.0f ksu_ver=%.0f ksu_mgr=%.0f ap=%.0f "
               "ratio0=%.3f ratio1=%.3f ratio_ap=%.3f %s",
               cookie_svc ? 1 : 0, cookie_libc ? 1 : 0, (int)ver, (int)umount, (int)mgr,
               s0.avg, s1.avg, s2.avg, s3.avg, s4.avg,
               ratio0, ratio1, ratio_ap,
               ksu_hi ? "KernelSU High Latency" : (ap_mid ? "APatch/KP Mid Latency" : "no extra latency"));

    if (cookie_svc && !cookie_libc) {
        cp_append(detail, cap, "\nlibc prctl hooked, SVC cookie survives");
    }

    iso = cp_isolate_snap();
    if (iso != NULL && iso[0] != '\0') {
        if (cp_snap_field(iso, "ksu_cookie") == 1 && !cookie_svc && !cookie_libc) {
            hit = 1;
            cp_append(detail, cap, "\nisolate cookie, main none (userspace hide)");
        }
        if (cp_snap_field(iso, "ksu_umount") == 1 && umount == 0) {
            hit = 1;
            cp_append(detail, cap, "\nisolate uid_should_umount, main spoofed");
        }
    }

    return hit ? CP_HIT : CP_CLEAN;
}
