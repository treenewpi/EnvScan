#include "core_probe_support.h"

int probe_build_identity(char *detail, size_t cap)
{
    char fp[PROP_VALUE_MAX];
    char tags[PROP_VALUE_MAX];
    char type[PROP_VALUE_MAX];
    char date[PROP_VALUE_MAX];
    char date_utc[PROP_VALUE_MAX];
    char ver[1024];
    struct utsname u;
    struct utsname ur;
    long urc;
    int raw_ok;
    int dirty;
    int epoch;
    int toybox;
    int release;
    int user;
    int hit;

    cp_init_detail(detail, cap);
    cp_get_prop("ro.build.fingerprint", fp, sizeof(fp));
    cp_get_prop("ro.build.tags", tags, sizeof(tags));
    cp_get_prop("ro.build.type", type, sizeof(type));
    cp_get_prop("ro.build.date", date, sizeof(date));
    cp_get_prop("ro.build.date.utc", date_utc, sizeof(date_utc));

    ver[0] = '\0';
    (void)cp_read_file_buf("/proc/version", ver, sizeof(ver));

    memset(&u, 0, sizeof(u));
    memset(&ur, 0, sizeof(ur));
    (void)uname(&u);

    cp_sigsys_arm_reset();
    urc = cp_svc5(SYS_uname, (long)&ur, 0, 0, 0, 0);
    raw_ok = (!cp_sigsys_Consume() && !(urc < 0L && urc >= -4095L)) ? 1 : 0;

    dirty = (strstr(ver, "dirty") != NULL ||
             strstr(ver, "maybe-dirty") != NULL ||
             strstr(u.release, "dirty") != NULL ||
             strstr(u.release, "maybe-dirty") != NULL ||
             (raw_ok && (strstr(ur.release, "dirty") != NULL ||
                         strstr(ur.release, "maybe-dirty") != NULL))) ? 1 : 0;

    epoch = (strstr(ver, "1970") != NULL ||
             strstr(date, "1970") != NULL ||
             strcmp(date_utc, "0") == 0 ||
             strstr(u.version, "1970") != NULL ||
             (raw_ok && strstr(ur.version, "1970") != NULL)) ? 1 : 0;

    toybox = (strstr(ver, "Toybox") != NULL ||
              strstr(u.version, "Toybox") != NULL ||
              (raw_ok && strstr(ur.version, "Toybox") != NULL)) ? 1 : 0;

    release = (strstr(fp, "release-keys") != NULL ||
               strstr(tags, "release-keys") != NULL) ? 1 : 0;
    user = (strcmp(type, "user") == 0) ? 1 : 0;

    hit = (release && user && (epoch || toybox)) ? 1 : 0;

    cp_appendf(detail, cap,
               "fingerprint=%s\ntags=%s type=%s\nproc_version dirty=%d epoch1970=%d toybox=%d\nkernel=%s %.80s",
               fp, tags, type, dirty, epoch, toybox, u.release, u.version);
    if (raw_ok) {
        cp_appendf(detail, cap, "\nrawuname=%s %.60s", ur.release, ur.version);
    } else {
        cp_append(detail, cap, "\nrawuname=na");
    }
    if (hit) {
        cp_append(detail, cap, "\nBuild Identity Source Mismatch");
    }
    return hit ? CP_HIT : CP_CLEAN;
}
