#include "core_probe_support.h"

static int selinux_oracle_mem_has(const char *hay, size_t hay_len, const char *needle)
{
    size_t nlen;
    size_t i;

    if (hay == NULL || needle == NULL || needle[0] == '\0') {
        return 0;
    }
    nlen = strlen(needle);
    if (hay_len < nlen) {
        return 0;
    }
    for (i = 0U; i + nlen <= hay_len; ++i) {
        if (memcmp(hay + i, needle, nlen) == 0) {
            return 1;
        }
    }
    return 0;
}

int probe_selinux_oracle(char *detail, size_t cap)
{
    char ctx[16];
    int fd;
    DIR *cl;
    int tee_class = 0;
    int mark_class = 0;
    size_t pol_len = 0U;
    char *pol;
    int tee_dev;
    int hit = 0;

    (void)cp_read_file_buf("/sys/fs/selinux/enforce", ctx, sizeof(ctx));
    cp_init_detail(detail, cap);
    cp_appendf(detail, cap, "enforce=%s", (ctx[0] == '\0') ? "unreadable" : ctx);

    fd = open("/sys/fs/selinux/context", O_RDWR | O_CLOEXEC);
    if (fd >= 0) {
        static const char *const bad[] = {
            "u:object_r:magisk_file:s0",
            "u:object_r:ksu_file:s0",
            "u:r:su:s0",
            "u:object_r:adb_data_file:s0",
            NULL
        };
        int i;
        for (i = 0; bad[i] != NULL; ++i) {
            if (write(fd, bad[i], strlen(bad[i])) > 0) {
                hit = 1;
                cp_appendf(detail, cap, "\nSELinux accepts %s", bad[i]);
            }
        }
        close(fd);
        cp_append(detail, cap, "\ncontext fd ok");
    } else {
        cp_append(detail, cap, "\nSELinux Context Oracle Unavailable");
    }

    cl = opendir("/sys/fs/selinux/class");
    if (cl != NULL) {
        struct dirent *de;
        while ((de = readdir(cl)) != NULL) {
            if (de->d_name[0] == '.') {
                continue;
            }
            if (strcmp(de->d_name, "tee_service") == 0) {
                tee_class = 1;
            }
            if (strcmp(de->d_name, "magisk") == 0 ||
                strcmp(de->d_name, "ksu") == 0 ||
                strcmp(de->d_name, "zygisk") == 0) {
                mark_class = 1;
            }
        }
        closedir(cl);
    }

    pol = cp_read_file_alloc("/sys/fs/selinux/policy", 1024U * 1024U, &pol_len);
    if (pol != NULL) {
        if (selinux_oracle_mem_has(pol, pol_len, "u:r:su:s0") ||
            selinux_oracle_mem_has(pol, pol_len, "magisk_file") ||
            selinux_oracle_mem_has(pol, pol_len, "u:r:magisk")) {
            hit = 1;
            cp_append(detail, cap, "\nselinux_context has mark : policy");
        }
        free(pol);
    }

    tee_dev = (cp_path_visible("/dev/tee0") ||
               cp_path_visible("/dev/teepriv0") ||
               cp_path_visible("/dev/qseecom") ||
               cp_path_visible("/dev/trusty-ipc-dev0")) ? 1 : 0;
    if (tee_class && !tee_dev) {
        hit = 1;
        cp_append(detail, cap, "\ncheck selinux env find mark tee_service without TEE device");
    }
    if (mark_class) {
        hit = 1;
        cp_append(detail, cap, "\ncheck selinux env find mark class");
    }
    if (hit) {
        cp_append(detail, cap, "\nAbnormal SELinux Policy Detected");
    } else {
        cp_append(detail, cap, "\nSELinux Context Oracle Clean");
    }
    return hit ? CP_HIT : CP_CLEAN;
}
