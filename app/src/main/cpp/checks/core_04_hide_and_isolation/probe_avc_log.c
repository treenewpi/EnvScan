#include "core_probe_support.h"

int probe_avc_log(char *detail, size_t cap)
{
    static const char *const keys[] = { "avc:  denied", "avc: denied", "untrusted_app", NULL };
    size_t max_klog = 64U * 1024U + 4096U;
    char *blob = (char *)malloc(max_klog + 1U);
    size_t blob_len = 0U;
    int fd;
    int hits = 0;
    int hit = 0;
    char sel[64];
    int i;

    if (blob != NULL) {
        blob[0] = '\0';
        fd = open("/proc/kmsg", O_RDONLY | O_NONBLOCK | O_CLOEXEC);
        if (fd >= 0) {
            while (blob_len <= 64U * 1024U) {
                size_t room = max_klog - blob_len;
                ssize_t n;
                if (room > 4096U) {
                    room = 4096U;
                }
                n = read(fd, blob + blob_len, room);
                if (n <= 0) {
                    break;
                }
                blob_len += (size_t)n;
            }
            close(fd);
            blob[blob_len] = '\0';
        }
        if (blob_len == 0U) {
            free(blob);
            blob = cp_read_file_alloc("/proc/last_kmsg", 64U * 1024U, &blob_len);
        }
    }

    if (blob != NULL && blob_len > 0U) {
        size_t k;
        for (k = 0U; k < blob_len; ++k) {
            if (blob[k] == '\0') {
                blob[k] = ' ';
            }
        }
        for (i = 0; keys[i] != NULL; ++i) {
            if (strstr(blob, keys[i]) != NULL) {
                ++hits;
            }
        }
        if (strstr(blob, "avc:  denied") != NULL || strstr(blob, "avc: denied") != NULL) {
            hit = 1;
        }
    }
    if (blob != NULL) {
        free(blob);
    }

    (void)cp_read_file_buf("/sys/fs/selinux/enforce", sel, sizeof(sel));
    cp_init_detail(detail, cap);
    cp_appendf(detail, cap, "klog_bytes=%zu avc_hits=%d enforce=%s", blob_len, hits, sel);
    if (blob_len == 0U) {
        cp_append(detail, cap, " (klog unreadable — probed)");
    }
    return hit ? CP_HIT : CP_CLEAN;
}
