#include "core_probe_support.h"

int probe_seccomp(char *detail, size_t cap)
{
    int sc = prctl(PR_GET_SECCOMP, 0, 0, 0, 0);
    long sc_raw = cp_svc5(SYS_prctl, PR_GET_SECCOMP, 0, 0, 0, 0);
    char st[4096];
    int status_sc = -1;
    int hit;

    if (cp_read_file_buf("/proc/self/status", st, sizeof(st)) > 0) {
        const char *pos = strstr(st, "Seccomp:");
        if (pos != NULL) {
            status_sc = atoi(pos + 8);
        }
    }

    hit = (sc < 0 || sc == 0 || status_sc == 0 || sc_raw == 0L) ? 1 : 0;
    cp_init_detail(detail, cap);
    cp_appendf(detail, cap, "PR_GET_SECCOMP=%d raw=%ld status_Seccomp=%d",
               sc, sc_raw, status_sc);
    return hit ? CP_HIT : CP_CLEAN;
}
