#include "core_probe_support.h"

int probe_ptrace_nspid(char *detail, size_t cap)
{
    char st[4096];
    pid_t pid = getpid();
    pid_t ppid = getppid();
    uid_t uid = getuid();
    int nspid = -1;
    int nsppid = -1;
    int suid = -1;
    const char *pos;
    int hit;

    if (cp_read_file_buf("/proc/self/status", st, sizeof(st)) > 0) {
        pos = strstr(st, "NSpid:");
        if (pos != NULL) {
            nspid = atoi(pos + 6);
        }
        pos = strstr(st, "PPid:");
        if (pos != NULL) {
            nsppid = atoi(pos + 5);
        }
        pos = strstr(st, "Uid:");
        if (pos != NULL) {
            suid = atoi(pos + 4);
        }
    }

    hit = ((nspid > 0 && nspid != (int)pid) ||
           (nsppid >= 0 && nsppid != (int)ppid) ||
           (suid >= 0 && (uid_t)suid != uid)) ? 1 : 0;

    cp_init_detail(detail, cap);
    cp_appendf(detail, cap, "pid=%d NSpid=%d ppid=%d status_PPid=%d uid=%d status_Uid=%d",
               (int)pid, nspid, (int)ppid, nsppid, (int)uid, suid);
    return hit ? CP_HIT : CP_CLEAN;
}
