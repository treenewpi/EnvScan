#include "core_probe_support.h"

#ifndef PTRACE_TRACEME
#define PTRACE_TRACEME 0
#endif
#ifndef PTRACE_GETREGSET
#define PTRACE_GETREGSET 0x4204
#endif

int probe_hwbp(char *detail, size_t cap)
{
    pid_t child = fork();
    int st = 0;
    int stopped = 0;
    int i;
    uint64_t regs[64];
    struct iovec iov;
    int rc;
    uint64_t wregs[64];
    struct iovec wiov;
    int watch_rc;
    int setn = 0;
    size_t k;

    if (child < 0) {
        cp_set_str(detail, cap, "fork fail");
        return CP_CLEAN;
    }
    if (child == 0) {
        (void)ptrace(PTRACE_TRACEME, 0, NULL, NULL);
        raise(SIGSTOP);
        _exit(0);
    }

    for (i = 0; i < 50; ++i) {
        pid_t w = waitpid(child, &st, WUNTRACED | WNOHANG);
        if (w == child) {
            stopped = 1;
            break;
        }
        usleep(20000U);
    }
    if (!stopped) {
        kill(child, SIGKILL);
        (void)waitpid(child, &st, WNOHANG);
        cp_set_str(detail, cap, "waitpid timeout");
        return CP_CLEAN;
    }

    memset(regs, 0, sizeof(regs));
    iov.iov_base = regs;
    iov.iov_len = sizeof(regs);
    rc = (int)ptrace(PTRACE_GETREGSET, child, (void *)(uintptr_t)NT_ARM_HW_BREAK, &iov);

    memset(wregs, 0, sizeof(wregs));
    wiov.iov_base = wregs;
    wiov.iov_len = sizeof(wregs);
    watch_rc = (int)ptrace(PTRACE_GETREGSET, child, (void *)(uintptr_t)NT_ARM_HW_WATCH, &wiov);

    (void)ptrace(PTRACE_DETACH, child, NULL, NULL);
    kill(child, SIGKILL);
    for (i = 0; i < 20; ++i) {
        if (waitpid(child, &st, WNOHANG) == child) {
            break;
        }
        usleep(10000U);
    }

    if (rc == 0) {
        for (k = 1U; k < 16U && k < iov.iov_len / 8U; ++k) {
            if (regs[k] != 0ULL) {
                ++setn;
            }
        }
    }

    cp_init_detail(detail, cap);
    cp_appendf(detail, cap, "GETREGSET_hw_break rc=%d watch_rc=%d iov=%zu set_slots=%d",
               rc, watch_rc, iov.iov_len, setn);
    return (setn > 0) ? CP_HIT : CP_CLEAN;
}
