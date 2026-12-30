#include "risk_checks.h"
#if defined(__linux__) || defined(__ANDROID__)
#include <sys/ptrace.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

/*
 * Detection Point 53: Forked child ptrace(PTRACE_TRACEME) slot contention check
 * Vendors:
 *   - 02_爱加密   (libexec.so): direct svc #0 __NR_ptrace (101) + __NR_clone (220)
 *   - 01_梆梆加固 (libDexHelper.so): fork() + ptrace() + waitpid()
 *   - 03_娜迦加固 (libxloader.so): ptrace self-check
 * Note:
 *   Runs PTRACE_TRACEME strictly inside a short-lived forked child that exits
 *   immediately, leaving the parent process untraced while catching debuggers
 *   attached with PTRACE_O_TRACEFORK.
 */
int check_ptrace_traceme_occupied(void)
{
#if defined(__linux__) || defined(__ANDROID__)
    pid_t pid = fork();
    int status = 0;

    if (pid < 0) {
        return RISK_ERROR;
    }
    if (pid == 0) {
        long rc = ptrace(PTRACE_TRACEME, 0, (void *)0, (void *)0);
        _exit((rc < 0) ? 1 : 0);
    }
    if (waitpid(pid, &status, 0) < 0) {
        return RISK_ERROR;
    }
    if (WIFEXITED(status) && WEXITSTATUS(status) == 1) {
        return RISK_DETECTED;
    }
    return RISK_CLEAN;
#else
    return RISK_ERROR;
#endif
}
