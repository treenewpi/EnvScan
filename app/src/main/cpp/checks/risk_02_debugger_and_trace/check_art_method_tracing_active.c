#include "risk_checks.h"
#include <dirent.h>
#include <stdbool.h>
#include <unistd.h>

/*
 * Detection Point 66: ART method tracing / DDMS method profiler active check
 * Vendors:
 *   - 02_爱加密 (libexec.so @ 0xfea30..0xfec00, 0x101240..0x1018d0):
 *     _ZN3art5Trace10the_trace_E, _ZN3art3Dbg12DdmConnectedEv,
 *     VMDebug.startMethodTracingDdms, art::instrumentation::Instrumentation
 */
int check_art_method_tracing_active(void)
{
    typedef bool (*art_ddm_connected_fn)(void);
    void *trace_ptr_sym = dlsym(RTLD_DEFAULT, "_ZN3art5Trace10the_trace_E");
    void *ddm_sym = dlsym(RTLD_DEFAULT, "_ZN3art3Dbg12DdmConnectedEv");
    DIR *dir;
    struct dirent *ent;

    if (trace_ptr_sym != NULL) {
        void *active_trace = NULL;
        memcpy(&active_trace, trace_ptr_sym, sizeof(active_trace));
        if (active_trace != NULL) {
            return RISK_DETECTED;
        }
    }

    if (ddm_sym != NULL) {
        art_ddm_connected_fn fn = (art_ddm_connected_fn)0;
        memcpy(&fn, &ddm_sym, sizeof(fn));
        if (fn()) {
            return RISK_DETECTED;
        }
    }

    dir = opendir("/proc/self/fd");
    if (dir == NULL) {
        return (trace_ptr_sym != NULL || ddm_sym != NULL) ? RISK_CLEAN : RISK_ERROR;
    }

    while ((ent = readdir(dir)) != NULL) {
        char fd_path[128];
        char link_buf[512];
        ssize_t n;

        if (ent->d_name[0] == '.') {
            continue;
        }
        (void)snprintf(fd_path, sizeof(fd_path), "/proc/self/fd/%s", ent->d_name);
        n = readlink(fd_path, link_buf, sizeof(link_buf) - 1U);
        if (n <= 0) {
            continue;
        }
        link_buf[n] = '\0';
        if ((n > 6 && strcmp(link_buf + (size_t)n - 6U, ".trace") == 0) ||
            strstr(link_buf, "dmtrace") != NULL ||
            strstr(link_buf, "method-trace") != NULL) {
            closedir(dir);
            return RISK_DETECTED;
        }
    }

    closedir(dir);
    return RISK_CLEAN;
}
