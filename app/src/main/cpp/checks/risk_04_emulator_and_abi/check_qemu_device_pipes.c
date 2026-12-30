#include "risk_checks.h"
#include <stddef.h>
#include <unistd.h>

/*
 * Detection Point 31: QEMU / Goldfish / VirtualBox guest device nodes and pipes
 * Vendors:
 *   - 02_爱加密 (libexec.so): /dev/qemu_pipe, /dev/socket/qemud
 */
int check_qemu_device_pipes(void)
{
    static const char *const qemu_devs[] = {
        "/dev/qemu_pipe",
        "/dev/socket/qemud",
        "/dev/qemu_trace",
        "/dev/goldfish_pipe",
        "/dev/vboxguest",
        "/dev/vboxuser"
    };
    size_t i;

    for (i = 0; i < sizeof(qemu_devs) / sizeof(qemu_devs[0]); ++i) {
        if (access(qemu_devs[i], F_OK) == 0) {
            return RISK_DETECTED;
        }
    }
    return RISK_CLEAN;
}
