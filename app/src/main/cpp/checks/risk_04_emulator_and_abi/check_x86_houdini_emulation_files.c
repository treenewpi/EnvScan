#include "risk_checks.h"
#include <stddef.h>
#include <unistd.h>

/*
 * Detection Point 37: x86 Dalvik cache, libhoudini & EGL emulation libraries
 * Vendors:
 *   - 03_娜迦加固 (libxloader.so):
 *       /data/dalvik-cache/x86, /system/framework/x86, /system/fake-libs/,
 *       /system/lib(64)/egl/libEGL_emulation.so, houdini
 */
int check_x86_houdini_emulation_files(void)
{
    static const char *const emu_files[] = {
        "/data/dalvik-cache/x86",
        "/data/dalvik-cache/x86_64",
        "/system/framework/x86",
        "/system/framework/x86_64",
        "/system/fake-libs",
        "/system/fake-libs64",
        "/system/lib/egl/libEGL_emulation.so",
        "/system/lib64/egl/libEGL_emulation.so",
        "/system/lib/libhoudini.so",
        "/system/lib64/libhoudini.so",
        "/system/bin/houdini",
        "/system/bin/houdini64"
    };
    size_t i;

    for (i = 0; i < sizeof(emu_files) / sizeof(emu_files[0]); ++i) {
        if (access(emu_files[i], F_OK) == 0) {
            return RISK_DETECTED;
        }
    }
    return RISK_CLEAN;
}
