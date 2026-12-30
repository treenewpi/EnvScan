#include "risk_checks.h"
#if (defined(__linux__) || defined(__ANDROID__)) && defined(__ELF__)
#include <elf.h>
#include <link.h>
extern ElfW(Dyn) _DYNAMIC[] __attribute__((weak));
#endif

/*
 * Detection Point 58: Linker solist (r_debug->r_map) vs /proc/self/maps stealth SO check
 * Vendors:
 *   - 03_娜迦加固 (libnMg.so): "solist" vs "/proc/self/maps" stealth module detection
 *   - 02_爱加密   (libexec.so): linker r_debug list inspection
 */
int check_solist_maps_mismatch(void)
{
#if (defined(__linux__) || defined(__ANDROID__)) && defined(__ELF__)
    const ElfW(Dyn) *dyn;
    const struct link_map *r_map = NULL;
    FILE *fp;
    char line[1024];
    int detected = RISK_CLEAN;

    if (_DYNAMIC == NULL) {
        return RISK_ERROR;
    }
    for (dyn = _DYNAMIC; dyn->d_tag != DT_NULL; ++dyn) {
        if (dyn->d_tag == DT_DEBUG && dyn->d_un.d_ptr != 0) {
            const struct r_debug *dbg =
                (const struct r_debug *)(uintptr_t)dyn->d_un.d_ptr;
            r_map = dbg->r_map;
            break;
        }
    }
    if (r_map == NULL) {
        return RISK_ERROR;
    }

    fp = fopen("/proc/self/maps", "r");
    if (fp == NULL) {
        return RISK_ERROR;
    }

    while (fgets(line, (int)sizeof(line), fp) != NULL) {
        char perms[8];
        char path[512];
        size_t plen;
        const struct link_map *cur;
        int found_in_solist = 0;

        if (sscanf(line, "%*x-%*x %7s %*x %*s %*s %511s", perms, path) != 2) {
            continue;
        }
        if (perms[2] != 'x' || path[0] != '/') {
            continue;
        }
        plen = strlen(path);
        if (plen < 4 || strcmp(path + plen - 3, ".so") != 0) {
            continue;
        }
        if (strstr(path, "/linker") != NULL || strstr(path, "[vdso]") != NULL) {
            continue;
        }

        {
            const char *base = strrchr(path, '/');
            base = (base != NULL) ? (base + 1) : path;
            for (cur = r_map; cur != NULL; cur = cur->l_next) {
                if (cur->l_name != NULL &&
                    (strcmp(cur->l_name, path) == 0 ||
                     strstr(cur->l_name, base) != NULL)) {
                    found_in_solist = 1;
                    break;
                }
            }
        }
        if (!found_in_solist) {
            detected = RISK_DETECTED;
            break;
        }
    }

    fclose(fp);
    return detected;
#else
    return RISK_ERROR;
#endif
}
