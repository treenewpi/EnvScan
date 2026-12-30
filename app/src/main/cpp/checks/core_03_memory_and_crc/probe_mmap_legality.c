#include "core_probe_support.h"

static int mmap_legality_has_addr(const char *addr)
{
    char *maps = cp_read_file_alloc("/proc/self/maps", 1024U * 1024U, NULL);
    int found = 0;
    if (maps != NULL) {
        found = (strstr(maps, addr) != NULL) ? 1 : 0;
        free(maps);
    }
    return found;
}

int probe_mmap_legality(char *detail, size_t cap)
{
    size_t page = 4096U;
    void *m = mmap(NULL, page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    char addr[32];
    int in1;
    int in2;
    int in3;

    if (m == MAP_FAILED) {
        cp_set_str(detail, cap, "mmap fail");
        return CP_HIT;
    }

    snprintf(addr, sizeof(addr), "%lx-", (unsigned long)(uintptr_t)m);
    in1 = mmap_legality_has_addr(addr);

    if (mprotect(m, page, PROT_READ) != 0) {
        munmap(m, page);
        cp_set_str(detail, cap, "mprotect fail");
        return CP_HIT;
    }

    in2 = mmap_legality_has_addr(addr);
    munmap(m, page);
    in3 = mmap_legality_has_addr(addr);

    cp_init_detail(detail, cap);
    cp_appendf(detail, cap, "mmap_in_maps=%d after_mprotect=%d after_munmap=%d", in1, in2, in3);
    return (!in1 || !in2 || in3) ? CP_HIT : CP_CLEAN;
}
