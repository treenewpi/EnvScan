#include "core_probe_support.h"

#ifndef ElfW
#if defined(__LP64__)
#define ElfW(type) Elf64_##type
#else
#define ElfW(type) Elf32_##type
#endif
#endif

static void module_path_from_maps(const CpMapEnt *maps, int cnt, const char *needle, char *out, size_t cap)
{
    int i;
    cp_init_detail(out, cap);
    for (i = 0; i < cnt; ++i) {
        if (strstr(maps[i].path, needle) != NULL && strchr(maps[i].perms, 'x') != NULL) {
            cp_set_str(out, cap, maps[i].path);
            return;
        }
    }
}

static uintptr_t linker_load_base(const CpMapEnt *maps, int cnt, const char *needle)
{
    unsigned long lo = 0UL;
    int i;
    for (i = 0; i < cnt; ++i) {
        if (strstr(maps[i].path, needle) == NULL) {
            continue;
        }
        if (lo == 0UL || maps[i].start < lo) {
            lo = maps[i].start;
        }
    }
    return (uintptr_t)lo;
}

static uintptr_t elf_scan_symtab(const uint8_t *file, size_t fsz,
                                 const Elf64_Shdr *symsh, const Elf64_Shdr *strsh,
                                 uintptr_t bias, const char *name)
{
    const Elf64_Sym *sym;
    const char *str;
    size_t entsz;
    size_t count;
    size_t i;

    if (symsh == NULL || strsh == NULL || symsh->sh_size == 0U || strsh->sh_size == 0U) {
        return 0U;
    }
    if (symsh->sh_offset > fsz || symsh->sh_size > fsz - symsh->sh_offset) {
        return 0U;
    }
    if (strsh->sh_offset > fsz || strsh->sh_size > fsz - strsh->sh_offset) {
        return 0U;
    }
    sym = (const Elf64_Sym *)(file + symsh->sh_offset);
    str = (const char *)(file + strsh->sh_offset);
    entsz = (symsh->sh_entsize >= sizeof(Elf64_Sym)) ? (size_t)symsh->sh_entsize : sizeof(Elf64_Sym);
    count = (size_t)symsh->sh_size / entsz;
    for (i = 0U; i < count; ++i) {
        const Elf64_Sym *s = (const Elf64_Sym *)((const uint8_t *)sym + i * entsz);
        size_t max_rem;
        size_t nlen;
        if (s->st_name == 0U || s->st_name >= strsh->sh_size || s->st_value == 0U) {
            continue;
        }
        max_rem = (size_t)strsh->sh_size - (size_t)s->st_name;
        nlen = strlen(name);
        if (nlen < max_rem && memcmp(str + s->st_name, name, nlen + 1U) == 0) {
            return bias + (uintptr_t)s->st_value;
        }
    }
    return 0U;
}

static uintptr_t elf_lookup(const char *path, uintptr_t load_base, const char *name)
{
    int fd;
    struct stat st;
    size_t sz;
    void *mm;
    const uint8_t *file;
    const Elf64_Ehdr *eh;
    const Elf64_Phdr *ph;
    const Elf64_Shdr *sh;
    uint64_t min_vaddr = UINT64_MAX;
    uintptr_t bias;
    const char *shstr = NULL;
    size_t shstr_sz = 0U;
    const Elf64_Shdr *dynsym = NULL;
    const Elf64_Shdr *dynstr = NULL;
    const Elf64_Shdr *symtab = NULL;
    const Elf64_Shdr *strtab = NULL;
    uintptr_t addr = 0U;
    int i;

    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return 0U;
    }
    memset(&st, 0, sizeof(st));
    if (fstat(fd, &st) != 0 || st.st_size < (off_t)sizeof(Elf64_Ehdr)) {
        close(fd);
        return 0U;
    }
    {
        off_t real_end = lseek(fd, 0, SEEK_END);
        if (real_end > st.st_size) {
            st.st_size = real_end;
        }
    }
    if (st.st_size > (off_t)(64 * 1024 * 1024)) {
        close(fd);
        return 0U;
    }
    sz = (size_t)st.st_size;
    mm = mmap(NULL, sz, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (mm == MAP_FAILED) {
        return 0U;
    }

    file = (const uint8_t *)mm;
    eh = (const Elf64_Ehdr *)file;
    if (eh->e_ident[0] != 0x7f || eh->e_ident[1] != 'E' ||
        eh->e_ident[2] != 'L' || eh->e_ident[3] != 'F' ||
        eh->e_ident[EI_CLASS] != ELFCLASS64) {
        munmap(mm, sz);
        return 0U;
    }

    if (eh->e_phoff > sz || (size_t)eh->e_phnum * sizeof(Elf64_Phdr) > sz - (size_t)eh->e_phoff ||
        eh->e_shoff > sz || (size_t)eh->e_shnum * sizeof(Elf64_Shdr) > sz - (size_t)eh->e_shoff) {
        munmap(mm, sz);
        return 0U;
    }

    ph = (const Elf64_Phdr *)(file + eh->e_phoff);
    for (i = 0; i < (int)eh->e_phnum; ++i) {
        if (ph[i].p_type == PT_LOAD && ph[i].p_vaddr < min_vaddr) {
            min_vaddr = ph[i].p_vaddr;
        }
    }
    if (min_vaddr == UINT64_MAX) {
        min_vaddr = 0ULL;
    }
    bias = load_base - (uintptr_t)min_vaddr;

    sh = (const Elf64_Shdr *)(file + eh->e_shoff);
    if (eh->e_shstrndx != 0U && eh->e_shstrndx < eh->e_shnum) {
        const Elf64_Shdr *ss = &sh[eh->e_shstrndx];
        if (ss->sh_offset <= sz && ss->sh_size <= sz - ss->sh_offset) {
            shstr = (const char *)(file + ss->sh_offset);
            shstr_sz = (size_t)ss->sh_size;
        }
    }

    for (i = 0; i < (int)eh->e_shnum; ++i) {
        const char *sname = "";
        if (shstr != NULL && sh[i].sh_name < shstr_sz) {
            sname = shstr + sh[i].sh_name;
        }
        if (sh[i].sh_type == SHT_DYNSYM) {
            dynsym = &sh[i];
            if (sh[i].sh_link < eh->e_shnum) {
                dynstr = &sh[sh[i].sh_link];
            }
        }
        if (sh[i].sh_type == SHT_SYMTAB && strcmp(sname, ".symtab") == 0) {
            symtab = &sh[i];
            if (sh[i].sh_link < eh->e_shnum) {
                strtab = &sh[sh[i].sh_link];
            }
        }
        if (sh[i].sh_type == SHT_STRTAB && strcmp(sname, ".strtab") == 0) {
            strtab = &sh[i];
        }
    }

    addr = elf_scan_symtab(file, sz, dynsym, dynstr, bias, name);
    if (addr == 0U) {
        addr = elf_scan_symtab(file, sz, symtab, strtab, bias, name);
    }

    munmap(mm, sz);
    return addr;
}

static int phdr_count_cb(struct dl_phdr_info *info, size_t sz, void *data)
{
    int *n = (int *)data;
    (void)info;
    (void)sz;
    ++(*n);
    return 0;
}

static int dt_debug_cb(struct dl_phdr_info *info, size_t sz, void *data)
{
    struct link_map **out_lm = (struct link_map **)data;
    ElfW(Half) i;

    (void)sz;
    if (info == NULL || info->dlpi_phdr == NULL) {
        return 0;
    }
    for (i = 0U; i < info->dlpi_phnum; ++i) {
        const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
        const ElfW(Dyn) *dyn;
        int k;
        if (ph->p_type != PT_DYNAMIC) {
            continue;
        }
        dyn = (const ElfW(Dyn) *)(uintptr_t)(info->dlpi_addr + ph->p_vaddr);
        for (k = 0; k < 512 && dyn[k].d_tag != DT_NULL; ++k) {
            if (dyn[k].d_tag == DT_DEBUG && dyn[k].d_un.d_ptr != 0U) {
                struct r_debug *dbg = (struct r_debug *)(uintptr_t)dyn[k].d_un.d_ptr;
                if (dbg != NULL && dbg->r_map != NULL) {
                    *out_lm = dbg->r_map;
                    return 1;
                }
            }
        }
    }
    return 0;
}

static struct link_map *link_map_from_dt_debug(void)
{
    struct link_map *lm = NULL;
    void *sym;

    dl_iterate_phdr(dt_debug_cb, &lm);
    if (lm != NULL) {
        return lm;
    }
    sym = dlsym(RTLD_DEFAULT, "_r_debug");
    if (sym != NULL) {
        struct r_debug *dbg = (struct r_debug *)sym;
        return dbg->r_map;
    }
    return NULL;
}

int probe_solist(char *detail, size_t cap)
{
    CpMapEnt *maps = NULL;
    int cnt;
    char linker_path[384];
    uintptr_t lbase;
    int phdr_n = 0;
    int maps_so = 0;
    int walk = 0;
    int r_walk = 0;
    int found_hidden = 0;
    int hit = 0;
    int i;
    char names[1024];
    struct link_map *lm;
    struct link_map *m;
    const char *ld;

    cp_init_detail(detail, cap);
    cp_init_detail(names, sizeof(names));

    cnt = cp_parse_maps(&maps);
    if (cnt == 0 && maps == NULL) {
        cp_set_str(detail, cap, "maps unreadable");
        return CP_NA;
    }

    module_path_from_maps(maps, cnt, "/linker64", linker_path, sizeof(linker_path));
    if (linker_path[0] == '\0') {
        module_path_from_maps(maps, cnt, "/linker", linker_path, sizeof(linker_path));
    }
    lbase = linker_load_base(maps, cnt, "/linker64");
    if (lbase == 0U) {
        lbase = linker_load_base(maps, cnt, "/linker");
    }

    dl_iterate_phdr(phdr_count_cb, &phdr_n);
    for (i = 0; i < cnt; ++i) {
        if (strchr(maps[i].perms, 'x') != NULL && strstr(maps[i].path, ".so") != NULL) {
            ++maps_so;
        }
    }

    if (linker_path[0] != '\0' && lbase != 0U) {
        static const char *const want[] = { "__dl__ZL6solist", "_ZL6solist", "solist", NULL };
        static const char *const want_main[] = { "__dl__ZL6somain", "_ZL6somain", "somain", NULL };
        static const char *const want_pre[] = { "__dl__ZL13g_ld_preloads", "_ZL13g_ld_preloads", NULL };
        uintptr_t solist_ptr = 0U;
        uintptr_t somain_ptr = 0U;
        uintptr_t preloads = 0U;

        for (i = 0; want[i] != NULL && solist_ptr == 0U; ++i) {
            solist_ptr = elf_lookup(linker_path, lbase, want[i]);
        }
        for (i = 0; want_main[i] != NULL && somain_ptr == 0U; ++i) {
            somain_ptr = elf_lookup(linker_path, lbase, want_main[i]);
        }
        for (i = 0; want_pre[i] != NULL && preloads == 0U; ++i) {
            preloads = elf_lookup(linker_path, lbase, want_pre[i]);
        }

        cp_appendf(names, sizeof(names), "solist_sym=%p somain_sym=%p g_ld_preloads=%p linker=%s",
                   (void *)solist_ptr, (void *)somain_ptr, (void *)preloads, linker_path);

        if (solist_ptr != 0U) {
            if (!cp_ptr_readable(maps, cnt, (const void *)solist_ptr, sizeof(void *))) {
                cp_append(names, sizeof(names), " solist_ptr unreadable");
            } else {
                void *head = NULL;
                void *somain = NULL;
                size_t next_off = 0x30U;
                void *cur;
                int walk_ended = 0;
                int step;

                memcpy(&head, (const void *)solist_ptr, sizeof(head));
                if (somain_ptr != 0U && cp_ptr_readable(maps, cnt, (const void *)somain_ptr, sizeof(void *))) {
                    memcpy(&somain, (const void *)somain_ptr, sizeof(somain));
                }
                if (head != NULL && somain != NULL &&
                    cp_ptr_readable(maps, cnt, head, 128U * sizeof(void *))) {
                    size_t k;
                    for (k = 0U; k < 128U; ++k) {
                        void *maybe = NULL;
                        memcpy(&maybe, (const char *)head + k * sizeof(void *), sizeof(maybe));
                        if (maybe == somain) {
                            next_off = k * sizeof(void *);
                            break;
                        }
                    }
                }

                cur = head;
                for (step = 0; cur != NULL && step < 1024; ++step) {
                    void *nxt = NULL;
                    if (!cp_ptr_readable(maps, cnt, cur, next_off + sizeof(void *))) {
                        break;
                    }
                    ++walk;
                    memcpy(&nxt, (const void *)((uintptr_t)cur + next_off), sizeof(nxt));
                    if (nxt == NULL || nxt == head || nxt == cur) {
                        walk_ended = 1;
                        break;
                    }
                    if (!cp_ptr_readable(maps, cnt, nxt, sizeof(void *))) {
                        break;
                    }
                    cur = nxt;
                }

                cp_appendf(names, sizeof(names), " soinfo_walk=%d next_off=%zu %s",
                           walk, next_off, walk_ended ? "walk_ended" : "walk_truncated");
                if (walk_ended && walk > 0 && maps_so > walk + 16) {
                    found_hidden = 1;
                }
            }
        }
        if (preloads != 0U) {
            cp_append(names, sizeof(names), " preloads_addr_ok");
        }
    }

    lm = link_map_from_dt_debug();
    for (m = lm; m != NULL && r_walk < 1024; m = m->l_next) {
        if (!cp_ptr_readable(maps, cnt, m, sizeof(void *) * 4U)) {
            break;
        }
        ++r_walk;
    }
    cp_appendf(names, sizeof(names), " r_map_walk=%d", r_walk);
    if (walk == 0 && r_walk > 0) {
        walk = r_walk;
    }

    if (maps != NULL) {
        free(maps);
    }

    ld = getenv("LD_PRELOAD");
    if (ld != NULL && ld[0] != '\0') {
        hit = 1;
        cp_appendf(names, sizeof(names), " LD_PRELOAD=%s", ld);
    }
    if (found_hidden) {
        hit = 1;
    }

    cp_appendf(detail, cap, "dl_iterate_phdr=%d maps_so_x=%d walk=%d %s",
               phdr_n, maps_so, walk, names);
    return hit ? CP_HIT : CP_CLEAN;
}
