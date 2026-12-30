#include "core_probe_support.h"

static int pidof_exec(const char *name)
{
    int pipefd[2];
    pid_t c;
    char buf[32];
    ssize_t nr;
    int st = 0;

    if ((getuid() % 100000U) >= 90000U) {
        return -1;
    }
    if (pipe(pipefd) != 0) {
        return -1;
    }
    c = fork();
    if (c == 0) {
        (void)dup2(pipefd[1], STDOUT_FILENO);
        close(pipefd[0]);
        close(pipefd[1]);
        execl("/system/bin/pidof", "pidof", name, (char *)NULL);
        _exit(127);
    }
    if (c < 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        return -1;
    }
    close(pipefd[1]);
    memset(buf, 0, sizeof(buf));
    nr = read(pipefd[0], buf, sizeof(buf) - 1U);
    if (nr > 0) {
        buf[nr] = '\0';
    }
    close(pipefd[0]);
    (void)waitpid(c, &st, 0);
    return atoi(buf);
}

int probe_system_server_hook(char *detail, size_t cap)
{
    static const char *const marks[] = {
        "redroid", "goldfish", "qemu", "ranchu", "dobby", "xposed",
        "frida", "lsposed", "liblsplant", "riru", "substrate", NULL
    };
    int pid;
    char mpath[64];
    char *maps;
    int hit = 0;
    int i;

    cp_init_detail(detail, cap);

    pid = pidof_exec("system_server");
    if (pid <= 0) {
        char po[128];
        cp_popen_str("/system/bin/pidof system_server", po, sizeof(po));
        if (po[0] != '\0' && strncmp(po, "popen", 5) != 0 && strstr(po, "skip") == NULL) {
            pid = atoi(po);
        }
    }
    if (pid <= 0) {
        DIR *d = opendir("/proc");
        if (d != NULL) {
            struct dirent *e;
            while ((e = readdir(d)) != NULL) {
                char path[64];
                char cmd[128];
                ssize_t n;
                ssize_t k;

                if (e->d_name[0] < '1' || e->d_name[0] > '9') {
                    continue;
                }
                snprintf(path, sizeof(path), "/proc/%s/cmdline", e->d_name);
                n = cp_read_file_buf(path, cmd, sizeof(cmd));
                if (n <= 0) {
                    continue;
                }
                for (k = 0; k < n; ++k) {
                    if (cmd[k] == '\0') {
                        cmd[k] = ' ';
                    }
                }
                if (strstr(cmd, "system_server") != NULL &&
                    strstr(cmd, "system_server_dumper") == NULL) {
                    pid = atoi(e->d_name);
                    break;
                }
            }
            closedir(d);
        }
    }

    if (pid <= 0) {
        cp_set_str(detail, cap, "system_server pid missing");
        return CP_NA;
    }

    snprintf(mpath, sizeof(mpath), "/proc/%d/maps", pid);
    maps = cp_read_file_alloc(mpath, 1024U * 1024U, NULL);
    if (maps == NULL || maps[0] == '\0') {
        if (maps != NULL) {
            free(maps);
        }
        cp_appendf(detail, cap, "system_server maps unreadable pid=%d", pid);
        return CP_NA;
    }

    for (i = 0; marks[i] != NULL; ++i) {
        if (cp_blob_has_ci(maps, marks[i])) {
            hit = 1;
            cp_appendf(detail, cap, "find system server hook %s\n", marks[i]);
        }
    }
    free(maps);

    if (!hit) {
        cp_appendf(detail, cap, "system_server maps readable pid=%d no hook mark", pid);
        return CP_CLEAN;
    }
    cp_append(detail, cap, "find system server hook");
    return CP_HIT;
}
