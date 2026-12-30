#include "risk_checks.h"
#include <dirent.h>

/*
 * Detection Point 12: Per-thread tracing stop ('T' / 't') in /proc/self/task/<tid>/stat
 * Vendors:
 *   - 03_娜迦加固 (libxloader.so): /proc/%d/task/%s/stat -> "Process(%d) is debuging!"
 */
int check_task_stat_tracing_stop(void)
{
    DIR *dir = opendir("/proc/self/task");
    struct dirent *ent;
    int detected = RISK_CLEAN;

    if (dir == NULL) {
        return RISK_ERROR;
    }

    while ((ent = readdir(dir)) != NULL) {
        char path[256];
        char stat_buf[512];
        FILE *fp;

        if (ent->d_name[0] == '.') {
            continue;
        }
        snprintf(path, sizeof(path), "/proc/self/task/%s/stat", ent->d_name);
        fp = fopen(path, "r");
        if (fp == NULL) {
            continue;
        }
        if (fgets(stat_buf, (int)sizeof(stat_buf), fp) != NULL) {
            char *rparen = strrchr(stat_buf, ')');
            if (rparen != NULL && rparen[1] == ' ' &&
                (rparen[2] == 'T' || rparen[2] == 't')) {
                fclose(fp);
                detected = RISK_DETECTED;
                break;
            }
        }
        fclose(fp);
    }

    closedir(dir);
    return detected;
}
