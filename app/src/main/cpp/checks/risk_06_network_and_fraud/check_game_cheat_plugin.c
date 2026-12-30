#include "risk_checks.h"
#include <ctype.h>
#include <stddef.h>
#include <unistd.h>

/*
 * Detection Point 50: Game cheat / memory-modifier / speedhack plugin detection
 * Vendors:
 *   - 01_梆梆加固 (libbangcle_risk.so): GAME_PLUGIN / game_plugin
 */
int check_game_cheat_plugin(void)
{
    static const char *const cheat_paths[] = {
        "/data/data/catch_.me_.if_.you_.can_",
        "/data/data/com.cih.game_cih",
        "/data/data/org.sbtools.gamehack",
        "/data/data/com.huluxia.gametools",
        "/data/data/org.creeplays.hack"
    };
    FILE *fp;
    char line[1024];
    size_t i;

    for (i = 0; i < sizeof(cheat_paths) / sizeof(cheat_paths[0]); ++i) {
        if (access(cheat_paths[i], F_OK) == 0) {
            return RISK_DETECTED;
        }
    }

    fp = fopen("/proc/self/maps", "r");
    if (fp != NULL) {
        while (fgets(line, (int)sizeof(line), fp) != NULL) {
            for (i = 0; line[i] != '\0'; ++i) {
                line[i] = (char)tolower((unsigned char)line[i]);
            }
            if (strstr(line, "gameguardian") != NULL ||
                strstr(line, "libspeedhack") != NULL ||
                strstr(line, "catch_.me_.if_.you_.can_") != NULL) {
                fclose(fp);
                return RISK_DETECTED;
            }
        }
        fclose(fp);
    }

    return RISK_CLEAN;
}
