#include "core_probe_support.h"

int probe_rom_tamper(char *detail, size_t cap)
{
    char fp[PROP_VALUE_MAX];
    char brand[PROP_VALUE_MAX];
    char model[PROP_VALUE_MAX];
    char device[PROP_VALUE_MAX];
    char hw[PROP_VALUE_MAX];
    char last[PROP_VALUE_MAX];
    char fl[PROP_VALUE_MAX];
    char vb[PROP_VALUE_MAX];
    char gp[256];
    char fp12[13];
    size_t fp12_len;
    int spoof;
    int unlocked;
    int emu_hw;
    int gp_split;
    int last_split;
    int hit;

    cp_init_detail(detail, cap);
    cp_get_prop("ro.build.fingerprint", fp, sizeof(fp));
    cp_get_prop("ro.product.brand", brand, sizeof(brand));
    cp_get_prop("ro.product.model", model, sizeof(model));
    cp_get_prop("ro.product.device", device, sizeof(device));
    cp_get_prop("ro.hardware", hw, sizeof(hw));
    cp_get_prop("persist.sys.lastfingerprint", last, sizeof(last));
    cp_get_prop("ro.boot.flash.locked", fl, sizeof(fl));
    cp_get_prop("ro.boot.verifiedbootstate", vb, sizeof(vb));

    spoof = (fp[0] != '\0' && brand[0] != '\0' &&
             strstr(fp, brand) == NULL && strstr(fp, model) == NULL) ? 1 : 0;
    unlocked = (strcmp(fl, "0") == 0 ||
                strcmp(vb, "orange") == 0 ||
                strcmp(vb, "yellow") == 0) ? 1 : 0;
    emu_hw = (strstr(hw, "redroid") != NULL ||
              strstr(hw, "goldfish") != NULL ||
              strstr(hw, "ranchu") != NULL ||
              strcmp(hw, "vbox") == 0 ||
              strcmp(hw, "generic") == 0 ||
              strstr(hw, "emulator") != NULL) ? 1 : 0;

    cp_popen_str("getprop ro.build.fingerprint", gp, sizeof(gp));
    cp_trim_right(gp);
    gp_split = (fp[0] != '\0' && gp[0] != '\0' &&
                strncmp(gp, "popen", 5) != 0 &&
                strstr(gp, "skip isolate") == NULL &&
                strcmp(gp, fp) != 0) ? 1 : 0;

    fp12_len = strlen(fp);
    if (fp12_len > 12U) {
        fp12_len = 12U;
    }
    memcpy(fp12, fp, fp12_len);
    fp12[fp12_len] = '\0';

    last_split = (last[0] != '\0' && fp[0] != '\0' &&
                  strstr(fp, last) == NULL &&
                  strstr(last, fp12) == NULL) ? 1 : 0;

    hit = (spoof || unlocked || emu_hw || gp_split || last_split) ? 1 : 0;

    cp_appendf(detail, cap,
               "fp=%.80s brand=%s model=%s device=%s hardware=%s lastfp=%.40s flash.locked=%s verifiedbootstate=%s",
               fp, brand, model, device, hw, last, fl, vb);
    if (gp_split) {
        cp_appendf(detail, cap, "\ngetprop fingerprint!=%.60s", gp);
    }
    if (hit) {
        cp_append(detail, cap, "\n当前设备机型&ROM可能被修改!");
    }
    return hit ? CP_HIT : CP_CLEAN;
}
