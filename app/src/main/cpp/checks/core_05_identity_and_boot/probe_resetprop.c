#include "core_probe_support.h"

static void grab_build_prop(const char *bp, const char *key, char *out, size_t cap)
{
    char pat[128];
    const char *pos;
    const char *start;
    size_t len;

    cp_init_detail(out, cap);
    if (bp == NULL || bp[0] == '\0' || key == NULL || cap == 0U) {
        return;
    }
    snprintf(pat, sizeof(pat), "%s=", key);
    pos = strstr(bp, pat);
    if (pos == NULL) {
        return;
    }
    start = pos + strlen(pat);
    len = strcspn(start, "\r\n");
    if (len >= cap) {
        len = cap - 1U;
    }
    memcpy(out, start, len);
    out[len] = '\0';
}

int probe_resetprop(char *detail, size_t cap)
{
    char fp[PROP_VALUE_MAX];
    char tags[PROP_VALUE_MAX];
    char deb[PROP_VALUE_MAX];
    char secure[PROP_VALUE_MAX];
    char warr[PROP_VALUE_MAX];
    char sysfp[PROP_VALUE_MAX];
    char venfp[PROP_VALUE_MAX];
    char bootfp[PROP_VALUE_MAX];
    char digest[PROP_VALUE_MAX];
    char vbs[PROP_VALUE_MAX];
    char file_fp[256];
    char file_tags[128];
    char *bp;
    int hit = 0;

    cp_init_detail(detail, cap);
    cp_get_prop("ro.build.fingerprint", fp, sizeof(fp));
    cp_get_prop("ro.build.tags", tags, sizeof(tags));
    cp_get_prop("ro.debuggable", deb, sizeof(deb));
    cp_get_prop("ro.secure", secure, sizeof(secure));
    cp_get_prop("ro.vendor.warranty_bit", warr, sizeof(warr));

    bp = cp_read_file_alloc("/system/build.prop", 65536U, NULL);
    if (bp == NULL || bp[0] == '\0') {
        free(bp);
        bp = cp_read_file_alloc("/vendor/build.prop", 65536U, NULL);
    }

    grab_build_prop(bp, "ro.build.fingerprint", file_fp, sizeof(file_fp));
    grab_build_prop(bp, "ro.build.tags", file_tags, sizeof(file_tags));
    free(bp);

    if (file_fp[0] != '\0' && fp[0] != '\0' && strcmp(file_fp, fp) != 0) {
        hit = 1;
        cp_append(detail, cap, "fingerprint getprop!=build.prop\n");
    }
    if (file_tags[0] != '\0' && tags[0] != '\0' && strcmp(file_tags, tags) != 0) {
        hit = 1;
        cp_append(detail, cap, "tags mismatch\n");
    }

    cp_get_prop("ro.system.build.fingerprint", sysfp, sizeof(sysfp));
    cp_get_prop("ro.vendor.build.fingerprint", venfp, sizeof(venfp));
    cp_get_prop("ro.bootimage.build.fingerprint", bootfp, sizeof(bootfp));

    if (fp[0] != '\0') {
        if (sysfp[0] != '\0' && strcmp(sysfp, fp) != 0) {
            cp_append(detail, cap, "note: system fp differs (OEM build split)\n");
        }
        if (venfp[0] != '\0' && strcmp(venfp, fp) != 0) {
            cp_append(detail, cap, "note: vendor fp differs (OEM build split)\n");
        }
        if (bootfp[0] != '\0' && strcmp(bootfp, fp) != 0) {
            cp_append(detail, cap, "note: bootimage fp differs\n");
        }
    }

    if (strcmp(deb, "1") == 0) {
        hit = 1;
        cp_append(detail, cap, "find ro.debuggable == 1\n");
    }
    if (strcmp(secure, "0") == 0) {
        hit = 1;
        cp_append(detail, cap, "find ro.secure == 0\n");
    }
    if (warr[0] != '\0' && strcmp(warr, "0") != 0) {
        hit = 1;
        cp_appendf(detail, cap, "ro.vendor.warranty_bit=%s\n", warr);
    }

    cp_get_prop("ro.boot.vbmeta.digest", digest, sizeof(digest));
    cp_get_prop("ro.boot.verifiedbootstate", vbs, sizeof(vbs));
    if (digest[0] == '\0' && vbs[0] != '\0') {
        cp_append(detail, cap, "vbmeta.digest empty\n");
    }

    cp_appendf(detail, cap, "fp_prop=%.80s\nfp_file=%.80s\nsys_fp=%.80s\nven_fp=%.60s",
               fp, file_fp, sysfp, venfp);
    if (hit) {
        cp_append(detail, cap, "\nFind Prop Modify Mark");
    }
    return hit ? CP_HIT : CP_CLEAN;
}
