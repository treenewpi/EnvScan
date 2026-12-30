#include "core_probe_support.h"

int probe_identity_graph(char *detail, size_t cap)
{
    char fp[PROP_VALUE_MAX];
    char brand[PROP_VALUE_MAX];
    char device[PROP_VALUE_MAX];
    char name[PROP_VALUE_MAX];
    int ok;
    int hit;

    cp_init_detail(detail, cap);
    cp_get_prop("ro.build.fingerprint", fp, sizeof(fp));
    cp_get_prop("ro.product.brand", brand, sizeof(brand));
    cp_get_prop("ro.product.device", device, sizeof(device));
    cp_get_prop("ro.product.name", name, sizeof(name));

    ok = (fp[0] != '\0' &&
          (brand[0] == '\0' || strstr(fp, brand) != NULL) &&
          (device[0] == '\0' || strstr(fp, device) != NULL)) ? 1 : 0;
    hit = !ok;

    cp_appendf(detail, cap, "fp=%.80s brand=%s device=%s name=%s", fp, brand, device, name);
    return hit ? CP_HIT : CP_CLEAN;
}
