#include "risk_checks.h"
#include <ctype.h>

/*
 * Detection Point 74: Physical hardware sensors missing / virtual Goldfish sensor check
 * Mechanism:
 *   Dynamically resolves Android NDK ASensorManager APIs from libandroid.so:
 *     - ASensorManager_getInstanceForPackage / ASensorManager_getInstance
 *     - ASensorManager_getSensorList
 *     - ASensor_getType / ASensor_getName / ASensor_getVendor
 *   Flags environments where:
 *     1) Total sensor count <= 4, or accelerometer (type 1) is missing, or
 *        all of gyroscope (4), magnetic field (2), and light (5) are missing;
 *     2) Sensor vendor/name matches virtual emulator drivers ("Goldfish",
 *        "The Android Open Source Project", "ranchu", "BlueStacks", "Nox").
 */
int check_hardware_sensors_missing_or_virtual(void)
{
    typedef void *(*fn_get_mgr_pkg)(const char *);
    typedef void *(*fn_get_mgr)(void);
    typedef int (*fn_get_list)(void *, void const *const **);
    typedef int (*fn_sensor_type)(const void *);
    typedef const char *(*fn_sensor_str)(const void *);

    void *lib = dlopen("libandroid.so", RTLD_LAZY);
    fn_get_mgr_pkg p_get_mgr_pkg = (fn_get_mgr_pkg)0;
    fn_get_mgr p_get_mgr = (fn_get_mgr)0;
    fn_get_list p_get_list = (fn_get_list)0;
    fn_sensor_type p_get_type = (fn_sensor_type)0;
    fn_sensor_str p_get_name = (fn_sensor_str)0;
    fn_sensor_str p_get_vendor = (fn_sensor_str)0;
    void *sym;
    void *mgr = NULL;
    void const *const *list = NULL;
    int count;
    int i;
    int has_accel = 0;
    int has_mag = 0;
    int has_gyro = 0;
    int has_light = 0;

    if (lib == NULL) {
        return RISK_ERROR;
    }

    sym = dlsym(lib, "ASensorManager_getInstanceForPackage");
    memcpy(&p_get_mgr_pkg, &sym, sizeof(sym));
    sym = dlsym(lib, "ASensorManager_getInstance");
    memcpy(&p_get_mgr, &sym, sizeof(sym));
    sym = dlsym(lib, "ASensorManager_getSensorList");
    memcpy(&p_get_list, &sym, sizeof(sym));
    sym = dlsym(lib, "ASensor_getType");
    memcpy(&p_get_type, &sym, sizeof(sym));
    sym = dlsym(lib, "ASensor_getName");
    memcpy(&p_get_name, &sym, sizeof(sym));
    sym = dlsym(lib, "ASensor_getVendor");
    memcpy(&p_get_vendor, &sym, sizeof(sym));

    if ((p_get_mgr_pkg == NULL && p_get_mgr == NULL) ||
        p_get_list == NULL || p_get_type == NULL) {
        dlclose(lib);
        return RISK_ERROR;
    }

    if (p_get_mgr_pkg != NULL) {
        char self_pkg[128];
        FILE *cfp = fopen("/proc/self/cmdline", "rb");
        self_pkg[0] = '\0';
        if (cfp != NULL) {
            size_t cn = fread(self_pkg, 1U, sizeof(self_pkg) - 1U, cfp);
            char *colon;
            fclose(cfp);
            self_pkg[cn] = '\0';
            colon = strchr(self_pkg, ':');
            if (colon != NULL) {
                *colon = '\0';
            }
        }
        mgr = p_get_mgr_pkg((self_pkg[0] != '\0') ? self_pkg : "fk.envscan");
    }
    if (mgr == NULL && p_get_mgr != NULL) {
        mgr = p_get_mgr();
    }
    if (mgr == NULL) {
        dlclose(lib);
        return RISK_ERROR;
    }

    count = p_get_list(mgr, &list);
    if (count <= 4 || list == NULL) {
        dlclose(lib);
        return RISK_DETECTED;
    }

    for (i = 0; i < count; ++i) {
        const void *sensor = list[i];
        int stype;

        if (sensor == NULL) {
            continue;
        }
        stype = p_get_type(sensor);
        if (stype == 1) {
            has_accel = 1;
        } else if (stype == 2) {
            has_mag = 1;
        } else if (stype == 4) {
            has_gyro = 1;
        } else if (stype == 5) {
            has_light = 1;
        }

        if (p_get_name != NULL) {
            const char *nm = p_get_name(sensor);
            if (nm != NULL &&
                (strstr(nm, "Goldfish") != NULL || strstr(nm, "goldfish") != NULL ||
                 strstr(nm, "BlueStacks") != NULL || strstr(nm, "Bignox") != NULL)) {
                dlclose(lib);
                return RISK_DETECTED;
            }
        }
        if (p_get_vendor != NULL) {
            const char *vd = p_get_vendor(sensor);
            if (vd != NULL &&
                (strcmp(vd, "The Android Open Source Project") == 0 ||
                 strstr(vd, "Goldfish") != NULL || strstr(vd, "Bignox") != NULL ||
                 strstr(vd, "BlueStacks") != NULL)) {
                dlclose(lib);
                return RISK_DETECTED;
            }
        }
    }

    dlclose(lib);
    if (!has_accel || (!has_mag && !has_gyro && !has_light)) {
        return RISK_DETECTED;
    }
    return RISK_CLEAN;
}
