#define VK_NO_PROTOTYPES
#include "core_probe_support.h"

#ifdef __ANDROID__
#include <vulkan/vulkan.h>
#endif

/*
 * Pure-C11 Atomic Probe: Direct libvulkan.so GPU Identity, Unique UUIDs & Virtual/Server GPU Inspection
 *
 * Extracts all Vulkan hardware/driver unique identifiers & fingerprint fields:
 *   1. deviceUUID        (128-bit UUID from VkPhysicalDeviceIDProperties)
 *   2. driverUUID        (128-bit UUID from VkPhysicalDeviceIDProperties)
 *   3. pipelineCacheUUID (128-bit UUID from VkPhysicalDeviceProperties; literal "SwiftShaderUUID" on SwiftShader)
 *   4. deviceLUID        (64-bit LUID + nodeMask when deviceLUIDValid == VK_TRUE)
 *   5. PCI Bus BDF       (domain:bus:device.func from VK_EXT_pci_bus_info if present — server PCIe GPU tell!)
 *   6. vendorID / deviceID / driverVersion / apiVersion / driverID / driverName / driverInfo
 *
 * Risk tags emitted:
 *   - vulkan gpu error(kind=cpu_device)             : deviceType == VK_PHYSICAL_DEVICE_TYPE_CPU (4)
 *   - vulkan gpu error(kind=virtual_device)         : deviceType == VK_PHYSICAL_DEVICE_TYPE_VIRTUAL_GPU (3)
 *   - vulkan gpu error(kind=swiftshader_gpu)        : SwiftShaderUUID / Google SwiftShader / llvmpipe / gfxstream
 *   - vulkan gpu error(kind=pci_or_server_gpu)      : Discrete/PCIe GPU (AMD/NVIDIA/Intel/VirtIO/Mesa RADV/Venus) on Android
 *   - vulkan gpu error(kind=invalid_or_zero_uuid)   : Spoofed Vulkan wrapper returning all-zero deviceUUID/driverUUID
 *   - vulkan gpu error(kind=no_physical_gpu)        : No usable Vulkan physical device
 */

#ifdef __ANDROID__
static const char *vk_dev_type_name(VkPhysicalDeviceType t)
{
    switch (t) {
        case VK_PHYSICAL_DEVICE_TYPE_OTHER:          return "OTHER(0)";
        case VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU: return "INTEGRATED_GPU(1)";
        case VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU:   return "DISCRETE_GPU(2)";
        case VK_PHYSICAL_DEVICE_TYPE_VIRTUAL_GPU:    return "VIRTUAL_GPU(3)";
        case VK_PHYSICAL_DEVICE_TYPE_CPU:            return "CPU(4)";
        default:                                     return "UNKNOWN";
    }
}

static void format_uuid_36(const uint8_t u[VK_UUID_SIZE], char *out, size_t cap)
{
    cp_init_detail(out, cap);
    cp_appendf(out, cap,
               "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
               u[0], u[1], u[2], u[3], u[4], u[5], u[6], u[7],
               u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]);
}

static int uuid_is_all_zero(const uint8_t u[VK_UUID_SIZE])
{
    size_t i;
    for (i = 0U; i < (size_t)VK_UUID_SIZE; ++i) {
        if (u[i] != 0U) {
            return 0;
        }
    }
    return 1;
}

static int uuid_is_rfc4122_v4_or_v5(const uint8_t u[VK_UUID_SIZE])
{
    unsigned int ver = (unsigned int)((u[6] >> 4) & 0x0FU);
    unsigned int var = (unsigned int)(u[8] & 0xC0U);
    return ((ver == 4U || ver == 5U) && var == 0x80U) ? 1 : 0;
}

static int uuid_ascii_preview(const uint8_t u[VK_UUID_SIZE], char *out, size_t cap)
{
    size_t len = 0U;
    size_t i;
    cp_init_detail(out, cap);
    for (i = 0U; i < (size_t)VK_UUID_SIZE; ++i) {
        if (u[i] == 0U) {
            break;
        }
        if (u[i] < 0x20U || u[i] > 0x7EU) {
            return 0;
        }
        ++len;
    }
    if (len < 6U) {
        return 0;
    }
    if (len >= cap) {
        len = cap - 1U;
    }
    memcpy(out, u, len);
    out[len] = '\0';
    return 1;
}
#endif

int probe_vulkan_gpu(char *detail, size_t cap)
{
#ifdef __ANDROID__
    static const char *const sw_tokens[] = {
        "swiftshader",
        "llvmpipe",
        "lavapipe",
        "softpipe",
        "gfxstream",
        "goldfish",
        "cuttlefish",
        "virgl",
        "venus",
        "bluestacks",
        "bignox",
        NULL
    };
    char vk_prop[PROP_VALUE_MAX];
    void *vk_lib;
    PFN_vkGetInstanceProcAddr p_get_proc = (PFN_vkGetInstanceProcAddr)0;
    PFN_vkCreateInstance p_create_inst = (PFN_vkCreateInstance)0;
    PFN_vkDestroyInstance p_destroy_inst = (PFN_vkDestroyInstance)0;
    PFN_vkEnumeratePhysicalDevices p_enum_devs = (PFN_vkEnumeratePhysicalDevices)0;
    PFN_vkGetPhysicalDeviceProperties p_get_props = (PFN_vkGetPhysicalDeviceProperties)0;
    PFN_vkGetPhysicalDeviceProperties2 p_get_props2 = (PFN_vkGetPhysicalDeviceProperties2)0;
    PFN_vkEnumerateDeviceExtensionProperties p_enum_exts = (PFN_vkEnumerateDeviceExtensionProperties)0;
    void *sym;
    VkApplicationInfo app_info;
    VkInstanceCreateInfo create_info;
    VkInstance instance = VK_NULL_HANDLE;
    VkResult vr;
    uint32_t dev_count = 0U;
    VkPhysicalDevice devs[8];
    uint32_t i;
    int hit = 0;

    cp_init_detail(detail, cap);
    cp_get_prop("ro.hardware.vulkan", vk_prop, sizeof(vk_prop));

    if (cp_blob_has_ci(vk_prop, "pastel") ||
        cp_blob_has_ci(vk_prop, "swiftshader") ||
        cp_blob_has_ci(vk_prop, "ranchu") ||
        cp_blob_has_ci(vk_prop, "goldfish")) {
        hit = 1;
        cp_appendf(detail, cap, "vulkan gpu error(kind=swiftshader_gpu) ro.hardware.vulkan=%s\n", vk_prop);
    }

    vk_lib = dlopen("libvulkan.so", RTLD_NOW | RTLD_LOCAL);
    if (vk_lib == NULL) {
        cp_appendf(detail, cap, "libvulkan.so unavailable (%s) ro.hardware.vulkan=%s",
                   dlerror(), vk_prop[0] ? vk_prop : "(empty)");
        return hit ? CP_HIT : CP_NA;
    }

    sym = dlsym(vk_lib, "vkGetInstanceProcAddr");
    memcpy(&p_get_proc, &sym, sizeof(sym));
    if (p_get_proc == (PFN_vkGetInstanceProcAddr)0) {
        dlclose(vk_lib);
        cp_append(detail, cap, "vkGetInstanceProcAddr missing in libvulkan.so");
        return hit ? CP_HIT : CP_NA;
    }

    p_create_inst = (PFN_vkCreateInstance)p_get_proc(VK_NULL_HANDLE, "vkCreateInstance");
    if (p_create_inst == (PFN_vkCreateInstance)0) {
        dlclose(vk_lib);
        cp_append(detail, cap, "vkCreateInstance missing");
        return hit ? CP_HIT : CP_NA;
    }

    memset(&app_info, 0, sizeof(app_info));
    app_info.sType = VK_STRUCTURE_TYPE_APPLICATION_INFO;
    app_info.pApplicationName = "envscan";
    app_info.applicationVersion = 1U;
    app_info.pEngineName = "envscan";
    app_info.engineVersion = 1U;
    app_info.apiVersion = VK_API_VERSION_1_1;

    memset(&create_info, 0, sizeof(create_info));
    create_info.sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO;
    create_info.pApplicationInfo = &app_info;

    vr = p_create_inst(&create_info, NULL, &instance);
    if (vr != VK_SUCCESS || instance == VK_NULL_HANDLE) {
        app_info.apiVersion = VK_API_VERSION_1_0;
        vr = p_create_inst(&create_info, NULL, &instance);
    }
    if (vr != VK_SUCCESS || instance == VK_NULL_HANDLE) {
        dlclose(vk_lib);
        if (vr == VK_ERROR_INCOMPATIBLE_DRIVER && vk_prop[0] == '\0') {
            cp_appendf(detail, cap,
                       "vulkan gpu error(kind=no_physical_gpu) vkCreateInstance=%d ro.hardware.vulkan=(empty)",
                       (int)vr);
            return CP_HIT;
        }
        cp_appendf(detail, cap, "vkCreateInstance failed rc=%d ro.hardware.vulkan=%s",
                   (int)vr, vk_prop[0] ? vk_prop : "(empty)");
        return hit ? CP_HIT : CP_NA;
    }

    p_destroy_inst = (PFN_vkDestroyInstance)p_get_proc(instance, "vkDestroyInstance");
    p_enum_devs = (PFN_vkEnumeratePhysicalDevices)p_get_proc(instance, "vkEnumeratePhysicalDevices");
    p_get_props = (PFN_vkGetPhysicalDeviceProperties)p_get_proc(instance, "vkGetPhysicalDeviceProperties");
    p_enum_exts = (PFN_vkEnumerateDeviceExtensionProperties)p_get_proc(instance, "vkEnumerateDeviceExtensionProperties");
    p_get_props2 = (PFN_vkGetPhysicalDeviceProperties2)p_get_proc(instance, "vkGetPhysicalDeviceProperties2");
    if (p_get_props2 == (PFN_vkGetPhysicalDeviceProperties2)0) {
        p_get_props2 = (PFN_vkGetPhysicalDeviceProperties2)p_get_proc(instance, "vkGetPhysicalDeviceProperties2KHR");
    }

    if (p_enum_devs == (PFN_vkEnumeratePhysicalDevices)0 ||
        p_get_props == (PFN_vkGetPhysicalDeviceProperties)0) {
        if (p_destroy_inst != (PFN_vkDestroyInstance)0) {
            p_destroy_inst(instance, NULL);
        }
        dlclose(vk_lib);
        cp_append(detail, cap, "vkEnumeratePhysicalDevices/vkGetPhysicalDeviceProperties missing");
        return hit ? CP_HIT : CP_NA;
    }

    vr = p_enum_devs(instance, &dev_count, NULL);
    if (vr != VK_SUCCESS || dev_count == 0U) {
        if (p_destroy_inst != (PFN_vkDestroyInstance)0) {
            p_destroy_inst(instance, NULL);
        }
        dlclose(vk_lib);
        cp_appendf(detail, cap,
                   "vulkan gpu error(kind=no_physical_gpu) enum_rc=%d device_count=%u ro.hardware.vulkan=%s",
                   (int)vr, dev_count, vk_prop[0] ? vk_prop : "(empty)");
        return CP_HIT;
    }

    if (dev_count > 8U) {
        dev_count = 8U;
    }
    memset(devs, 0, sizeof(devs));
    vr = p_enum_devs(instance, &dev_count, devs);

    for (i = 0U; i < dev_count; ++i) {
        VkPhysicalDeviceProperties props;
        VkPhysicalDeviceIDProperties id_props;
        VkPhysicalDeviceDriverProperties drv_props;
        VkPhysicalDevicePCIBusInfoPropertiesEXT pci_props;
        VkPhysicalDeviceProperties2 props2;
        int has_props2 = 0;
        int has_pci_ext = 0;
        int is_swift_or_sw = 0;
        int is_pci_or_server = 0;
        char dev_uuid_s[48];
        char drv_uuid_s[48];
        char cache_uuid_s[48];
        char cache_ascii[24];
        int k;

        if (devs[i] == VK_NULL_HANDLE) {
            continue;
        }
        memset(&props, 0, sizeof(props));
        p_get_props(devs[i], &props);

        /* Check if VK_EXT_pci_bus_info is advertised (PCIe server GPU tell) */
        if (p_enum_exts != (PFN_vkEnumerateDeviceExtensionProperties)0) {
            uint32_t ext_cnt = 0U;
            if (p_enum_exts(devs[i], NULL, &ext_cnt, NULL) == VK_SUCCESS && ext_cnt > 0U) {
                uint32_t cap_cnt = (ext_cnt > 512U) ? 512U : ext_cnt;
                VkExtensionProperties *exts = (VkExtensionProperties *)calloc(cap_cnt, sizeof(VkExtensionProperties));
                if (exts != NULL) {
                    uint32_t ei;
                    if (p_enum_exts(devs[i], NULL, &cap_cnt, exts) >= 0) {
                        for (ei = 0U; ei < cap_cnt; ++ei) {
                            if (strcmp(exts[ei].extensionName, "VK_EXT_pci_bus_info") == 0) {
                                has_pci_ext = 1;
                                break;
                            }
                        }
                    }
                    free(exts);
                }
            }
        }

        /* Query chained VkPhysicalDeviceIDProperties + DriverProperties + PCIBusInfo */
        memset(&id_props, 0, sizeof(id_props));
        id_props.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_ID_PROPERTIES;

        memset(&drv_props, 0, sizeof(drv_props));
        drv_props.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DRIVER_PROPERTIES;

        memset(&pci_props, 0, sizeof(pci_props));
        pci_props.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PCI_BUS_INFO_PROPERTIES_EXT;

        id_props.pNext = &drv_props;
        drv_props.pNext = has_pci_ext ? (void *)&pci_props : NULL;

        memset(&props2, 0, sizeof(props2));
        props2.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PROPERTIES_2;
        props2.pNext = &id_props;
        if (p_get_props2 != (PFN_vkGetPhysicalDeviceProperties2)0) {
            p_get_props2(devs[i], &props2);
            has_props2 = 1;
        }

        /* 1. Device type check */
        if (props.deviceType == VK_PHYSICAL_DEVICE_TYPE_CPU) {
            hit = 1;
            cp_append(detail, cap, "vulkan gpu error(kind=cpu_device)\n");
        } else if (props.deviceType == VK_PHYSICAL_DEVICE_TYPE_VIRTUAL_GPU) {
            hit = 1;
            cp_append(detail, cap, "vulkan gpu error(kind=virtual_device)\n");
        }

        /* 2. SwiftShader / software / virtual forwarder check */
        if (memcmp(props.pipelineCacheUUID, "SwiftShaderUUID", 15U) == 0 ||
            (props.vendorID == 0x1AE0U && props.deviceID == 0xC0DEU) ||
            drv_props.driverID == VK_DRIVER_ID_GOOGLE_SWIFTSHADER ||
            drv_props.driverID == VK_DRIVER_ID_MESA_LLVMPIPE ||
            drv_props.driverID == VK_DRIVER_ID_MESA_VENUS) {
            is_swift_or_sw = 1;
        }
        for (k = 0; sw_tokens[k] != NULL && !is_swift_or_sw; ++k) {
            if (cp_blob_has_ci(props.deviceName, sw_tokens[k]) ||
                cp_blob_has_ci(drv_props.driverName, sw_tokens[k]) ||
                cp_blob_has_ci(drv_props.driverInfo, sw_tokens[k])) {
                is_swift_or_sw = 1;
            }
        }
        if (is_swift_or_sw) {
            hit = 1;
            cp_append(detail, cap, "vulkan gpu error(kind=swiftshader_gpu)\n");
        }

        /* 3. Desktop / Cloud-Server PCIe GPU or Mesa open-source driver check */
        if (has_pci_ext ||
            props.deviceType == VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU ||
            props.vendorID == 0x1002U /* AMD */ ||
            props.vendorID == 0x10DEU /* NVIDIA */ ||
            props.vendorID == 0x8086U /* Intel */ ||
            props.vendorID == 0x1AF4U /* RedHat VirtIO */ ||
            props.vendorID == 0x10005U /* Mesa */ ||
            drv_props.driverID == VK_DRIVER_ID_MESA_RADV ||
            drv_props.driverID == VK_DRIVER_ID_MESA_TURNIP ||
            drv_props.driverID == VK_DRIVER_ID_MESA_PANVK) {
            is_pci_or_server = 1;
            hit = 1;
            cp_append(detail, cap, "vulkan gpu error(kind=pci_or_server_gpu)\n");
        }

        /* 4. Zero / uninitialized UUID check (incomplete Vulkan spoof shim) */
        if (has_props2 && (uuid_is_all_zero(id_props.deviceUUID) || uuid_is_all_zero(id_props.driverUUID))) {
            hit = 1;
            cp_append(detail, cap, "vulkan gpu error(kind=invalid_or_zero_uuid)\n");
        }

        /*
         * 5. Spoofed mobile GPU UUID / driverInfo check:
         *    - Real Qualcomm Adreno (0x5143) embeds LE vendorID (43 51) in deviceUUID/pipelineCacheUUID
         *      and structured uint32 tuple in driverUUID (never RFC-4122 UUIDv4/v5), and its Vulkan
         *      driverInfo starts with "Driver Build: ..." (never OpenGL ES GL_VERSION "OpenGL ES ...").
         *    - Real ARM Mali (0x13B5) encodes [deviceID_LE][01 00 00 00][00..00] in deviceUUID
         *      (never RFC-4122 UUIDv4/v5).
         */
        if (has_props2 && (props.vendorID == 0x5143U || props.vendorID == 0x13B5U)) {
            int fake_rfc_uuids = (uuid_is_rfc4122_v4_or_v5(id_props.deviceUUID) &&
                                  uuid_is_rfc4122_v4_or_v5(id_props.driverUUID) &&
                                  uuid_is_rfc4122_v4_or_v5(props.pipelineCacheUUID)) ? 1 : 0;
            int gl_in_vk_info = (props.vendorID == 0x5143U &&
                                 cp_blob_has_ci(drv_props.driverInfo, "OpenGL ES")) ? 1 : 0;
            if (fake_rfc_uuids || gl_in_vk_info) {
                hit = 1;
                cp_appendf(detail, cap,
                           "vulkan gpu error(kind=spoofed_gpu_uuid, fake_rfc_uuid=%d, gl_driver_info=%d)\n",
                           fake_rfc_uuids, gl_in_vk_info);
            }
        }

        format_uuid_36(id_props.deviceUUID, dev_uuid_s, sizeof(dev_uuid_s));
        format_uuid_36(id_props.driverUUID, drv_uuid_s, sizeof(drv_uuid_s));
        format_uuid_36(props.pipelineCacheUUID, cache_uuid_s, sizeof(cache_uuid_s));

        cp_appendf(detail, cap,
                   "gpu[%u]: %s | type=%s | vendor=0x%04x device=0x%08x drvVer=0x%08x api=%u.%u.%u\n"
                   "  deviceUUID       = %s\n"
                   "  driverUUID       = %s\n"
                   "  pipelineCacheUUID= %s",
                   i,
                   props.deviceName,
                   vk_dev_type_name(props.deviceType),
                   props.vendorID,
                   props.deviceID,
                   props.driverVersion,
                   VK_API_VERSION_MAJOR(props.apiVersion),
                   VK_API_VERSION_MINOR(props.apiVersion),
                   VK_API_VERSION_PATCH(props.apiVersion),
                   has_props2 ? dev_uuid_s : "na",
                   has_props2 ? drv_uuid_s : "na",
                   cache_uuid_s);
        if (uuid_ascii_preview(props.pipelineCacheUUID, cache_ascii, sizeof(cache_ascii))) {
            cp_appendf(detail, cap, " (ascii=\"%s\")", cache_ascii);
        }
        cp_append(detail, cap, "\n");

        if (has_props2 && id_props.deviceLUIDValid == VK_TRUE) {
            cp_appendf(detail, cap,
                       "  deviceLUID       = %02x%02x%02x%02x%02x%02x%02x%02x (nodeMask=0x%x)\n",
                       id_props.deviceLUID[0], id_props.deviceLUID[1],
                       id_props.deviceLUID[2], id_props.deviceLUID[3],
                       id_props.deviceLUID[4], id_props.deviceLUID[5],
                       id_props.deviceLUID[6], id_props.deviceLUID[7],
                       id_props.deviceNodeMask);
        } else {
            cp_append(detail, cap, "  deviceLUID       = not_applicable (LUIDValid=0)\n");
        }

        if (has_pci_ext) {
            cp_appendf(detail, cap,
                       "  pciBusBDF        = %04x:%02x:%02x.%u\n",
                       pci_props.pciDomain, pci_props.pciBus,
                       pci_props.pciDevice, pci_props.pciFunction);
        }

        if (drv_props.driverName[0] != '\0' || drv_props.driverID != 0) {
            cp_appendf(detail, cap,
                       "  driver           = %s (driverID=%d, info=%s)\n",
                       drv_props.driverName[0] ? drv_props.driverName : "?",
                       (int)drv_props.driverID,
                       drv_props.driverInfo[0] ? drv_props.driverInfo : "-");
        }
        (void)is_pci_or_server;
    }

    cp_appendf(detail, cap, "ro.hardware.vulkan=%s total_vk_gpus=%u",
               vk_prop[0] ? vk_prop : "(empty)", dev_count);

    if (p_destroy_inst != (PFN_vkDestroyInstance)0) {
        p_destroy_inst(instance, NULL);
    }
    dlclose(vk_lib);
    return hit ? CP_HIT : CP_CLEAN;
#else
    cp_set_str(detail, cap, "Vulkan check requires Android target");
    return CP_NA;
#endif
}
