#include "risk_checks.h"
#include <jni.h>
#include <ctype.h>
#include <stdlib.h>

#ifdef __ANDROID__
#include <android/log.h>
#define RISK_LOGI(...) __android_log_print(ANDROID_LOG_INFO, "RiskChecksJNI", __VA_ARGS__)
#else
#define RISK_LOGI(...) ((void)0)
#endif

/*
 * Master X-macro list of all 70 atomic native C risk detection points.
 * Each row binds:
 *   (index, category, c_func_name, JavaMethodName, vendor_provenance)
 */
#define RISK_NATIVE_CHECK_LIST(X) \
    /* 01_root_and_boot (11) */ \
    X(0,  "root_boot",       check_su_standard_paths,                      nativeCheckSuStandardPaths,                    "Bangcle/ijiami/Naga") \
    X(1,  "root_boot",       check_su_custom_rom_backdoors,                nativeCheckSuCustomRomBackdoors,               "Naga") \
    X(2,  "root_boot",       check_faccessat_direct_syscall,               nativeCheckFaccessatDirectSyscall,             "ijiami") \
    X(3,  "root_boot",       check_magisk_mountinfo,                       nativeCheckMagiskMountinfo,                    "Bangcle/Naga") \
    X(4,  "root_boot",       check_magisk_proc_maps,                       nativeCheckMagiskProcMaps,                     "Bangcle") \
    X(5,  "root_boot",       check_system_partition_rw,                    nativeCheckSystemPartitionRw,                  "Bangcle/Naga") \
    X(6,  "root_boot",       check_selinux_permissive_or_disabled,         nativeCheckSelinuxPermissiveOrDisabled,        "ijiami") \
    X(7,  "root_boot",       check_ro_debuggable_and_test_keys,            nativeCheckRoDebuggableAndTestKeys,            "Bangcle/Naga") \
    X(8,  "root_boot",       check_bootloader_verified_boot_state,         nativeCheckBootloaderVerifiedBootState,        "Naga") \
    X(9,  "root_boot",       check_oem_unlock_allowed,                     nativeCheckOemUnlockAllowed,                   "Naga") \
    X(10, "root_boot",       check_root_hook_manager_packages,             nativeCheckRootHookManagerPackages,            "Bangcle") \
    /* 02_debugger_and_trace (13) */ \
    X(11, "debug_trace",     check_proc_status_tracerpid,                  nativeCheckProcStatusTracerpid,                "Bangcle/ijiami") \
    X(12, "debug_trace",     check_task_stat_tracing_stop,                 nativeCheckTaskStatTracingStop,                "Naga") \
    X(13, "debug_trace",     check_proc_wchan_ptrace_stop,                 nativeCheckProcWchanPtraceStop,                "ijiami") \
    X(14, "debug_trace",     check_elf_dt_debug_rdebug,                    nativeCheckElfDtDebugRdebug,                   "Bangcle/ijiami") \
    X(15, "debug_trace",     check_atrace_ftrace_enabled,                  nativeCheckAtraceFtraceEnabled,                "Bangcle") \
    X(16, "debug_trace",     check_usb_debugging_enabled,                  nativeCheckUsbDebuggingEnabled,                "Bangcle/Naga") \
    X(17, "debug_trace",     check_tcp_adb_port,                           nativeCheckTcpAdbPort,                         "Bangcle") \
    X(18, "debug_trace",     check_parent_process_debugger,                nativeCheckParentProcessDebugger,              "Bangcle/Naga") \
    X(19, "debug_trace",     check_ptrace_traceme_occupied,                nativeCheckPtraceTracemeOccupied,              "Bangcle/ijiami/Naga") \
    X(20, "debug_trace",     check_jdwp_debugger_active,                   nativeCheckJdwpDebuggerActive,                 "Bangcle/ijiami/Naga") \
    X(21, "debug_trace",     check_debugger_timing_anomaly,                nativeCheckDebuggerTimingAnomaly,              "Bangcle/Naga") \
    X(22, "debug_trace",     check_art_method_tracing_active,              nativeCheckArtMethodTracingActive,             "ijiami") \
    X(23, "debug_trace",     check_sigaction_handler_hook,                 nativeCheckSigactionHandlerHook,               "ijiami") \
    /* 03_hook_and_inject (18) */ \
    X(24, "hook_inject",     check_xposed_proc_maps,                       nativeCheckXposedProcMaps,                     "Bangcle/Naga") \
    X(25, "hook_inject",     check_edxposed_riru_files,                    nativeCheckEdxposedRiruFiles,                  "Naga") \
    X(26, "hook_inject",     check_substrate_proc_maps,                    nativeCheckSubstrateProcMaps,                  "ijiami") \
    X(27, "hook_inject",     check_bytehook_dobby_maps,                    nativeCheckBytehookDobbyMaps,                  "Naga") \
    X(28, "hook_inject",     check_frida_proc_maps,                        nativeCheckFridaProcMaps,                      "Bangcle/Naga") \
    X(29, "hook_inject",     check_frida_task_threads,                     nativeCheckFridaTaskThreads,                   "Bangcle/Naga") \
    X(30, "hook_inject",     check_frida_server_port,                      nativeCheckFridaServerPort,                    "Bangcle/Naga") \
    X(31, "hook_inject",     check_proc_fd_suspicious_links,               nativeCheckProcFdSuspiciousLinks,              "Bangcle/ijiami/Naga") \
    X(32, "hook_inject",     check_system_lib_path_regex,                  nativeCheckSystemLibPathRegex,                 "Bangcle") \
    X(33, "hook_inject",     check_dalvik_vm_lib_tamper,                   nativeCheckDalvikVmLibTamper,                  "Bangcle/Naga") \
    X(34, "hook_inject",     check_arm64_inline_hook_prologue,             nativeCheckArm64InlineHookPrologue,            "Naga") \
    X(35, "hook_inject",     check_proc_mem_inotify_access,                nativeCheckProcMemInotifyAccess,               "Naga") \
    X(36, "hook_inject",     check_blackdex_and_lsphooker_maps,            nativeCheckBlackdexAndLsphookerMaps,           "Bangcle/Naga") \
    X(37, "hook_inject",     check_elf_text_segment_crc,                   nativeCheckElfTextSegmentCrc,                  "Bangcle") \
    X(38, "hook_inject",     check_solist_maps_mismatch,                   nativeCheckSolistMapsMismatch,                 "ijiami/Naga") \
    X(39, "hook_inject",     check_pms_hook_and_sigkiller,                 nativeCheckPmsHookAndSigkiller,                "Bangcle/ijiami") \
    X(40, "hook_inject",     check_rwx_anonymous_or_deleted_exec_maps,     nativeCheckRwxAnonymousOrDeletedExecMaps,      "ijiami") \
    X(41, "hook_inject",     check_sandhook_pine_epic_maps,                nativeCheckSandhookPineEpicMaps,               "Bangcle/ijiami/Naga") \
    /* 04_emulator_and_abi (18) */ \
    X(42, "emulator_abi",    check_qemu_device_pipes,                      nativeCheckQemuDevicePipes,                    "ijiami") \
    X(43, "emulator_abi",    check_qemu_tty_goldfish_driver,               nativeCheckQemuTtyGoldfishDriver,              "ijiami") \
    X(44, "emulator_abi",    check_qemu_system_properties,                 nativeCheckQemuSystemProperties,               "ijiami") \
    X(45, "emulator_abi",    check_nox_emulator_artifacts,                 nativeCheckNoxEmulatorArtifacts,               "ijiami") \
    X(46, "emulator_abi",    check_bluestacks_artifacts,                   nativeCheckBluestacksArtifacts,                "Bangcle") \
    X(47, "emulator_abi",    check_vphonegaga_virtual_phone,               nativeCheckVphonegagaVirtualPhone,             "Naga") \
    X(48, "emulator_abi",    check_x86_houdini_emulation_files,            nativeCheckX86HoudiniEmulationFiles,           "Naga") \
    X(49, "emulator_abi",    check_system_elf_machine_mismatch,            nativeCheckSystemElfMachineMismatch,           "ijiami") \
    X(50, "emulator_abi",    check_raw_dev_properties_emulator,            nativeCheckRawDevPropertiesEmulator,           "ijiami") \
    X(51, "emulator_abi",    check_cpu_freq_and_hypervisor,                nativeCheckCpuFreqAndHypervisor,               "Bangcle") \
    X(52, "emulator_abi",    check_emulator_build_fingerprint,             nativeCheckEmulatorBuildFingerprint,           "Bangcle/ijiami/Naga") \
    X(53, "emulator_abi",    check_bogus_wlan_mac_address,                 nativeCheckBogusWlanMacAddress,                "Bangcle") \
    X(54, "emulator_abi",    check_uname_kernel_arch_and_release,          nativeCheckUnameKernelArchAndRelease,          "Bangcle") \
    X(55, "emulator_abi",    check_cloud_phone_rockchip_board,             nativeCheckCloudPhoneRockchipBoard,            "ijiami/Naga") \
    X(56, "emulator_abi",    check_bogus_device_serial_uuid,               nativeCheckBogusDeviceSerialUuid,              "Bangcle") \
    X(57, "emulator_abi",    check_egl_gl_renderer_virtual_gpu,            nativeCheckEglGlRendererVirtualGpu,            "VirtualGPU/EGL") \
    X(58, "emulator_abi",    check_baseband_ril_missing_or_virtual,        nativeCheckBasebandRilMissingOrVirtual,        "Bangcle/ijiami") \
    X(59, "emulator_abi",    check_hardware_sensors_missing_or_virtual,    nativeCheckHardwareSensorsMissingOrVirtual,    "NDK_ASensorManager") \
    /* 05_virtual_and_sandbox (6) */ \
    X(60, "virtual_sandbox", check_multi_user_dual_open,                   nativeCheckMultiUserDualOpen,                  "Bangcle/Naga") \
    X(61, "virtual_sandbox", check_virtual_app_sandbox_path,               nativeCheckVirtualAppSandboxPath,              "Bangcle") \
    X(62, "virtual_sandbox", check_container_init_proc1,                   nativeCheckContainerInitProc1,                 "Naga") \
    X(63, "virtual_sandbox", check_yunos_and_knox_env,                     nativeCheckYunosAndKnoxEnv,                    "Bangcle/ijiami/Naga") \
    X(64, "virtual_sandbox", check_instrumentation_and_classloader_tamper, nativeCheckInstrumentationAndClassloaderTamper,"Bangcle/ijiami") \
    X(65, "virtual_sandbox", check_self_cgroup_and_overlay_mounts,         nativeCheckSelfCgroupAndOverlayMounts,         "Container/OverlayFS") \
    /* 06_network_and_device_fraud (8) */ \
    X(66, "network_fraud",   check_vpn_tunnel_interface,                   nativeCheckVpnTunnelInterface,                 "Bangcle") \
    X(67, "network_fraud",   check_http_wifi_proxy,                        nativeCheckHttpWifiProxy,                      "Bangcle/Naga") \
    X(68, "network_fraud",   check_mock_location_enabled,                  nativeCheckMockLocationEnabled,                "Bangcle") \
    X(69, "network_fraud",   check_game_cheat_plugin,                      nativeCheckGameCheatPlugin,                    "Bangcle") \
    X(70, "network_fraud",   check_screen_sharing_display,                 nativeCheckScreenSharingDisplay,               "Bangcle") \
    X(71, "network_fraud",   check_user_mitm_ca_certificates,              nativeCheckUserMitmCaCertificates,             "Bangcle/Naga") \
    X(72, "network_fraud",   check_active_call_fraud_state,                nativeCheckActiveCallFraudState,               "Bangcle") \
    X(73, "network_fraud",   check_accessibility_uiautomator_hijack,       nativeCheckAccessibilityUiautomatorHijack,     "Bangcle")

typedef struct {
    int id;
    const char *category;
    const char *name;
    const char *jni_name;
    const char *vendors;
    int (*fn)(void);
} risk_check_desc_t;

static const risk_check_desc_t g_native_checks[] = {
#define RISK_DESC_ROW(id, cat, cfn, jfn, vend) { (id), (cat), #cfn, #jfn, (vend), (cfn) },
    RISK_NATIVE_CHECK_LIST(RISK_DESC_ROW)
#undef RISK_DESC_ROW
};

#define RISK_NATIVE_CHECK_COUNT ((int)(sizeof(g_native_checks) / sizeof(g_native_checks[0])))

/* Generate static JNI exports for all 70 individual native C checks */
#define DEFINE_INDIVIDUAL_JNI(id, cat, cfn, jfn, vend) \
    JNIEXPORT jint JNICALL Java_com_icode_risk_RiskDetector_##jfn(JNIEnv *env, jclass clazz) \
    { \
        (void)env; \
        (void)clazz; \
        return (jint)cfn(); \
    }

RISK_NATIVE_CHECK_LIST(DEFINE_INDIVIDUAL_JNI)
#undef DEFINE_INDIVIDUAL_JNI

static int risk_jni_clear_exc(JNIEnv *env)
{
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        return 1;
    }
    return 0;
}

static int risk_str_contains_ci(const char *hay, const char *needle)
{
    size_t nlen;
    size_t i;

    if (hay == NULL || needle == NULL || needle[0] == '\0') {
        return 0;
    }
    nlen = strlen(needle);
    for (i = 0; hay[i] != '\0'; ++i) {
        size_t k = 0;
        while (k < nlen && hay[i + k] != '\0' &&
               tolower((unsigned char)hay[i + k]) ==
               tolower((unsigned char)needle[k])) {
            ++k;
        }
        if (k == nlen) {
            return 1;
        }
    }
    return 0;
}

/* =========================================================================
 * Android JNI Framework Reflection Checks (6 checks via JNIEnv / Context)
 * ========================================================================= */

/*
 * JNI Check 1: android.os.Debug.isDebuggerConnected() / waitingForDebugger()
 * Provenance: 梆梆 libDexHelper.so, 爱加密 libexec.so, 娜迦 libxloader.so
 */
JNIEXPORT jint JNICALL
Java_com_icode_risk_RiskDetector_nativeCheckJavaDebuggerConnected(JNIEnv *env, jclass clazz)
{
    jclass dbg_cls;
    jmethodID mid_conn;
    jmethodID mid_wait;
    jboolean is_conn = JNI_FALSE;
    jboolean is_wait = JNI_FALSE;

    (void)clazz;
    dbg_cls = (*env)->FindClass(env, "android/os/Debug");
    if (risk_jni_clear_exc(env) || dbg_cls == NULL) {
        return RISK_ERROR;
    }

    mid_conn = (*env)->GetStaticMethodID(env, dbg_cls, "isDebuggerConnected", "()Z");
    if (!risk_jni_clear_exc(env) && mid_conn != NULL) {
        is_conn = (*env)->CallStaticBooleanMethod(env, dbg_cls, mid_conn);
        (void)risk_jni_clear_exc(env);
    }

    mid_wait = (*env)->GetStaticMethodID(env, dbg_cls, "waitingForDebugger", "()Z");
    if (!risk_jni_clear_exc(env) && mid_wait != NULL) {
        is_wait = (*env)->CallStaticBooleanMethod(env, dbg_cls, mid_wait);
        (void)risk_jni_clear_exc(env);
    }

    (*env)->DeleteLocalRef(env, dbg_cls);
    return (is_conn == JNI_TRUE || is_wait == JNI_TRUE) ? RISK_DETECTED : RISK_CLEAN;
}

/*
 * JNI Check 2: Thread.currentThread().getStackTrace() Java hook frame check
 * Provenance: 爱加密 libexec.so @ 0xfd608 / 0x108080, 梆梆 libbangcle_risk.so
 */
JNIEXPORT jint JNICALL
Java_com_icode_risk_RiskDetector_nativeCheckJavaStackTraceHooks(JNIEnv *env, jclass clazz)
{
    static const char *const bad_frames[] = {
        "de.robv.android.xposed",
        "XposedBridge",
        "LSPosed",
        "EdXposed",
        "com.elderdrivers.riru",
        "com.swift.sandhook",
        "top.canyie.pine",
        "me.weishu.epic",
        "me.weishu.exp",
        "com.saurik.substrate"
    };
    jclass thr_cls;
    jclass ste_cls;
    jmethodID mid_cur;
    jmethodID mid_trace;
    jmethodID mid_clsname;
    jobject cur_thr;
    jobjectArray frames;
    jsize len;
    jsize i;
    int result = RISK_CLEAN;

    (void)clazz;
    thr_cls = (*env)->FindClass(env, "java/lang/Thread");
    if (risk_jni_clear_exc(env) || thr_cls == NULL) {
        return RISK_ERROR;
    }
    ste_cls = (*env)->FindClass(env, "java/lang/StackTraceElement");
    if (risk_jni_clear_exc(env) || ste_cls == NULL) {
        (*env)->DeleteLocalRef(env, thr_cls);
        return RISK_ERROR;
    }

    mid_cur = (*env)->GetStaticMethodID(env, thr_cls, "currentThread", "()Ljava/lang/Thread;");
    (void)risk_jni_clear_exc(env);
    mid_trace = (*env)->GetMethodID(env, thr_cls, "getStackTrace", "()[Ljava/lang/StackTraceElement;");
    (void)risk_jni_clear_exc(env);
    mid_clsname = (*env)->GetMethodID(env, ste_cls, "getClassName", "()Ljava/lang/String;");
    if (risk_jni_clear_exc(env) || mid_cur == NULL || mid_trace == NULL || mid_clsname == NULL) {
        return RISK_ERROR;
    }

    cur_thr = (*env)->CallStaticObjectMethod(env, thr_cls, mid_cur);
    if (risk_jni_clear_exc(env) || cur_thr == NULL) {
        return RISK_ERROR;
    }
    frames = (jobjectArray)(*env)->CallObjectMethod(env, cur_thr, mid_trace);
    if (risk_jni_clear_exc(env) || frames == NULL) {
        (*env)->DeleteLocalRef(env, cur_thr);
        return RISK_ERROR;
    }

    len = (*env)->GetArrayLength(env, frames);
    for (i = 0; i < len && result == RISK_CLEAN; ++i) {
        jobject elem = (*env)->GetObjectArrayElement(env, frames, i);
        if (!risk_jni_clear_exc(env) && elem != NULL) {
            jstring jcn = (jstring)(*env)->CallObjectMethod(env, elem, mid_clsname);
            if (!risk_jni_clear_exc(env) && jcn != NULL) {
                const char *cn = (*env)->GetStringUTFChars(env, jcn, NULL);
                if (cn != NULL) {
                    size_t k;
                    for (k = 0; k < sizeof(bad_frames) / sizeof(bad_frames[0]); ++k) {
                        if (risk_str_contains_ci(cn, bad_frames[k])) {
                            result = RISK_DETECTED;
                            break;
                        }
                    }
                    (*env)->ReleaseStringUTFChars(env, jcn, cn);
                }
                (*env)->DeleteLocalRef(env, jcn);
            }
            (*env)->DeleteLocalRef(env, elem);
        }
    }

    (*env)->DeleteLocalRef(env, frames);
    (*env)->DeleteLocalRef(env, cur_thr);
    (*env)->DeleteLocalRef(env, ste_cls);
    (*env)->DeleteLocalRef(env, thr_cls);
    return result;
}

/*
 * JNI Check 3: ActivityThread PMS Proxy.isProxyClass, mInstrumentation & ClassLoader tamper
 * Provenance: 爱加密 libexec.so @ 0x6a6b8, 0x740e0, 0x7b668; 梆梆 libbangcle_risk.so
 */
JNIEXPORT jint JNICALL
Java_com_icode_risk_RiskDetector_nativeCheckJavaPmsProxyAndClassLoader(
    JNIEnv *env, jclass clazz, jobject context)
{
    jclass at_cls;
    jclass proxy_cls;
    jclass obj_cls;
    jclass cls_cls;
    jmethodID mid_cur_at;
    jmethodID mid_get_pm;
    jmethodID mid_is_proxy;
    jmethodID mid_get_cls;
    jmethodID mid_cls_name;
    jobject at_obj = NULL;
    int checked_any = 0;

    (void)clazz;
    at_cls = (*env)->FindClass(env, "android/app/ActivityThread");
    if (risk_jni_clear_exc(env) || at_cls == NULL) {
        return RISK_ERROR;
    }
    proxy_cls = (*env)->FindClass(env, "java/lang/reflect/Proxy");
    if (risk_jni_clear_exc(env) || proxy_cls == NULL) {
        return RISK_ERROR;
    }
    obj_cls = (*env)->FindClass(env, "java/lang/Object");
    if (risk_jni_clear_exc(env) || obj_cls == NULL) {
        return RISK_ERROR;
    }
    cls_cls = (*env)->FindClass(env, "java/lang/Class");
    if (risk_jni_clear_exc(env) || cls_cls == NULL) {
        return RISK_ERROR;
    }

    mid_is_proxy = (*env)->GetStaticMethodID(env, proxy_cls, "isProxyClass", "(Ljava/lang/Class;)Z");
    (void)risk_jni_clear_exc(env);
    mid_get_cls = (*env)->GetMethodID(env, obj_cls, "getClass", "()Ljava/lang/Class;");
    (void)risk_jni_clear_exc(env);
    mid_cls_name = (*env)->GetMethodID(env, cls_cls, "getName", "()Ljava/lang/String;");
    if (risk_jni_clear_exc(env) || mid_is_proxy == NULL || mid_get_cls == NULL ||
        mid_cls_name == NULL) {
        return RISK_ERROR;
    }

    /* 1. Check ActivityThread.getPackageManager() against java.lang.reflect.Proxy.isProxyClass */
    mid_get_pm = (*env)->GetStaticMethodID(
        env, at_cls, "getPackageManager", "()Landroid/content/pm/IPackageManager;");
    if (!risk_jni_clear_exc(env) && mid_get_pm != NULL) {
        jobject pm_obj = (*env)->CallStaticObjectMethod(env, at_cls, mid_get_pm);
        if (!risk_jni_clear_exc(env) && pm_obj != NULL) {
            jobject pm_cls = (*env)->CallObjectMethod(env, pm_obj, mid_get_cls);
            checked_any = 1;
            if (!risk_jni_clear_exc(env) && pm_cls != NULL) {
                jboolean proxied = (*env)->CallStaticBooleanMethod(
                    env, proxy_cls, mid_is_proxy, pm_cls);
                (void)risk_jni_clear_exc(env);
                (*env)->DeleteLocalRef(env, pm_cls);
                if (proxied == JNI_TRUE) {
                    (*env)->DeleteLocalRef(env, pm_obj);
                    return RISK_DETECTED;
                }
            }
            (*env)->DeleteLocalRef(env, pm_obj);
        }
    }

    /* 2. Check ActivityThread.currentActivityThread().getInstrumentation() class */
    mid_cur_at = (*env)->GetStaticMethodID(
        env, at_cls, "currentActivityThread", "()Landroid/app/ActivityThread;");
    if (!risk_jni_clear_exc(env) && mid_cur_at != NULL) {
        at_obj = (*env)->CallStaticObjectMethod(env, at_cls, mid_cur_at);
        if (!risk_jni_clear_exc(env) && at_obj != NULL) {
            jmethodID mid_inst = (*env)->GetMethodID(
                env, at_cls, "getInstrumentation", "()Landroid/app/Instrumentation;");
            if (!risk_jni_clear_exc(env) && mid_inst != NULL) {
                jobject inst_obj = (*env)->CallObjectMethod(env, at_obj, mid_inst);
                if (!risk_jni_clear_exc(env) && inst_obj != NULL) {
                    jobject inst_cls = (*env)->CallObjectMethod(env, inst_obj, mid_get_cls);
                    checked_any = 1;
                    if (!risk_jni_clear_exc(env) && inst_cls != NULL) {
                        jstring jname = (jstring)(*env)->CallObjectMethod(
                            env, inst_cls, mid_cls_name);
                        if (!risk_jni_clear_exc(env) && jname != NULL) {
                            const char *cname = (*env)->GetStringUTFChars(env, jname, NULL);
                            int bad = (cname != NULL &&
                                       strcmp(cname, "android.app.Instrumentation") != 0);
                            if (cname != NULL) {
                                (*env)->ReleaseStringUTFChars(env, jname, cname);
                            }
                            (*env)->DeleteLocalRef(env, jname);
                            if (bad) {
                                (*env)->DeleteLocalRef(env, inst_cls);
                                (*env)->DeleteLocalRef(env, inst_obj);
                                (*env)->DeleteLocalRef(env, at_obj);
                                return RISK_DETECTED;
                            }
                        }
                        (*env)->DeleteLocalRef(env, inst_cls);
                    }
                    (*env)->DeleteLocalRef(env, inst_obj);
                }
            }
            (*env)->DeleteLocalRef(env, at_obj);
        }
    }

    /* 3. Check Context.getClassLoader() & ApplicationInfo.FLAG_DEBUGGABLE */
    if (context != NULL) {
        jclass ctx_cls = (*env)->FindClass(env, "android/content/Context");
        if (!risk_jni_clear_exc(env) && ctx_cls != NULL) {
            jmethodID mid_cl = (*env)->GetMethodID(
                env, ctx_cls, "getClassLoader", "()Ljava/lang/ClassLoader;");
            (void)risk_jni_clear_exc(env);
            jmethodID mid_ai = (*env)->GetMethodID(
                env, ctx_cls, "getApplicationInfo", "()Landroid/content/pm/ApplicationInfo;");
            (void)risk_jni_clear_exc(env);
            if (mid_cl != NULL) {
                jobject cl_obj = (*env)->CallObjectMethod(env, context, mid_cl);
                if (!risk_jni_clear_exc(env) && cl_obj != NULL) {
                    jobject cl_cls = (*env)->CallObjectMethod(env, cl_obj, mid_get_cls);
                    checked_any = 1;
                    if (!risk_jni_clear_exc(env) && cl_cls != NULL) {
                        jboolean cl_proxy = (*env)->CallStaticBooleanMethod(
                            env, proxy_cls, mid_is_proxy, cl_cls);
                        (void)risk_jni_clear_exc(env);
                        jstring jcl_name = (jstring)(*env)->CallObjectMethod(
                            env, cl_cls, mid_cls_name);
                        (void)risk_jni_clear_exc(env);
                        if (cl_proxy == JNI_TRUE) {
                            (*env)->DeleteLocalRef(env, cl_cls);
                            (*env)->DeleteLocalRef(env, cl_obj);
                            return RISK_DETECTED;
                        }
                        if (jcl_name != NULL) {
                            const char *cln = (*env)->GetStringUTFChars(env, jcl_name, NULL);
                            int suspicious = (cln != NULL &&
                                (risk_str_contains_ci(cln, "InMemoryDexClassLoader") ||
                                 risk_str_contains_ci(cln, "xposed") ||
                                 risk_str_contains_ci(cln, "va") ||
                                 risk_str_contains_ci(cln, "sandhook")));
                            if (cln != NULL) {
                                (*env)->ReleaseStringUTFChars(env, jcl_name, cln);
                            }
                            (*env)->DeleteLocalRef(env, jcl_name);
                            if (suspicious) {
                                (*env)->DeleteLocalRef(env, cl_cls);
                                (*env)->DeleteLocalRef(env, cl_obj);
                                return RISK_DETECTED;
                            }
                        }
                        (*env)->DeleteLocalRef(env, cl_cls);
                    }
                    (*env)->DeleteLocalRef(env, cl_obj);
                }
            }

            if (mid_ai != NULL) {
                jobject ai_obj = (*env)->CallObjectMethod(env, context, mid_ai);
                if (!risk_jni_clear_exc(env) && ai_obj != NULL) {
                    jclass ai_cls = (*env)->FindClass(env, "android/content/pm/ApplicationInfo");
                    if (!risk_jni_clear_exc(env) && ai_cls != NULL) {
                        jfieldID fid_flags = (*env)->GetFieldID(env, ai_cls, "flags", "I");
                        if (!risk_jni_clear_exc(env) && fid_flags != NULL) {
                            jint flags = (*env)->GetIntField(env, ai_obj, fid_flags);
                            checked_any = 1;
                            /* ApplicationInfo.FLAG_DEBUGGABLE == 0x2 (ignore host debug builds) */
                            if ((flags & 0x2) != 0) {
                                int self_debug_build = 0;
                                jmethodID mid_pkg = (*env)->GetMethodID(
                                    env, ctx_cls, "getPackageName", "()Ljava/lang/String;");
                                if (!risk_jni_clear_exc(env) && mid_pkg != NULL) {
                                    jstring jpkg = (jstring)(*env)->CallObjectMethod(
                                        env, context, mid_pkg);
                                    if (!risk_jni_clear_exc(env) && jpkg != NULL) {
                                        const char *cpkg = (*env)->GetStringUTFChars(env, jpkg, NULL);
                                        if (cpkg != NULL) {
                                            char bc_name[192];
                                            size_t bi = 0;
                                            while (cpkg[bi] != '\0' && bi + 16U < sizeof(bc_name)) {
                                                bc_name[bi] = (cpkg[bi] == '.') ? '/' : cpkg[bi];
                                                ++bi;
                                            }
                                            memcpy(bc_name + bi, "/BuildConfig", 13U);
                                            (*env)->ReleaseStringUTFChars(env, jpkg, cpkg);
                                            {
                                                jclass bc_cls = (*env)->FindClass(env, bc_name);
                                                if (!risk_jni_clear_exc(env) && bc_cls != NULL) {
                                                    jfieldID fid_dbg = (*env)->GetStaticFieldID(
                                                        env, bc_cls, "DEBUG", "Z");
                                                    if (!risk_jni_clear_exc(env) && fid_dbg != NULL) {
                                                        if ((*env)->GetStaticBooleanField(
                                                                env, bc_cls, fid_dbg) == JNI_TRUE) {
                                                            self_debug_build = 1;
                                                        }
                                                        (void)risk_jni_clear_exc(env);
                                                    }
                                                    (*env)->DeleteLocalRef(env, bc_cls);
                                                }
                                            }
                                        }
                                        (*env)->DeleteLocalRef(env, jpkg);
                                    }
                                }
                                if (!self_debug_build) {
                                    (*env)->DeleteLocalRef(env, ai_cls);
                                    (*env)->DeleteLocalRef(env, ai_obj);
                                    return RISK_DETECTED;
                                }
                            }
                        }
                        (*env)->DeleteLocalRef(env, ai_cls);
                    }
                    (*env)->DeleteLocalRef(env, ai_obj);
                }
            }
            (*env)->DeleteLocalRef(env, ctx_cls);
        }
    }

    return checked_any ? RISK_CLEAN : RISK_ERROR;
}

/*
 * JNI Check 4: Settings.Global adb_enabled & development_settings_enabled
 * Provenance: 梆梆 libbangcle_risk.so (usb_debug / dev_mode), 娜迦 libxloader.so
 */
JNIEXPORT jint JNICALL
Java_com_icode_risk_RiskDetector_nativeCheckJavaSettingsAdbAndDevMode(
    JNIEnv *env, jclass clazz, jobject context)
{
    jclass ctx_cls;
    jclass sg_cls;
    jmethodID mid_cr;
    jmethodID mid_get_int;
    jobject cr_obj;
    jstring k_adb;
    jstring k_dev;
    jint v_adb = 0;
    jint v_dev = 0;

    (void)clazz;
    if (context == NULL) {
        return RISK_ERROR;
    }
    ctx_cls = (*env)->FindClass(env, "android/content/Context");
    if (risk_jni_clear_exc(env) || ctx_cls == NULL) {
        return RISK_ERROR;
    }
    sg_cls = (*env)->FindClass(env, "android/provider/Settings$Global");
    if (risk_jni_clear_exc(env) || sg_cls == NULL) {
        return RISK_ERROR;
    }

    mid_cr = (*env)->GetMethodID(
        env, ctx_cls, "getContentResolver", "()Landroid/content/ContentResolver;");
    (void)risk_jni_clear_exc(env);
    mid_get_int = (*env)->GetStaticMethodID(
        env, sg_cls, "getInt", "(Landroid/content/ContentResolver;Ljava/lang/String;I)I");
    if (risk_jni_clear_exc(env) || mid_cr == NULL || mid_get_int == NULL) {
        return RISK_ERROR;
    }

    cr_obj = (*env)->CallObjectMethod(env, context, mid_cr);
    if (risk_jni_clear_exc(env) || cr_obj == NULL) {
        return RISK_ERROR;
    }

    k_adb = (*env)->NewStringUTF(env, "adb_enabled");
    k_dev = (*env)->NewStringUTF(env, "development_settings_enabled");
    if (k_adb != NULL) {
        v_adb = (*env)->CallStaticIntMethod(env, sg_cls, mid_get_int, cr_obj, k_adb, 0);
        (void)risk_jni_clear_exc(env);
        (*env)->DeleteLocalRef(env, k_adb);
    }
    if (k_dev != NULL) {
        v_dev = (*env)->CallStaticIntMethod(env, sg_cls, mid_get_int, cr_obj, k_dev, 0);
        (void)risk_jni_clear_exc(env);
        (*env)->DeleteLocalRef(env, k_dev);
    }

    (*env)->DeleteLocalRef(env, cr_obj);
    return (v_adb > 0 || v_dev > 0) ? RISK_DETECTED : RISK_CLEAN;
}

/*
 * JNI Check 5: JVM http.proxyHost & ConnectivityManager TRANSPORT_VPN check
 * Provenance: 娜迦 libnllvm.so (getWifiProxy / http.proxyHost), 梆梆 libbangcle_risk.so (VPNPROXY)
 */
JNIEXPORT jint JNICALL
Java_com_icode_risk_RiskDetector_nativeCheckJavaVpnAndHttpProxy(
    JNIEnv *env, jclass clazz, jobject context)
{
    jclass sys_cls;
    jmethodID mid_prop;
    int checked_any = 0;

    (void)clazz;
    sys_cls = (*env)->FindClass(env, "java/lang/System");
    if (!risk_jni_clear_exc(env) && sys_cls != NULL) {
        mid_prop = (*env)->GetStaticMethodID(
            env, sys_cls, "getProperty", "(Ljava/lang/String;)Ljava/lang/String;");
        if (!risk_jni_clear_exc(env) && mid_prop != NULL) {
            static const char *const keys[2] = { "http.proxyHost", "https.proxyHost" };
            size_t i;
            checked_any = 1;
            for (i = 0; i < 2U; ++i) {
                jstring jk = (*env)->NewStringUTF(env, keys[i]);
                if (jk != NULL) {
                    jstring jv = (jstring)(*env)->CallStaticObjectMethod(env, sys_cls, mid_prop, jk);
                    (*env)->DeleteLocalRef(env, jk);
                    if (!risk_jni_clear_exc(env) && jv != NULL) {
                        jsize vlen = (*env)->GetStringLength(env, jv);
                        (*env)->DeleteLocalRef(env, jv);
                        if (vlen > 0) {
                            (*env)->DeleteLocalRef(env, sys_cls);
                            return RISK_DETECTED;
                        }
                    }
                }
            }
        }
        (*env)->DeleteLocalRef(env, sys_cls);
    }

    if (context != NULL) {
        jclass ctx_cls = (*env)->FindClass(env, "android/content/Context");
        (void)risk_jni_clear_exc(env);
        jclass cm_cls = (*env)->FindClass(env, "android/net/ConnectivityManager");
        (void)risk_jni_clear_exc(env);
        jclass nc_cls = (*env)->FindClass(env, "android/net/NetworkCapabilities");
        if (!risk_jni_clear_exc(env) && ctx_cls != NULL && cm_cls != NULL && nc_cls != NULL) {
            jmethodID mid_svc = (*env)->GetMethodID(
                env, ctx_cls, "getSystemService", "(Ljava/lang/String;)Ljava/lang/Object;");
            (void)risk_jni_clear_exc(env);
            jmethodID mid_act = (*env)->GetMethodID(
                env, cm_cls, "getActiveNetwork", "()Landroid/net/Network;");
            (void)risk_jni_clear_exc(env);
            jmethodID mid_cap = (*env)->GetMethodID(
                env, cm_cls, "getNetworkCapabilities",
                "(Landroid/net/Network;)Landroid/net/NetworkCapabilities;");
            (void)risk_jni_clear_exc(env);
            jmethodID mid_has = (*env)->GetMethodID(env, nc_cls, "hasTransport", "(I)Z");
            if (!risk_jni_clear_exc(env) && mid_svc != NULL && mid_act != NULL &&
                mid_cap != NULL && mid_has != NULL) {
                jstring jsvc = (*env)->NewStringUTF(env, "connectivity");
                jobject cm = (*env)->CallObjectMethod(env, context, mid_svc, jsvc);
                (*env)->DeleteLocalRef(env, jsvc);
                if (!risk_jni_clear_exc(env) && cm != NULL) {
                    jobject net = (*env)->CallObjectMethod(env, cm, mid_act);
                    if (!risk_jni_clear_exc(env) && net != NULL) {
                        jobject caps = (*env)->CallObjectMethod(env, cm, mid_cap, net);
                        if (!risk_jni_clear_exc(env) && caps != NULL) {
                            /* NetworkCapabilities.TRANSPORT_VPN == 4 */
                            jboolean is_vpn = (*env)->CallBooleanMethod(env, caps, mid_has, 4);
                            checked_any = 1;
                            (void)risk_jni_clear_exc(env);
                            (*env)->DeleteLocalRef(env, caps);
                            if (is_vpn == JNI_TRUE) {
                                (*env)->DeleteLocalRef(env, net);
                                (*env)->DeleteLocalRef(env, cm);
                                return RISK_DETECTED;
                            }
                        }
                        (*env)->DeleteLocalRef(env, net);
                    }
                    (*env)->DeleteLocalRef(env, cm);
                }
            }
        }
    }

    return checked_any ? RISK_CLEAN : RISK_ERROR;
}

/*
 * JNI Check 6: Settings.Secure enabled_accessibility_services & mock_location check
 * Provenance: 梆梆 libbangcle_risk.so (ACCESSIBILITYSERVICE / setHijack / MOC_DEV)
 */
JNIEXPORT jint JNICALL
Java_com_icode_risk_RiskDetector_nativeCheckJavaAccessibilityAndMockLocation(
    JNIEnv *env, jclass clazz, jobject context)
{
    static const char *const hijack_tokens[] = {
        "autojs",
        "stardust",
        "uiautomator",
        "appium",
        "airtest",
        "hamibot",
        "touchsprite",
        "clicker"
    };
    jclass ctx_cls;
    jclass ss_cls;
    jmethodID mid_cr;
    jmethodID mid_get_str;
    jmethodID mid_get_int;
    jobject cr_obj;
    jstring k_mock;
    jstring k_acc;
    jint v_mock = 0;

    (void)clazz;
    if (context == NULL) {
        return RISK_ERROR;
    }
    ctx_cls = (*env)->FindClass(env, "android/content/Context");
    if (risk_jni_clear_exc(env) || ctx_cls == NULL) {
        return RISK_ERROR;
    }
    ss_cls = (*env)->FindClass(env, "android/provider/Settings$Secure");
    if (risk_jni_clear_exc(env) || ss_cls == NULL) {
        return RISK_ERROR;
    }

    mid_cr = (*env)->GetMethodID(
        env, ctx_cls, "getContentResolver", "()Landroid/content/ContentResolver;");
    (void)risk_jni_clear_exc(env);
    mid_get_str = (*env)->GetStaticMethodID(
        env, ss_cls, "getString",
        "(Landroid/content/ContentResolver;Ljava/lang/String;)Ljava/lang/String;");
    (void)risk_jni_clear_exc(env);
    mid_get_int = (*env)->GetStaticMethodID(
        env, ss_cls, "getInt", "(Landroid/content/ContentResolver;Ljava/lang/String;I)I");
    if (risk_jni_clear_exc(env) || mid_cr == NULL || mid_get_str == NULL || mid_get_int == NULL) {
        return RISK_ERROR;
    }

    cr_obj = (*env)->CallObjectMethod(env, context, mid_cr);
    if (risk_jni_clear_exc(env) || cr_obj == NULL) {
        return RISK_ERROR;
    }

    k_mock = (*env)->NewStringUTF(env, "mock_location");
    if (k_mock != NULL) {
        v_mock = (*env)->CallStaticIntMethod(env, ss_cls, mid_get_int, cr_obj, k_mock, 0);
        (void)risk_jni_clear_exc(env);
        (*env)->DeleteLocalRef(env, k_mock);
        if (v_mock != 0) {
            (*env)->DeleteLocalRef(env, cr_obj);
            return RISK_DETECTED;
        }
    }

    k_acc = (*env)->NewStringUTF(env, "enabled_accessibility_services");
    if (k_acc != NULL) {
        jstring jval = (jstring)(*env)->CallStaticObjectMethod(
            env, ss_cls, mid_get_str, cr_obj, k_acc);
        (*env)->DeleteLocalRef(env, k_acc);
        if (jval != NULL && !risk_jni_clear_exc(env)) {
            const char *sv = (*env)->GetStringUTFChars(env, jval, NULL);
            int bad = 0;
            if (sv != NULL) {
                size_t i;
                for (i = 0; i < sizeof(hijack_tokens) / sizeof(hijack_tokens[0]); ++i) {
                    if (risk_str_contains_ci(sv, hijack_tokens[i])) {
                        bad = 1;
                        break;
                    }
                }
                (*env)->ReleaseStringUTFChars(env, jval, sv);
            }
            (*env)->DeleteLocalRef(env, jval);
            if (bad) {
                (*env)->DeleteLocalRef(env, cr_obj);
                return RISK_DETECTED;
            }
        } else {
            (void)risk_jni_clear_exc(env);
        }
    }

    (*env)->DeleteLocalRef(env, cr_obj);
    return RISK_CLEAN;
}

/*
 * JNI Check 7: Android SensorManager physical sensor list & virtual vendor check
 * Checks SensorManager.getSensorList(Sensor.TYPE_ALL = -1) for missing sensors or
 * virtual Goldfish / AOSP emulator sensor vendors.
 */
JNIEXPORT jint JNICALL
Java_com_icode_risk_RiskDetector_nativeCheckJavaSensorListAnomaly(
    JNIEnv *env, jclass clazz, jobject context)
{
    jclass ctx_cls;
    jclass sm_cls;
    jclass list_cls;
    jclass sensor_cls;
    jmethodID mid_svc;
    jmethodID mid_list;
    jmethodID mid_size;
    jmethodID mid_get;
    jmethodID mid_type;
    jmethodID mid_vendor;
    jmethodID mid_name;
    jstring jsvc;
    jobject sm_obj;
    jobject sensor_list;
    jint cnt;
    jint i;
    int has_accel = 0;
    int has_gyro_or_mag = 0;

    (void)clazz;
    if (context == NULL) {
        return RISK_ERROR;
    }
    ctx_cls = (*env)->FindClass(env, "android/content/Context");
    if (risk_jni_clear_exc(env) || ctx_cls == NULL) {
        return RISK_ERROR;
    }
    sm_cls = (*env)->FindClass(env, "android/hardware/SensorManager");
    if (risk_jni_clear_exc(env) || sm_cls == NULL) {
        return RISK_ERROR;
    }
    list_cls = (*env)->FindClass(env, "java/util/List");
    if (risk_jni_clear_exc(env) || list_cls == NULL) {
        return RISK_ERROR;
    }
    sensor_cls = (*env)->FindClass(env, "android/hardware/Sensor");
    if (risk_jni_clear_exc(env) || sensor_cls == NULL) {
        return RISK_ERROR;
    }

    mid_svc = (*env)->GetMethodID(
        env, ctx_cls, "getSystemService", "(Ljava/lang/String;)Ljava/lang/Object;");
    (void)risk_jni_clear_exc(env);
    mid_list = (*env)->GetMethodID(
        env, sm_cls, "getSensorList", "(I)Ljava/util/List;");
    (void)risk_jni_clear_exc(env);
    mid_size = (*env)->GetMethodID(env, list_cls, "size", "()I");
    (void)risk_jni_clear_exc(env);
    mid_get = (*env)->GetMethodID(env, list_cls, "get", "(I)Ljava/lang/Object;");
    (void)risk_jni_clear_exc(env);
    mid_type = (*env)->GetMethodID(env, sensor_cls, "getType", "()I");
    (void)risk_jni_clear_exc(env);
    mid_vendor = (*env)->GetMethodID(env, sensor_cls, "getVendor", "()Ljava/lang/String;");
    (void)risk_jni_clear_exc(env);
    mid_name = (*env)->GetMethodID(env, sensor_cls, "getName", "()Ljava/lang/String;");
    if (risk_jni_clear_exc(env) || mid_svc == NULL || mid_list == NULL ||
        mid_size == NULL || mid_get == NULL || mid_type == NULL ||
        mid_vendor == NULL || mid_name == NULL) {
        return RISK_ERROR;
    }

    jsvc = (*env)->NewStringUTF(env, "sensor");
    sm_obj = (*env)->CallObjectMethod(env, context, mid_svc, jsvc);
    (*env)->DeleteLocalRef(env, jsvc);
    if (risk_jni_clear_exc(env) || sm_obj == NULL) {
        return RISK_ERROR;
    }

    /* Sensor.TYPE_ALL == -1 */
    sensor_list = (*env)->CallObjectMethod(env, sm_obj, mid_list, -1);
    if (risk_jni_clear_exc(env) || sensor_list == NULL) {
        (*env)->DeleteLocalRef(env, sm_obj);
        return RISK_ERROR;
    }

    cnt = (*env)->CallIntMethod(env, sensor_list, mid_size);
    if (risk_jni_clear_exc(env) || cnt <= 4) {
        (*env)->DeleteLocalRef(env, sensor_list);
        (*env)->DeleteLocalRef(env, sm_obj);
        return RISK_DETECTED;
    }

    for (i = 0; i < cnt; ++i) {
        jobject s = (*env)->CallObjectMethod(env, sensor_list, mid_get, i);
        if (!risk_jni_clear_exc(env) && s != NULL) {
            jint st = (*env)->CallIntMethod(env, s, mid_type);
            jstring jvd = (jstring)(*env)->CallObjectMethod(env, s, mid_vendor);
            jstring jnm = (jstring)(*env)->CallObjectMethod(env, s, mid_name);
            int virtual_hit = 0;
            (void)risk_jni_clear_exc(env);
            if (st == 1) {
                has_accel = 1;
            } else if (st == 2 || st == 4 || st == 5) {
                has_gyro_or_mag = 1;
            }
            if (jvd != NULL) {
                const char *vd = (*env)->GetStringUTFChars(env, jvd, NULL);
                if (vd != NULL &&
                    (strcmp(vd, "The Android Open Source Project") == 0 ||
                     risk_str_contains_ci(vd, "goldfish") ||
                     risk_str_contains_ci(vd, "bluestacks") ||
                     risk_str_contains_ci(vd, "bignox"))) {
                    virtual_hit = 1;
                }
                if (vd != NULL) {
                    (*env)->ReleaseStringUTFChars(env, jvd, vd);
                }
                (*env)->DeleteLocalRef(env, jvd);
            }
            if (jnm != NULL) {
                const char *nm = (*env)->GetStringUTFChars(env, jnm, NULL);
                if (nm != NULL && risk_str_contains_ci(nm, "goldfish")) {
                    virtual_hit = 1;
                }
                if (nm != NULL) {
                    (*env)->ReleaseStringUTFChars(env, jnm, nm);
                }
                (*env)->DeleteLocalRef(env, jnm);
            }
            (*env)->DeleteLocalRef(env, s);
            if (virtual_hit) {
                (*env)->DeleteLocalRef(env, sensor_list);
                (*env)->DeleteLocalRef(env, sm_obj);
                return RISK_DETECTED;
            }
        }
    }

    (*env)->DeleteLocalRef(env, sensor_list);
    (*env)->DeleteLocalRef(env, sm_obj);
    return (!has_accel || !has_gyro_or_mag) ? RISK_DETECTED : RISK_CLEAN;
}

/* =========================================================================
 * Batch & Indexed JNI Query Interfaces
 * ========================================================================= */

JNIEXPORT jint JNICALL
Java_com_icode_risk_RiskDetector_nativeGetCheckCount(JNIEnv *env, jclass clazz)
{
    (void)env;
    (void)clazz;
    return (jint)RISK_NATIVE_CHECK_COUNT;
}

JNIEXPORT jstring JNICALL
Java_com_icode_risk_RiskDetector_nativeGetCheckName(JNIEnv *env, jclass clazz, jint check_id)
{
    (void)clazz;
    if (check_id < 0 || check_id >= RISK_NATIVE_CHECK_COUNT) {
        return NULL;
    }
    return (*env)->NewStringUTF(env, g_native_checks[check_id].name);
}

JNIEXPORT jstring JNICALL
Java_com_icode_risk_RiskDetector_nativeGetCheckCategory(JNIEnv *env, jclass clazz, jint check_id)
{
    (void)clazz;
    if (check_id < 0 || check_id >= RISK_NATIVE_CHECK_COUNT) {
        return NULL;
    }
    return (*env)->NewStringUTF(env, g_native_checks[check_id].category);
}

JNIEXPORT jstring JNICALL
Java_com_icode_risk_RiskDetector_nativeGetCheckVendors(JNIEnv *env, jclass clazz, jint check_id)
{
    (void)clazz;
    if (check_id < 0 || check_id >= RISK_NATIVE_CHECK_COUNT) {
        return NULL;
    }
    return (*env)->NewStringUTF(env, g_native_checks[check_id].vendors);
}

JNIEXPORT jint JNICALL
Java_com_icode_risk_RiskDetector_nativeRunCheckById(JNIEnv *env, jclass clazz, jint check_id)
{
    (void)env;
    (void)clazz;
    if (check_id < 0 || check_id >= RISK_NATIVE_CHECK_COUNT) {
        return (jint)RISK_ERROR;
    }
    return (jint)g_native_checks[check_id].fn();
}

JNIEXPORT jint JNICALL
Java_com_icode_risk_RiskDetector_nativeRunCheckByName(JNIEnv *env, jclass clazz, jstring name)
{
    const char *cname;
    int i;
    int rc = RISK_ERROR;

    (void)clazz;
    if (name == NULL) {
        return (jint)RISK_ERROR;
    }
    cname = (*env)->GetStringUTFChars(env, name, NULL);
    if (cname == NULL) {
        return (jint)RISK_ERROR;
    }
    for (i = 0; i < RISK_NATIVE_CHECK_COUNT; ++i) {
        if (strcmp(g_native_checks[i].name, cname) == 0 ||
            strcmp(g_native_checks[i].jni_name, cname) == 0) {
            rc = g_native_checks[i].fn();
            break;
        }
    }
    (*env)->ReleaseStringUTFChars(env, name, cname);
    return (jint)rc;
}

JNIEXPORT jintArray JNICALL
Java_com_icode_risk_RiskDetector_nativeRunAllNativeChecks(JNIEnv *env, jclass clazz)
{
    jint results[RISK_NATIVE_CHECK_COUNT];
    jintArray arr;
    int i;

    (void)clazz;
    for (i = 0; i < RISK_NATIVE_CHECK_COUNT; ++i) {
        results[i] = (jint)g_native_checks[i].fn();
    }
    arr = (*env)->NewIntArray(env, (jsize)RISK_NATIVE_CHECK_COUNT);
    if (arr != NULL) {
        (*env)->SetIntArrayRegion(env, arr, 0, (jsize)RISK_NATIVE_CHECK_COUNT, results);
    }
    return arr;
}

JNIEXPORT jstring JNICALL
Java_com_icode_risk_RiskDetector_nativeRunAllChecksJson(
    JNIEnv *env, jclass clazz, jobject context)
{
    struct {
        const char *category;
        const char *name;
        const char *vendors;
        int rc;
    } jni_items[7];
    size_t cap = 28672U;
    char *buf = (char *)malloc(cap);
    size_t pos = 0U;
    int detected_cnt = 0;
    int clean_cnt = 0;
    int error_cnt = 0;
    int i;

    if (buf == NULL) {
        return NULL;
    }

    jni_items[0].category = "debug_trace";
    jni_items[0].name = "jni_debug_is_debugger_connected";
    jni_items[0].vendors = "Bangcle/ijiami/Naga";
    jni_items[0].rc = (int)Java_com_icode_risk_RiskDetector_nativeCheckJavaDebuggerConnected(env, clazz);

    jni_items[1].category = "hook_inject";
    jni_items[1].name = "jni_thread_stacktrace_hook_frames";
    jni_items[1].vendors = "Bangcle/ijiami";
    jni_items[1].rc = (int)Java_com_icode_risk_RiskDetector_nativeCheckJavaStackTraceHooks(env, clazz);

    jni_items[2].category = "hook_inject";
    jni_items[2].name = "jni_pms_proxy_instrumentation_classloader";
    jni_items[2].vendors = "Bangcle/ijiami";
    jni_items[2].rc = (int)Java_com_icode_risk_RiskDetector_nativeCheckJavaPmsProxyAndClassLoader(env, clazz, context);

    jni_items[3].category = "debug_trace";
    jni_items[3].name = "jni_settings_adb_and_dev_mode";
    jni_items[3].vendors = "Bangcle/Naga";
    jni_items[3].rc = (int)Java_com_icode_risk_RiskDetector_nativeCheckJavaSettingsAdbAndDevMode(env, clazz, context);

    jni_items[4].category = "network_fraud";
    jni_items[4].name = "jni_vpn_and_http_proxy";
    jni_items[4].vendors = "Bangcle/Naga";
    jni_items[4].rc = (int)Java_com_icode_risk_RiskDetector_nativeCheckJavaVpnAndHttpProxy(env, clazz, context);

    jni_items[5].category = "network_fraud";
    jni_items[5].name = "jni_accessibility_and_mock_location";
    jni_items[5].vendors = "Bangcle";
    jni_items[5].rc = (int)Java_com_icode_risk_RiskDetector_nativeCheckJavaAccessibilityAndMockLocation(env, clazz, context);

    jni_items[6].category = "emulator_abi";
    jni_items[6].name = "jni_sensor_list_missing_or_virtual";
    jni_items[6].vendors = "SensorManager";
    jni_items[6].rc = (int)Java_com_icode_risk_RiskDetector_nativeCheckJavaSensorListAnomaly(env, clazz, context);

    pos += (size_t)snprintf(buf + pos, cap - pos, "{\"native_checks\":[");
    for (i = 0; i < RISK_NATIVE_CHECK_COUNT; ++i) {
        int rc = g_native_checks[i].fn();
        if (rc == RISK_DETECTED) {
            ++detected_cnt;
        } else if (rc == RISK_CLEAN) {
            ++clean_cnt;
        } else {
            ++error_cnt;
        }
        pos += (size_t)snprintf(
            buf + pos, cap - pos,
            "%s{\"id\":%d,\"category\":\"%s\",\"name\":\"%s\",\"vendors\":\"%s\",\"status\":%d}",
            (i == 0) ? "" : ",",
            g_native_checks[i].id,
            g_native_checks[i].category,
            g_native_checks[i].name,
            g_native_checks[i].vendors,
            rc);
    }

    pos += (size_t)snprintf(buf + pos, cap - pos, "],\"jni_checks\":[");
    for (i = 0; i < 7; ++i) {
        int rc = jni_items[i].rc;
        if (rc == RISK_DETECTED) {
            ++detected_cnt;
        } else if (rc == RISK_CLEAN) {
            ++clean_cnt;
        } else {
            ++error_cnt;
        }
        pos += (size_t)snprintf(
            buf + pos, cap - pos,
            "%s{\"id\":%d,\"category\":\"%s\",\"name\":\"%s\",\"vendors\":\"%s\",\"status\":%d}",
            (i == 0) ? "" : ",",
            RISK_NATIVE_CHECK_COUNT + i,
            jni_items[i].category,
            jni_items[i].name,
            jni_items[i].vendors,
            rc);
    }

    (void)snprintf(
        buf + pos, cap - pos,
        "],\"summary\":{\"total\":%d,\"native_total\":%d,\"jni_total\":7,"
        "\"detected\":%d,\"clean\":%d,\"unavailable\":%d,\"is_risky\":%s}}",
        RISK_NATIVE_CHECK_COUNT + 7,
        RISK_NATIVE_CHECK_COUNT,
        detected_cnt,
        clean_cnt,
        error_cnt,
        (detected_cnt > 0) ? "true" : "false");

    {
        jstring out = (*env)->NewStringUTF(env, buf);
        free(buf);
        return out;
    }
}

/* =========================================================================
 * Dynamic RegisterNatives table in JNI_OnLoad
 * ========================================================================= */
static const JNINativeMethod g_jni_methods[] = {
#define RISK_REG_ROW(id, cat, cfn, jfn, vend) \
    { (char *)#jfn, (char *)"()I", (void *)Java_com_icode_risk_RiskDetector_##jfn },
    RISK_NATIVE_CHECK_LIST(RISK_REG_ROW)
#undef RISK_REG_ROW
    { (char *)"nativeCheckJavaDebuggerConnected",            (char *)"()I",                    (void *)Java_com_icode_risk_RiskDetector_nativeCheckJavaDebuggerConnected },
    { (char *)"nativeCheckJavaStackTraceHooks",              (char *)"()I",                    (void *)Java_com_icode_risk_RiskDetector_nativeCheckJavaStackTraceHooks },
    { (char *)"nativeCheckJavaPmsProxyAndClassLoader",       (char *)"(Ljava/lang/Object;)I",  (void *)Java_com_icode_risk_RiskDetector_nativeCheckJavaPmsProxyAndClassLoader },
    { (char *)"nativeCheckJavaSettingsAdbAndDevMode",        (char *)"(Ljava/lang/Object;)I",  (void *)Java_com_icode_risk_RiskDetector_nativeCheckJavaSettingsAdbAndDevMode },
    { (char *)"nativeCheckJavaVpnAndHttpProxy",              (char *)"(Ljava/lang/Object;)I",  (void *)Java_com_icode_risk_RiskDetector_nativeCheckJavaVpnAndHttpProxy },
    { (char *)"nativeCheckJavaAccessibilityAndMockLocation", (char *)"(Ljava/lang/Object;)I",  (void *)Java_com_icode_risk_RiskDetector_nativeCheckJavaAccessibilityAndMockLocation },
    { (char *)"nativeCheckJavaSensorListAnomaly",            (char *)"(Ljava/lang/Object;)I",  (void *)Java_com_icode_risk_RiskDetector_nativeCheckJavaSensorListAnomaly },
    { (char *)"nativeGetCheckCount",                         (char *)"()I",                    (void *)Java_com_icode_risk_RiskDetector_nativeGetCheckCount },
    { (char *)"nativeGetCheckName",                          (char *)"(I)Ljava/lang/String;",  (void *)Java_com_icode_risk_RiskDetector_nativeGetCheckName },
    { (char *)"nativeGetCheckCategory",                      (char *)"(I)Ljava/lang/String;",  (void *)Java_com_icode_risk_RiskDetector_nativeGetCheckCategory },
    { (char *)"nativeGetCheckVendors",                       (char *)"(I)Ljava/lang/String;",  (void *)Java_com_icode_risk_RiskDetector_nativeGetCheckVendors },
    { (char *)"nativeRunCheckById",                          (char *)"(I)I",                   (void *)Java_com_icode_risk_RiskDetector_nativeRunCheckById },
    { (char *)"nativeRunCheckByName",                        (char *)"(Ljava/lang/String;)I",  (void *)Java_com_icode_risk_RiskDetector_nativeRunCheckByName },
    { (char *)"nativeRunAllNativeChecks",                    (char *)"()[I",                   (void *)Java_com_icode_risk_RiskDetector_nativeRunAllNativeChecks },
    { (char *)"nativeRunAllChecksJson",                      (char *)"(Ljava/lang/Object;)Ljava/lang/String;", (void *)Java_com_icode_risk_RiskDetector_nativeRunAllChecksJson }
};

int risk_register_jni_methods(JNIEnv *env)
{
    jclass cls;

    if (env == NULL) {
        return -1;
    }

    cls = (*env)->FindClass(env, "com/icode/risk/RiskDetector");
    if (!risk_jni_clear_exc(env) && cls != NULL) {
        if ((*env)->RegisterNatives(
                env,
                cls,
                g_jni_methods,
                (jint)(sizeof(g_jni_methods) / sizeof(g_jni_methods[0]))) < 0) {
            (void)risk_jni_clear_exc(env);
            (*env)->DeleteLocalRef(env, cls);
            return -1;
        }
        (*env)->DeleteLocalRef(env, cls);
    } else {
        (void)risk_jni_clear_exc(env);
        return -1;
    }

    RISK_LOGI("RiskDetector JNI registered in unified libenvscan.so (%d native + 7 JNI checks)",
              RISK_NATIVE_CHECK_COUNT);
    return 0;
}
