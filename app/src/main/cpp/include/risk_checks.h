#ifndef XX_RISK_CHECKS_H
#define XX_RISK_CHECKS_H

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif
#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE
#endif

/*
 * Clean-room C11 Environment Risk Detection Suite
 * Derived from binary analysis of 9 unpacked & deobfuscated ARM64 SDKs:
 *   - 01_梆梆加固 (Bangcle): libbangcle_risk.so, libDexHelper.so, libdexjni.so
 *   - 02_爱加密   (ijiami) : libexec.so, libijm-emulator.so, libexecmain.so
 *   - 03_娜迦加固 (Naga)   : libxloader.so, libnllvm.so, libnMg.so
 *
 * Design Rule:
 *   Strictly 1 detection point = 1 C function = 1 .c file (74 native checks + JNI bridge).
 *
 * Return Value Convention (all functions):
 *   RISK_DETECTED ( 1) : Environment risk indicator detected
 *   RISK_CLEAN    ( 0) : Checked and no risk indicator found
 *   RISK_ERROR    (-1) : Interface unavailable on current host OS
 */

#include <dlfcn.h>
#include <stdio.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

#define RISK_DETECTED  1
#define RISK_CLEAN     0
#define RISK_ERROR    (-1)

/*
 * Inline macro (no helper function emitted) to query an Android system property
 * via Bionic's __system_property_get (if loaded) with /system/build.prop fallback.
 */
#define RISK_GET_PROP(prop_key, out_buf, out_cap)                                  \
    do {                                                                           \
        typedef int (*risk_prop_get_fn)(const char *, char *);                     \
        risk_prop_get_fn risk_fn_ = (risk_prop_get_fn)0;                           \
        void *risk_sym_ = dlsym(RTLD_DEFAULT, "__system_property_get");            \
        (out_buf)[0] = '\0';                                                       \
        if (risk_sym_ != (void *)0 && (out_cap) >= 92) {                           \
            memcpy(&risk_fn_, &risk_sym_, sizeof(risk_fn_));                       \
            (void)risk_fn_((prop_key), (out_buf));                                 \
        }                                                                          \
        if ((out_buf)[0] == '\0') {                                                \
            FILE *risk_fp_ = fopen("/system/build.prop", "r");                     \
            if (risk_fp_ != (FILE *)0) {                                           \
                char risk_line_[256];                                              \
                size_t risk_klen_ = strlen(prop_key);                              \
                while (fgets(risk_line_, (int)sizeof(risk_line_), risk_fp_)) {     \
                    if (strncmp(risk_line_, (prop_key), risk_klen_) == 0 &&        \
                        risk_line_[risk_klen_] == '=') {                           \
                        size_t risk_vlen_ = strcspn(                               \
                            risk_line_ + risk_klen_ + 1, "\r\n");                  \
                        if (risk_vlen_ >= (out_cap)) {                             \
                            risk_vlen_ = (out_cap) - 1;                            \
                        }                                                          \
                        memcpy((out_buf), risk_line_ + risk_klen_ + 1,             \
                               risk_vlen_);                                        \
                        (out_buf)[risk_vlen_] = '\0';                              \
                        break;                                                     \
                    }                                                              \
                }                                                                  \
                fclose(risk_fp_);                                                  \
            }                                                                      \
        }                                                                          \
    } while (0)

/* =========================================================================
 * 01_root_and_boot (11 checks)
 * ========================================================================= */
/* [Naga libxloader.so, Bangcle libbangcle_risk.so, ijiami libexec.so] */
int check_su_standard_paths(void);
/* [Naga libxloader.so: conbb/cufaevdd/cufsdosck/cufsmgr] */
int check_su_custom_rom_backdoors(void);
/* [ijiami libijm-emulator.so: Ceu.n0 @ 0xc3e0 access vs __NR_faccessat] */
int check_faccessat_direct_syscall(void);
/* [Naga libxloader.so, Bangcle libbangcle_risk.so: /proc/self/mountinfo] */
int check_magisk_mountinfo(void);
/* [Bangcle libDexHelper.so & libbangcle_risk.so: case-insensitive magisk/zygisk maps] */
int check_magisk_proc_maps(void);
/* [Naga libxloader.so, Bangcle libbangcle_risk.so: /system mounted rw] */
int check_system_partition_rw(void);
/* [ijiami libexec.so: /sys/fs/selinux/enforce & /proc/filesystems] */
int check_selinux_permissive_or_disabled(void);
/* [Naga libxloader.so, Bangcle libbangcle_risk.so: ro.debuggable/ro.secure/test-keys] */
int check_ro_debuggable_and_test_keys(void);
/* [Naga libxloader.so: ro.boot.flash.locked/vbmeta/verifiedbootstate/veritymode] */
int check_bootloader_verified_boot_state(void);
/* [Naga libxloader.so: ro.oem_unlock_allowed] */
int check_oem_unlock_allowed(void);
/* [Bangcle libbangcle_risk.so: Magisk Delta / KernelSU / Xposed manager packages] */
int check_root_hook_manager_packages(void);

/* =========================================================================
 * 02_debugger_and_trace (13 checks)
 * ========================================================================= */
/* [ijiami libexec.so, Bangcle libbangcle_risk.so: /proc/self/status TracerPid] */
int check_proc_status_tracerpid(void);
/* [Naga libxloader.so: /proc/self/task/<tid>/stat 'T'/'t' tracing stop] */
int check_task_stat_tracing_stop(void);
/* [ijiami libexec.so: /proc/self/wchan ptrace_stop] */
int check_proc_wchan_ptrace_stop(void);
/* [Bangcle libDexHelper.so, ijiami libexec.so: PT_DYNAMIC DT_DEBUG r_debug] */
int check_elf_dt_debug_rdebug(void);
/* [Bangcle libDexHelper.so: debug.atrace.tags.enableflags & trace_marker/tracing_on] */
int check_atrace_ftrace_enabled(void);
/* [Bangcle libbangcle_risk.so, Naga libxloader.so: persist.sys.usb.config & adbd] */
int check_usb_debugging_enabled(void);
/* [Bangcle libbangcle_risk.so: service.adb.tcp.port & TCP 5555] */
int check_tcp_adb_port(void);
/* [Bangcle libDexHelper.so, Naga libnMg.so: getppid() /proc/<ppid>/cmdline] */
int check_parent_process_debugger(void);
/* [ijiami libexec.so svc #101, Bangcle libDexHelper.so, Naga: fork+PTRACE_TRACEME] */
int check_ptrace_traceme_occupied(void);
/* [Bangcle libDexHelper.so, ijiami libexec.so, Naga libxloader.so: ART JDWP active] */
int check_jdwp_debugger_active(void);
/* [Bangcle libDexHelper.so svc #113/#169, Naga: clock_gettime single-step delta] */
int check_debugger_timing_anomaly(void);
/* [ijiami libexec.so: art::Trace::the_trace_ / Dbg::DdmConnected / .trace profiler fd] */
int check_art_method_tracing_active(void);
/* [ijiami libexec.so: sigaction SIGTRAP/SIGILL/SIGSEGV exception-handler hijack check] */
int check_sigaction_handler_hook(void);

/* =========================================================================
 * 03_hook_and_inject (18 checks)
 * ========================================================================= */
/* [Naga libxloader.so, Bangcle libbangcle_risk.so: Xposed/EdXposed/LSPosed maps] */
int check_xposed_proc_maps(void);
/* [Naga libxloader.so: /system/lib(64)/libriru_edxp.so & XposedBridge.jar] */
int check_edxposed_riru_files(void);
/* [ijiami libexec.so: Cydia Substrate maps & MSHookFunction] */
int check_substrate_proc_maps(void);
/* [Naga libnMg.so & libxloader.so: libbytehook.so / dobby / InlineHook symbols] */
int check_bytehook_dobby_maps(void);
/* [Bangcle libbangcle_risk.so, Naga libxloader.so: frida-agent/gadget/linjector maps] */
int check_frida_proc_maps(void);
/* [Naga libxloader.so: /proc/self/task/<tid>/comm gmain/gum-js-loop/pool-frida] */
int check_frida_task_threads(void);
/* [Bangcle libbangcle_risk.so, Naga libxloader.so: Frida default TCP 27042/27043] */
int check_frida_server_port(void);
/* [Bangcle libDexHelper.so, ijiami libexec.so, Naga libnMg.so: /proc/self/fd readlink] */
int check_proc_fd_suspicious_links(void);
/* [Bangcle libDexHelper.so: regexec ^/(system|apex)/.../lib(art|binder|utils).so$] */
int check_system_lib_path_regex(void);
/* [Bangcle libDexHelper.so, Naga libxloader.so: persist.sys.dalvik.vm.lib(.2)] */
int check_dalvik_vm_lib_tamper(void);
/* [Naga libxloader.so: AArch64 prologue LDR+BR / B trampoline scan on libc exports] */
int check_arm64_inline_hook_prologue(void);
/* [Naga libxloader.so: inotify / open-fd probe on /proc/self/mem & pagemap] */
int check_proc_mem_inotify_access(void);
/* [Bangcle libDexHelper.so BLACKDEXA/Anonymous-DexFile, Naga cache/LspHooker] */
int check_blackdex_and_lsphooker_maps(void);
/* [Bangcle libDexHelper.so: in-memory vs on-disk ELF .text CRC/byte integrity] */
int check_elf_text_segment_crc(void);
/* [Naga libnMg.so: linker solist (r_debug->r_map) vs /proc/self/maps stealth SO] */
int check_solist_maps_mismatch(void);
/* [ijiami libexec.so Proxy.isProxyClass, Bangcle checkSignatures/boomApk: PMS hook] */
int check_pms_hook_and_sigkiller(void);
/* [ijiami libexec.so: anonymous rwxp hook trampolines & (deleted) exec mappings] */
int check_rwx_anonymous_or_deleted_exec_maps(void);
/* [ijiami libexec.so, Naga libxloader.so, Bangcle: SandHook/Pine/Epic/Whale/YAHFA/TaiChi] */
int check_sandhook_pine_epic_maps(void);

/* =========================================================================
 * 04_emulator_and_abi (18 checks)
 * ========================================================================= */
/* [ijiami libexec.so: /dev/qemu_pipe & /dev/socket/qemud] */
int check_qemu_device_pipes(void);
/* [ijiami libexec.so: /proc/tty/drivers goldfish] */
int check_qemu_tty_goldfish_driver(void);
/* [ijiami libexec.so: ro.kernel.qemu / init.svc.qemud / qemu.hw.mainkeys / qemu.sf.*] */
int check_qemu_system_properties(void);
/* [ijiami libijm-emulator.so & libexec.so: com.bignox / init.svc.noxd / persist.nox.*] */
int check_nox_emulator_artifacts(void);
/* [Bangcle libDexHelper.so: BlueStacks files & properties] */
int check_bluestacks_artifacts(void);
/* [Naga libxloader.so: /data/data/com.vphonegaga.faqweb] */
int check_vphonegaga_virtual_phone(void);
/* [Naga libxloader.so: /data/dalvik-cache/x86, fake-libs, libEGL_emulation, houdini] */
int check_x86_houdini_emulation_files(void);
/* [ijiami libijm-emulator.so @ 0x10bd8: ELF e_machine x86 mismatch on system binaries] */
int check_system_elf_machine_mismatch(void);
/* [ijiami libijm-emulator.so: direct /dev/__properties__ & build.prop scan] */
int check_raw_dev_properties_emulator(void);
/* [Bangcle libDexHelper.so: cpuinfo_max_freq anomaly & /proc/cpuinfo hypervisor/x86] */
int check_cpu_freq_and_hypervisor(void);
/* [Bangcle libDexHelper.so, ijiami libexec.so, Naga libxloader.so: fingerprint/model] */
int check_emulator_build_fingerprint(void);
/* [Bangcle libbangcle_risk.so: emulator/placeholder WLAN MAC blacklist] */
int check_bogus_wlan_mac_address(void);
/* [Bangcle libDexHelper.so: uname() kernel x86 arch mismatch & emulator release] */
int check_uname_kernel_arch_and_release(void);
/* [ijiami libexec.so ro.rksdk.version/fireos, Naga android sdk built for x86] */
int check_cloud_phone_rockchip_board(void);
/* [Bangcle libbangcle_risk.so DEVICES_REUSE: bogus/zero serialno & UUID blacklist] */
int check_bogus_device_serial_uuid(void);
/* [Headless EGL 1x1 Pbuffer eglQueryString + glGetString/glGetStringi virtual GPU probe] */
int check_egl_gl_renderer_virtual_gpu(void);
/* [ijiami libijm-emulator.so & Bangcle: gsm.version.baseband / ril-impl / ro.boot.noril] */
int check_baseband_ril_missing_or_virtual(void);
/* [Android NDK ASensorManager physical sensor count, core types & Goldfish vendor check] */
int check_hardware_sensors_missing_or_virtual(void);

/* =========================================================================
 * 05_virtual_and_sandbox (6 checks)
 * ========================================================================= */
/* [Bangcle libDexHelper.so, Naga libxloader.so: uid/100000 != 0 & /data/user/999/] */
int check_multi_user_dual_open(void);
/* [Bangcle libbangcle_risk.so: /proc/self/cmdline vs /data/data/<host_pkg>/ mismatch] */
int check_virtual_app_sandbox_path(void);
/* [Naga libnMg.so: /proc/1/cmdline & /proc/1/cgroup container init detection] */
int check_container_init_proc1(void);
/* [Bangcle, ijiami, Naga: ro.yunos.* / libvmkid_lemur.so / ro.config.knox] */
int check_yunos_and_knox_env(void);
/* [ijiami libexec.so @ 0x6a6b8/0x7b668, Bangcle libDexHelper.so: Instrumentation/ClassLoader/VA] */
int check_instrumentation_and_classloader_tamper(void);
/* [/proc/self/cgroup & /proc/self/mounts Docker / LXC / Redroid / root OverlayFS check] */
int check_self_cgroup_and_overlay_mounts(void);

/* =========================================================================
 * 06_network_and_device_fraud (8 checks)
 * ========================================================================= */
/* [Bangcle libbangcle_risk.so: active tun0/ppp0/tap0/wg0 in /proc/net/dev] */
int check_vpn_tunnel_interface(void);
/* [Bangcle libbangcle_risk.so, Naga libnllvm.so & libxloader.so: HTTP/Wi-Fi proxy] */
int check_http_wifi_proxy(void);
/* [Bangcle libbangcle_risk.so: ro.allow.mock.location & fake-GPS artifacts] */
int check_mock_location_enabled(void);
/* [Bangcle libbangcle_risk.so: GAME_PLUGIN cheat/memory-modifier artifacts] */
int check_game_cheat_plugin(void);
/* [Bangcle libbangcle_risk.so: SCREEN_SHARING virtual/wfd/scrcpy display indicators] */
int check_screen_sharing_display(void);
/* [Naga libnllvm.so HttpCaptureConfig, Bangcle X509TrustManager: user MitM CA certs] */
int check_user_mitm_ca_certificates(void);
/* [Bangcle libbangcle_risk.so CCB checkCallStatus: active phone call fraud state] */
int check_active_call_fraud_state(void);
/* [Bangcle libbangcle_risk.so setHijack/HOST_FRAUD: UIAutomator/AutoJS/overlay] */
int check_accessibility_uiautomator_hijack(void);

#ifdef __cplusplus
}
#endif

#endif /* XX_RISK_CHECKS_H */
