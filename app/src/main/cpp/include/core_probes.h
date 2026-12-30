#ifndef ENVSCAN_CORE_PROBES_H
#define ENVSCAN_CORE_PROBES_H

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Pure C11 Atomic Core Environment Probes (80 detection points: 1 check = 1 .c file)
 * Ported from Hunter / Momo / Native Test (Mean Minotaur) shared probe catalog.
 *
 * Return value convention (aligned with xx_risk_checks_c):
 *   CP_HIT   ( 1) : Risk / anomaly detected (FAIL)
 *   CP_CLEAN ( 0) : Clean / not hit (PASS)
 *   CP_NA    (-1) : Channel / permission unavailable (NA)
 */
#define CP_HIT    1
#define CP_CLEAN  0
#define CP_NA    (-1)

#define CP_DETAIL_CAP 4096

typedef int (*core_probe_fn_t)(char *detail, size_t cap);

typedef struct {
    const char *id;
    const char *category;
    const char *title;
    core_probe_fn_t fn;
} CoreNamedProbe;

/* Master registry of all 80 pure-C core probes */
const CoreNamedProbe *core_all_probes(int *out_count);

/* =========================================================================
 * 01_root_and_mount (16 checks — 1 check per .c file)
 * ========================================================================= */
int probe_su(char *detail, size_t cap);
int probe_magisk_files(char *detail, size_t cap);
int probe_magisk_modules(char *detail, size_t cap);
int probe_ksu_apatch(char *detail, size_t cap);
int probe_shamiko(char *detail, size_t cap);
int probe_magic_mount(char *detail, size_t cap);
int probe_mounts(char *detail, size_t cap);
int probe_bind_mount(char *detail, size_t cap);
int probe_partition_mount(char *detail, size_t cap);
int probe_mount_ns(char *detail, size_t cap);
int probe_sandbox_stat(char *detail, size_t cap);
int probe_ksu_sidechannel(char *detail, size_t cap);
int probe_others_process(char *detail, size_t cap);
int probe_zygisk_assistant(char *detail, size_t cap);
int probe_peekaboo(char *detail, size_t cap);
int probe_umount_detach(char *detail, size_t cap);

/* =========================================================================
 * 02_hook_and_inject (14 checks — 1 check per .c file)
 * ========================================================================= */
int probe_zygisk(char *detail, size_t cap);
int probe_xposed(char *detail, size_t cap);
int probe_riru(char *detail, size_t cap);
int probe_lspd(char *detail, size_t cap);
int probe_frida(char *detail, size_t cap);
int probe_inline_hook(char *detail, size_t cap);
int probe_solist(char *detail, size_t cap);
int probe_system_server_hook(char *detail, size_t cap);
int probe_tricky_store(char *detail, size_t cap);
int probe_dex2oat_mount(char *detail, size_t cap);
int probe_art_method(char *detail, size_t cap);
int probe_input_inject(char *detail, size_t cap);
int probe_network_trust(char *detail, size_t cap);
int probe_framework_rt(char *detail, size_t cap);

/* =========================================================================
 * 03_memory_and_crc (15 checks — 1 check per .c file)
 * ========================================================================= */
int probe_elf_crc(char *detail, size_t cap);
int probe_elf_stat_size(char *detail, size_t cap);
int probe_iso_crc(char *detail, size_t cap);
int probe_twin_crc(char *detail, size_t cap);
int probe_crc_locality(char *detail, size_t cap);
int probe_maps_hide(char *detail, size_t cap);
int probe_maps_unread(char *detail, size_t cap);
int probe_unknown_exec(char *detail, size_t cap);
int probe_iso_unknown_exec(char *detail, size_t cap);
int probe_embedded_elf(char *detail, size_t cap);
int probe_odex(char *detail, size_t cap);
int probe_mmap_legality(char *detail, size_t cap);
int probe_static_integrity(char *detail, size_t cap);
int probe_apk_integrity(char *detail, size_t cap);
int probe_gwp_asan(char *detail, size_t cap);

/* =========================================================================
 * 04_hide_and_isolation (13 checks — 1 check per .c file)
 * ========================================================================= */
int probe_tracer(char *detail, size_t cap);
int probe_hwbp(char *detail, size_t cap);
int probe_ptrace_nspid(char *detail, size_t cap);
int probe_seccomp(char *detail, size_t cap);
int probe_selinux(char *detail, size_t cap);
int probe_selinux_isolation(char *detail, size_t cap);
int probe_selinux_oracle(char *detail, size_t cap);
int probe_avc_log(char *detail, size_t cap);
int probe_hide_uid(char *detail, size_t cap);
int probe_dual_user(char *detail, size_t cap);
int probe_isolate_diff(char *detail, size_t cap);
int probe_procfs_fd(char *detail, size_t cap);
int probe_app_launch(char *detail, size_t cap);

/* =========================================================================
 * 05_identity_and_boot (17 checks — 1 check per .c file)
 * ========================================================================= */
int probe_vbmeta(char *detail, size_t cap);
int probe_verified_boot(char *detail, size_t cap);
int probe_device_unlock(char *detail, size_t cap);
int probe_testkeys(char *detail, size_t cap);
int probe_debuggable(char *detail, size_t cap);
int probe_adb(char *detail, size_t cap);
int probe_uname(char *detail, size_t cap);
int probe_kernel_runtime(char *detail, size_t cap);
int probe_resetprop(char *detail, size_t cap);
int probe_prop_serial(char *detail, size_t cap);
int probe_rom_tamper(char *detail, size_t cap);
int probe_build_identity(char *detail, size_t cap);
int probe_identity_graph(char *detail, size_t cap);
int probe_boot_time(char *detail, size_t cap);
int probe_apexd_boot(char *detail, size_t cap);
int probe_fingerprint(char *detail, size_t cap);
int probe_attest_boot(char *detail, size_t cap);

/* =========================================================================
 * 06_emulator_tee_and_network (8 checks — 1 check per .c file)
 * ========================================================================= */
int probe_qemu(char *detail, size_t cap);
int probe_vulkan_gpu(char *detail, size_t cap);
int probe_cpu_midr(char *detail, size_t cap);
int probe_unidbg(char *detail, size_t cap);
int probe_vpn(char *detail, size_t cap);
int probe_attestation(char *detail, size_t cap);
int probe_aosp_key(char *detail, size_t cap);
int probe_keybox(char *detail, size_t cap);

#ifdef __cplusplus
}
#endif

#endif /* ENVSCAN_CORE_PROBES_H */
