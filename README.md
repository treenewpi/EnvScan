# EnvScan

Android device integrity & anti-fraud environment inspection app (**192 atomic checks**, single pure-C11 native module `libenvscan.so`, 100% offline with zero network permissions).

- **Multi-language (`Follow System` by default)**: English (`en`) & Simplified Chinese (`zh-CN`), with instant live switching across all 192 check titles, detection methods, verdict rationales, and exported reports.
- **Warm Paper Light & Warm Charcoal Dark Mode (`Follow System` by default)**: Editorial serif + sans typography with warm stone-paper light (`#F6F4EE` / `#FCFBF7`) and warm charcoal dark (`#1E1D1B` / `#262624`) themes.

| Warm Paper (Light · 中文) | Warm Charcoal (Dark · English) |
| --- | --- |
| ![light overview](docs/screenshot.png) | ![dark english overview](docs/screenshot-dark.png) |

## Architecture: 192 Checks · Pure C11 · Single `libenvscan.so` · 1 Check per `.c` File

All native probes compile into **one unified shared library `libenvscan.so`** (`-std=c11`, zero `.cpp` files, zero `c++_static` STL dependency, 16 KB page-size aligned). Every native probe under `app/src/main/cpp/checks/` strictly follows **1 check = 1 C function = 1 `.c` file** (**157** atomic `.c` files):

1. **Core Pure-C11 Probe Suite (`checks/core_01..06/*.c`, 83 single-file `.c` probes)** — synthesized from Hunter, Momo, and Mean Minotaur (Native Test):
   - `core_01_root_and_mount/` (16): `su`, Magisk files/modules/sockets, KernelSU/APatch, Shamiko syscall latency side-channel, Magic Mount borrowed `st_dev`, mount namespace drift, KSU `prctl` side-channel, hide modules;
   - `core_02_hook_and_inject/` (14): Zygisk, Xposed/LSPlant, Riru, LSPosed, Frida, inline hook trampolines, linker `solist` unlinking, `system_server` hooks, TrickyStore;
   - `core_03_memory_and_crc/` (15): **`probe_elf_stat_size.c` (`elf_stat_size`)** (cross-verifies `libc.so`, `libart.so`, and `linker64` across multi-channel `stat`/`statx`/`map_files`, `:iso` UID `stat`, `lseek(SEEK_END)`, `pread64` disk EOF, and ELF `e_shoff..shdr_end` bounds to catch UID-targeted kernel `stat` truncation causing `SEGV_ACCERR` and display every mismatch), main / `:iso` / `:twin` ELF `.text` CRC & 3-process locality cross-check, `maps` vs `map_files` diff, non-whitelisted executable VMAs, embedded `\x7fELF` headers, `mmap` visibility;
   - `core_04_hide_and_isolation/` (13): `TracerPid` parity, ARM64 hardware breakpoint registers, PID namespace `NSpid`, `Seccomp`, SELinux `:iso` domain & policy oracle, hidden UIDs, 15-dimension main-vs-`:iso` environment diff;
   - `core_05_identity_and_boot/` (17): VBMeta, Verified Boot, `test-keys`, kernel runtime & VMA invariants, `resetprop` vs disk `build.prop`, Bionic `prop_area` trie holes & serials, 3-way boot clock parity;
   - `core_06_emulator_and_net/` (8):
     - **`probe_vulkan_gpu.c` (`vulkan_gpu`)**: Directly loads `libvulkan.so` to read `deviceUUID`, `driverUUID`, `pipelineCacheUUID`, `deviceLUID`, and `VK_EXT_pci_bus_info` BDF; detects `CPU(4)` software rendering, `SwiftShaderUUID`, datacenter PCIe/Mesa GPUs, and forged Adreno/Mali RFC-4122 UUIDv4/v5 shims;
     - **`probe_cpu_midr.c` (`cpu_midr`)**: 4-way cross-verification across main `mrs midr_el1`, 64-core pinned `mrs`, `:iso` isolated process (`uid 99xxx`), `sysfs` `midr_el1`, and `/proc/cpuinfo`; tags datacenter server CPUs (`ARM Neoverse N1/V1/N2/E1/V2/V3/N3`, `HiSilicon Kunpeng`, `Ampere Altra/One`, `Phytium`, `ThunderX`, `A64FX`, `Apple HVF`, `QEMU`), missing `sysfs`, and hidden host cores;
     - `probe_qemu.c` (ARM64 Harvard SMC cache coherency & PMU counters), `probe_unidbg.c`, `probe_vpn.c`, and TEE Key Attestation checks (`probe_attestation.c`, `probe_aosp_key.c`, `probe_keybox.c`).
2. **Packer Anti-Fraud C11 Suite (`checks/risk_01..06/*.c`, 74 single-file `.c` checks)** — deobfuscated and reconstructed from Bangcle, Ijiami, and Naga security SDKs (direct `svc #0` `faccessat` vs libc `access`, offscreen 1x1 EGL/GLES Pbuffer virtual GPU probe, NDK `ASensorManager` physical sensor audit, baseband RIL, `/proc/1` & root `/` OverlayFS container detection, signal handler hijack, etc.).
3. **Unified JNI Bridge & Multi-Process Framework Layer (`7` C JNI + `28` Java/IPC checks)**:
   - `jni/envscan_jni.c` + `jni/risk_jni_bridge.c`: single `JNI_OnLoad` registering both `fk.envscan.NativeBridge` and `com.icode.risk.RiskDetector` (7 C-level JNI reflection checks);
   - Parallel `:iso` (`isolatedProcess`), `:twin`, and `ZygoteProbeService` (`useAppZygote`) Binder IPC inspection + 27 Android framework / TEE / PackageManager 3-way checks.

## Build & Install

Requires JDK 17+, Android SDK (`compileSdk 35`), and NDK 27+.

```bash
./gradlew :app:assembleDebug     # debug build
./gradlew :app:assembleRelease   # signed release build (keystore/envscan-release.jks)
```

Prebuilt signed release APK: `dist/envscan-1.2.0.apk` (`fk.envscan`, `versionName 1.2.0`, `arm64-v8a`).

```bash
adb install -r dist/envscan-1.2.0.apk
```

## CLI Automation & Report Export

```bash
# Auto-run scan (follows system language & dark mode by default)
adb shell am start -n fk.envscan/.MainActivity --ez autorun true

# Optional overrides: --es lang system|zh|en  --es theme system|light|dark
adb shell am start -n fk.envscan/.MainActivity --ez autorun true --es lang en --es theme dark

adb pull /sdcard/Android/data/fk.envscan/files/envscan-report.json
```
