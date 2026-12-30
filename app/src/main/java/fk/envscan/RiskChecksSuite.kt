package fk.envscan

import android.content.Context
import android.hardware.Sensor
import android.hardware.SensorManager
import android.opengl.EGL14
import android.opengl.EGLConfig
import android.opengl.GLES20
import android.os.Build
import android.provider.Settings
import com.icode.risk.RiskDetector
import java.io.File

/**
 * 三家加固/风控 SDK（01_梆梆加固 / 02_爱加密 / 03_娜迦加固）反混淆还原的
 * 74 项原子 Native C 检测点 + 7 项 JNI 框架反射检测点（共 81 项）。
 *
 * 底层检测由 libenvscan.so（C11 单点函数 + JNI 桥）执行；
 * 本层负责逐项调度、采集配套现场快照用于报告详情展示，以及对齐 EnvScan 分组与定级规范。
 */
object RiskChecksSuite {

    data class Spec(
        val id: String,
        val cName: String,
        val jniName: String,
        val group: String,
        val title: String,
        val vendors: String,
        val provenance: String,
        val method: String,
        val warnOnly: Boolean = false,
        val isJniCheck: Boolean = false,
        val nativeIndex: Int = -1,
        val jniRunner: ((Context) -> Int)? = null,
    )

    private val nativeSpecs: List<Spec> = listOf(
        // ---------------- 01_root_and_boot (11) ----------------
        Spec(
            id = "xx.su_standard_paths",
            cName = "check_su_standard_paths",
            jniName = "nativeCheckSuStandardPaths",
            group = "Root",
            title = "su 标准路径探测",
            vendors = "梆梆 / 爱加密 / 娜迦",
            provenance = "娜迦 libxloader.so / 梆梆 libbangcle_risk.so / 爱加密 libexec.so",
            method = "轮询 /system/bin/su、/system/xbin/su、/sbin/su、/su/bin/su、/vendor/bin/su 等标准提权路径可见性。",
            nativeIndex = 0,
        ),
        Spec(
            id = "xx.su_custom_rom_backdoors",
            cName = "check_su_custom_rom_backdoors",
            jniName = "nativeCheckSuCustomRomBackdoors",
            group = "Root",
            title = "定制 ROM 隐藏 su 后门节点",
            vendors = "娜迦",
            provenance = "娜迦 libxloader.so (conbb / cufaevdd / cufsdosck / cufsmgr)",
            method = "检测定制/魔改 ROM 预留的非标提权二进制（conbb、cufaevdd、cufsdosck、cufsmgr 等）。",
            nativeIndex = 1,
        ),
        Spec(
            id = "xx.faccessat_direct_syscall",
            cName = "check_faccessat_direct_syscall",
            jniName = "nativeCheckFaccessatDirectSyscall",
            group = "Root",
            title = "libc access 与 svc faccessat 直调对拍",
            vendors = "爱加密",
            provenance = "爱加密 libijm-emulator.so (Ceu.n0 @ 0xc3e0: access vs svc #0 __NR_faccessat)",
            method = "使用 ARM64 内联 svc #0 直调 __NR_faccessat 探测 su/magisk 路径，并与 libc access() 返回值对拍识破 plt/inline hook 隐藏。",
            nativeIndex = 2,
        ),
        Spec(
            id = "xx.magisk_mountinfo",
            cName = "check_magisk_mountinfo",
            jniName = "nativeCheckMagiskMountinfo",
            group = "Root",
            title = "mountinfo 中 Magisk 挂载痕迹",
            vendors = "梆梆 / 娜迦",
            provenance = "娜迦 libxloader.so / 梆梆 libbangcle_risk.so (/proc/self/mountinfo)",
            method = "解析 /proc/self/mountinfo 挂载树中的 magisk、zygisk、core/mirror、worker tmpfs 等特征挂载项。",
            nativeIndex = 3,
        ),
        Spec(
            id = "xx.magisk_proc_maps",
            cName = "check_magisk_proc_maps",
            jniName = "nativeCheckMagiskProcMaps",
            group = "Root",
            title = "maps 大小写折叠扫 Magisk/Zygisk",
            vendors = "梆梆",
            provenance = "梆梆 libDexHelper.so & libbangcle_risk.so",
            method = "对 /proc/self/maps 做大小写不敏感扫描，识别 magisk、zygisk、riru 相关共享库与驻留内存段。",
            nativeIndex = 4,
        ),
        Spec(
            id = "xx.system_partition_rw",
            cName = "check_system_partition_rw",
            jniName = "nativeCheckSystemPartitionRw",
            group = "Integrity",
            title = "系统分区 rw 可写重挂载",
            vendors = "梆梆 / 娜迦",
            provenance = "娜迦 libxloader.so / 梆梆 libbangcle_risk.so",
            method = "解析 /proc/mounts 与 mountinfo 中 /system、/vendor 分区挂载标志是否被重挂载为 rw 可写。",
            nativeIndex = 5,
        ),
        Spec(
            id = "xx.selinux_permissive_or_disabled",
            cName = "check_selinux_permissive_or_disabled",
            jniName = "nativeCheckSelinuxPermissiveOrDisabled",
            group = "Integrity",
            title = "SELinux Permissive 或禁用状态",
            vendors = "爱加密",
            provenance = "爱加密 libexec.so (/sys/fs/selinux/enforce & /proc/filesystems)",
            method = "核查 /proc/filesystems selinuxfs 注册与 /sys/fs/selinux/enforce 值是否为 0（宽容模式）或缺失。",
            nativeIndex = 6,
        ),
        Spec(
            id = "xx.ro_debuggable_and_test_keys",
            cName = "check_ro_debuggable_and_test_keys",
            jniName = "nativeCheckRoDebuggableAndTestKeys",
            group = "Identity",
            title = "ro.debuggable / ro.secure / test-keys",
            vendors = "梆梆 / 娜迦",
            provenance = "娜迦 libxloader.so / 梆梆 libbangcle_risk.so",
            method = "读取 ro.debuggable=1、ro.secure=0 及 ro.build.tags 含 test-keys 等工程机/测试签名特征。",
            nativeIndex = 7,
        ),
        Spec(
            id = "xx.bootloader_verified_boot_state",
            cName = "check_bootloader_verified_boot_state",
            jniName = "nativeCheckBootloaderVerifiedBootState",
            group = "Identity",
            title = "Bootloader 解锁与 Verified Boot",
            vendors = "娜迦",
            provenance = "娜迦 libxloader.so (ro.boot.flash.locked / vbmeta / verifiedbootstate)",
            method = "校验 ro.boot.flash.locked、ro.boot.vbmeta.device_state、ro.boot.verifiedbootstate 与 veritymode 启动链状态。",
            nativeIndex = 8,
        ),
        Spec(
            id = "xx.oem_unlock_allowed",
            cName = "check_oem_unlock_allowed",
            jniName = "nativeCheckOemUnlockAllowed",
            group = "Identity",
            title = "OEM 解锁允许开关 (oem_unlock_allowed)",
            vendors = "娜迦",
            provenance = "娜迦 libxloader.so (ro.oem_unlock_allowed / sys.oem_unlock_allowed)",
            method = "读取 sys.oem_unlock_allowed / ro.oem_unlock_allowed，判断开发者选项是否打开了 OEM 解锁许可。",
            warnOnly = true,
            nativeIndex = 9,
        ),
        Spec(
            id = "xx.root_hook_manager_packages",
            cName = "check_root_hook_manager_packages",
            jniName = "nativeCheckRootHookManagerPackages",
            group = "Root",
            title = "Root/Hook 管理器数据目录探测",
            vendors = "梆梆",
            provenance = "梆梆 libbangcle_risk.so",
            method = "在 Native 层探测 Magisk / Magisk Delta / KernelSU / APatch / LSPosed / Xposed 等管理器包沙箱路径。",
            nativeIndex = 10,
        ),

        // ---------------- 02_debugger_and_trace (13) ----------------
        Spec(
            id = "xx.proc_status_tracerpid",
            cName = "check_proc_status_tracerpid",
            jniName = "nativeCheckProcStatusTracerpid",
            group = "Debug",
            title = "/proc/self/status TracerPid 非零",
            vendors = "梆梆 / 爱加密",
            provenance = "爱加密 libexec.so / 梆梆 libbangcle_risk.so",
            method = "解析 /proc/self/status 与各子线程 status 中的 TracerPid 字段，判断是否被 gdb/lldb/frida/strace ptrace 附加。",
            nativeIndex = 11,
        ),
        Spec(
            id = "xx.task_stat_tracing_stop",
            cName = "check_task_stat_tracing_stop",
            jniName = "nativeCheckTaskStatTracingStop",
            group = "Debug",
            title = "线程 task/stat 调试暂停态 (T/t)",
            vendors = "娜迦",
            provenance = "娜迦 libxloader.so (/proc/self/task/<tid>/stat)",
            method = "遍历 /proc/self/task/<tid>/stat 进程状态字符，检测处于 'T'（stopped）或 't'（tracing stop）断点挂起的线程。",
            nativeIndex = 12,
        ),
        Spec(
            id = "xx.proc_wchan_ptrace_stop",
            cName = "check_proc_wchan_ptrace_stop",
            jniName = "nativeCheckProcWchanPtraceStop",
            group = "Debug",
            title = "内核等待通道 wchan ptrace_stop",
            vendors = "爱加密",
            provenance = "爱加密 libexec.so (/proc/self/wchan)",
            method = "检查 /proc/self/wchan 及各线程 wchan 内核休眠函数名是否包含 ptrace_stop。",
            nativeIndex = 13,
        ),
        Spec(
            id = "xx.elf_dt_debug_rdebug",
            cName = "check_elf_dt_debug_rdebug",
            jniName = "nativeCheckElfDtDebugRdebug",
            group = "Debug",
            title = "ELF PT_DYNAMIC DT_DEBUG r_debug 状态",
            vendors = "梆梆 / 爱加密",
            provenance = "梆梆 libDexHelper.so / 爱加密 libexec.so",
            method = "读取 _DYNAMIC 段 DT_DEBUG 指向的 linker r_debug 结构，检查 r_state 与 r_brk 调试器断点挂钩状态。",
            nativeIndex = 14,
        ),
        Spec(
            id = "xx.atrace_ftrace_enabled",
            cName = "check_atrace_ftrace_enabled",
            jniName = "nativeCheckAtraceFtraceEnabled",
            group = "Debug",
            title = "atrace / ftrace 内核追踪开启",
            vendors = "梆梆",
            provenance = "梆梆 libDexHelper.so (debug.atrace.tags.enableflags & tracing_on)",
            method = "检查 debug.atrace.tags.enableflags 非零标志及 /sys/kernel/tracing/tracing_on 活跃追踪开关。",
            nativeIndex = 15,
        ),
        Spec(
            id = "xx.usb_debugging_enabled",
            cName = "check_usb_debugging_enabled",
            jniName = "nativeCheckUsbDebuggingEnabled",
            group = "Debug",
            title = "USB 调试属性与 adbd 运行状态",
            vendors = "梆梆 / 娜迦",
            provenance = "梆梆 libbangcle_risk.so / 娜迦 libxloader.so",
            method = "检查 persist.sys.usb.config / sys.usb.state 是否包含 adb 以及 init.svc.adbd 是否处于 running。",
            warnOnly = true,
            nativeIndex = 16,
        ),
        Spec(
            id = "xx.tcp_adb_port",
            cName = "check_tcp_adb_port",
            jniName = "nativeCheckTcpAdbPort",
            group = "Debug",
            title = "无线 TCP ADB 端口 (5555) 监听",
            vendors = "梆梆",
            provenance = "梆梆 libbangcle_risk.so (service.adb.tcp.port & /proc/net/tcp)",
            method = "检查 service.adb.tcp.port / persist.adb.tcp.port 属性及 /proc/net/tcp(6) 中 5555 端口 LISTEN 套接字。",
            nativeIndex = 17,
        ),
        Spec(
            id = "xx.parent_process_debugger",
            cName = "check_parent_process_debugger",
            jniName = "nativeCheckParentProcessDebugger",
            group = "Debug",
            title = "父进程 cmdline 调试器/注入器识别",
            vendors = "梆梆 / 娜迦",
            provenance = "梆梆 libDexHelper.so / 娜迦 libnMg.so",
            method = "通过 getppid() 读取 /proc/<ppid>/cmdline，核验父进程是否为 zygote，识别 gdbserver/lldb-server/strace/frida 直接拉起。",
            nativeIndex = 18,
        ),
        Spec(
            id = "xx.ptrace_traceme_occupied",
            cName = "check_ptrace_traceme_occupied",
            jniName = "nativeCheckPtraceTracemeOccupied",
            group = "Debug",
            title = "fork 子进程 PTRACE_TRACEME 占坑竞争",
            vendors = "梆梆 / 爱加密 / 娜迦",
            provenance = "爱加密 libexec.so (svc #101) / 梆梆 libDexHelper.so / 娜迦 libxloader.so",
            method = "fork 短生命周期子进程执行 ptrace(PTRACE_TRACEME) 并立即 _exit，捕获带 PTRACE_O_TRACEFORK 跟踪的调试器占用。",
            nativeIndex = 19,
        ),
        Spec(
            id = "xx.jdwp_debugger_active",
            cName = "check_jdwp_debugger_active",
            jniName = "nativeCheckJdwpDebuggerActive",
            group = "Debug",
            title = "ART Dbg::IsDebuggerActive 与 JDWP",
            vendors = "梆梆 / 爱加密 / 娜迦",
            provenance = "梆梆 libDexHelper.so / 爱加密 libexec.so / 娜迦 libxloader.so",
            method = "动态解析 libart.so 符号 _ZN3art3Dbg16IsDebuggerActiveEv 并扫描 maps/线程中的活跃 JDWP 会话。",
            nativeIndex = 20,
        ),
        Spec(
            id = "xx.debugger_timing_anomaly",
            cName = "check_debugger_timing_anomaly",
            jniName = "nativeCheckDebuggerTimingAnomaly",
            group = "Debug",
            title = "clock_gettime 单步指令追踪耗时异常",
            vendors = "梆梆 / 娜迦",
            provenance = "梆梆 libDexHelper.so (svc #113) / 娜迦 libxloader.so",
            method = "对紧凑寄存器混淆运算块前后采样 CLOCK_MONOTONIC，耗时超过阈值（>250ms）判定存在 itrace/Stalker/单步调试。",
            nativeIndex = 21,
        ),
        Spec(
            id = "xx.art_method_tracing_active",
            cName = "check_art_method_tracing_active",
            jniName = "nativeCheckArtMethodTracingActive",
            group = "Debug",
            title = "ART Trace 方法追踪与 .trace 句柄",
            vendors = "爱加密",
            provenance = "爱加密 libexec.so (_ZN3art5Trace10the_trace_E / Dbg::DdmConnected)",
            method = "探测 ART 运行时 Trace 单例指针、DDM 连接态及 /proc/self/fd 中打开的 method profiler .trace 文件句柄。",
            nativeIndex = 22,
        ),
        Spec(
            id = "xx.sigaction_handler_hook",
            cName = "check_sigaction_handler_hook",
            jniName = "nativeCheckSigactionHandlerHook",
            group = "Debug",
            title = "SIGTRAP/SIGILL/SIGSEGV 信号处理劫持",
            vendors = "爱加密",
            provenance = "爱加密 libexec.so @ 0x106208..0x106270",
            method = "查询 sigaction 当前信号处理函数地址并反查 /proc/self/maps 所属模块，识破 Frida GumExceptor/Stalker 与异常断点钩子。",
            nativeIndex = 23,
        ),

        // ---------------- 03_hook_and_inject (18) ----------------
        Spec(
            id = "xx.xposed_proc_maps",
            cName = "check_xposed_proc_maps",
            jniName = "nativeCheckXposedProcMaps",
            group = "Injection",
            title = "Xposed / EdXposed / LSPosed 映射",
            vendors = "梆梆 / 娜迦",
            provenance = "娜迦 libxloader.so / 梆梆 libbangcle_risk.so",
            method = "扫描 /proc/self/maps 中的 XposedBridge.jar、libxposed_art.so、lspd、edxposed 等注入模块。",
            nativeIndex = 24,
        ),
        Spec(
            id = "xx.edxposed_riru_files",
            cName = "check_edxposed_riru_files",
            jniName = "nativeCheckEdxposedRiruFiles",
            group = "Injection",
            title = "EdXposed / Riru 系统残留文件",
            vendors = "娜迦",
            provenance = "娜迦 libxloader.so (libriru_edxp.so / XposedBridge.jar)",
            method = "探测 /system/lib(64)/libriru*.so、/system/framework/XposedBridge.jar、/data/misc/riru 等框架文件。",
            nativeIndex = 25,
        ),
        Spec(
            id = "xx.substrate_proc_maps",
            cName = "check_substrate_proc_maps",
            jniName = "nativeCheckSubstrateProcMaps",
            group = "Injection",
            title = "Cydia Substrate 映射与 MSHookFunction",
            vendors = "爱加密",
            provenance = "爱加密 libexec.so",
            method = "扫描 maps 中的 libsubstrate.so / libsubstrate-dvm.so 并用 dlsym 探测全局 MSHookFunction 符号。",
            nativeIndex = 26,
        ),
        Spec(
            id = "xx.bytehook_dobby_maps",
            cName = "check_bytehook_dobby_maps",
            jniName = "nativeCheckBytehookDobbyMaps",
            group = "Injection",
            title = "ByteHook / Dobby / ShadowHook 映射与符号",
            vendors = "娜迦",
            provenance = "娜迦 libnMg.so & libxloader.so",
            method = "扫描 maps 中的 libbytehook、libdobby、libshadowhook、libxhook 并用 dlsym 检测 DobbyHook/bytehook_hook_single 等导出符号。",
            nativeIndex = 27,
        ),
        Spec(
            id = "xx.frida_proc_maps",
            cName = "check_frida_proc_maps",
            jniName = "nativeCheckFridaProcMaps",
            group = "Injection",
            title = "Frida Agent / Gadget / Linjector 映射",
            vendors = "梆梆 / 娜迦",
            provenance = "梆梆 libbangcle_risk.so / 娜迦 libxloader.so",
            method = "扫描 /proc/self/maps 中的 frida-agent、frida-gadget、linjector 等动态注入内存映射。",
            nativeIndex = 28,
        ),
        Spec(
            id = "xx.frida_task_threads",
            cName = "check_frida_task_threads",
            jniName = "nativeCheckFridaTaskThreads",
            group = "Injection",
            title = "Frida 特征线程名 (gum-js-loop/pool-frida)",
            vendors = "梆梆 / 娜迦",
            provenance = "娜迦 libxloader.so (/proc/self/task/<tid>/comm)",
            method = "遍历 /proc/self/task/<tid>/comm 线程名，识别 gum-js-loop、pool-frida、frida-gadget 及 gmain+gdbus 组合。",
            nativeIndex = 29,
        ),
        Spec(
            id = "xx.frida_server_port",
            cName = "check_frida_server_port",
            jniName = "nativeCheckFridaServerPort",
            group = "Injection",
            title = "Frida Server 默认端口 (27042/27043) 探测",
            vendors = "梆梆 / 娜迦",
            provenance = "梆梆 libbangcle_risk.so / 娜迦 libxloader.so",
            method = "向 127.0.0.1:27042/27043 发起非阻塞连接与 D-Bus AUTH 握手探测（无网络权限时回退 /proc/net/tcp 监听表，均受限时如实标 NA）。",
            nativeIndex = 30,
        ),
        Spec(
            id = "xx.proc_fd_suspicious_links",
            cName = "check_proc_fd_suspicious_links",
            jniName = "nativeCheckProcFdSuspiciousLinks",
            group = "Hide",
            title = "/proc/self/fd 可疑句柄符号链接",
            vendors = "梆梆 / 爱加密 / 娜迦",
            provenance = "梆梆 libDexHelper.so / 爱加密 libexec.so / 娜迦 libnMg.so",
            method = "遍历 /proc/self/fd/<n> 调用 readlink，检测指向 frida、magisk、lspd、riru、xposed、/data/local/tmp 的打开文件或管道。",
            nativeIndex = 31,
        ),
        Spec(
            id = "xx.system_lib_path_regex",
            cName = "check_system_lib_path_regex",
            jniName = "nativeCheckSystemLibPathRegex",
            group = "Integrity",
            title = "核心系统库路径 POSIX 正则白名单",
            vendors = "梆梆",
            provenance = "梆梆 libDexHelper.so (regcomp/regexec)",
            method = "用 POSIX 正则校验 libart.so、libbinder.so、libandroid_runtime.so、libutils.so 等必须源自 /(system|apex|system_ext)/，防止路径劫持替换。",
            nativeIndex = 32,
        ),
        Spec(
            id = "xx.dalvik_vm_lib_tamper",
            cName = "check_dalvik_vm_lib_tamper",
            jniName = "nativeCheckDalvikVmLibTamper",
            group = "Integrity",
            title = "persist.sys.dalvik.vm.lib(.2) 篡改",
            vendors = "梆梆 / 娜迦",
            provenance = "梆梆 libDexHelper.so / 娜迦 libxloader.so",
            method = "核查 persist.sys.dalvik.vm.lib.2 是否为标准 libart.so，识别早期 Xposed 替换 libdvm/libart 持久化钩子。",
            nativeIndex = 33,
        ),
        Spec(
            id = "xx.arm64_inline_hook_prologue",
            cName = "check_arm64_inline_hook_prologue",
            jniName = "nativeCheckArm64InlineHookPrologue",
            group = "Injection",
            title = "ARM64 libc 导出函数序言 Inline Hook",
            vendors = "娜迦",
            provenance = "娜迦 libxloader.so",
            method = "读取 open/openat/faccessat/ptrace/__system_property_get 等导出入口首两条 AArch64 指令，识别 LDR X16/X17 + BR、无条件 B 跳板及 BRK 断点。",
            nativeIndex = 34,
        ),
        Spec(
            id = "xx.proc_mem_inotify_access",
            cName = "check_proc_mem_inotify_access",
            jniName = "nativeCheckProcMemInotifyAccess",
            group = "Hide",
            title = "/proc/self/mem 与 pagemap 打开句柄探测",
            vendors = "娜迦",
            provenance = "娜迦 libxloader.so",
            method = "检查进程 fd 列表中是否存在指向 /proc/self/mem 或 /proc/self/pagemap 的活跃内存读写/脱壳监控句柄，并验证 inotify 监控可达性。",
            nativeIndex = 35,
        ),
        Spec(
            id = "xx.blackdex_and_lsphooker_maps",
            cName = "check_blackdex_and_lsphooker_maps",
            jniName = "nativeCheckBlackdexAndLsphookerMaps",
            group = "Injection",
            title = "BlackDex 脱壳机与 LspHooker 映射",
            vendors = "梆梆 / 娜迦",
            provenance = "梆梆 libDexHelper.so (BLACKDEXA) / 娜迦 libxloader.so (LspHooker)",
            method = "扫描 /proc/self/maps 中的 BLACKDEX、FART、Youpk 脱壳特征段以及 LspHooker_ 动态生成的 ART Hook DEX 缓存。",
            nativeIndex = 36,
        ),
        Spec(
            id = "xx.elf_text_segment_crc",
            cName = "check_elf_text_segment_crc",
            jniName = "nativeCheckElfTextSegmentCrc",
            group = "Integrity",
            title = "libc.so 内存与磁盘 ELF .text 字节校验",
            vendors = "梆梆",
            provenance = "梆梆 libDexHelper.so",
            method = "定位已加载 libc.so 的可读可执行段（非 XOM 时），将内存指令字节与磁盘原始 ELF 对应偏移做 memcmp 一致性比对。",
            nativeIndex = 37,
        ),
        Spec(
            id = "xx.solist_maps_mismatch",
            cName = "check_solist_maps_mismatch",
            jniName = "nativeCheckSolistMapsMismatch",
            group = "Hide",
            title = "Linker r_debug solist 与 maps 隐藏 SO 对拍",
            vendors = "爱加密 / 娜迦",
            provenance = "爱加密 libexec.so / 娜迦 libnMg.so",
            method = "对比 /proc/self/maps 中所有可执行 .so 与 linker DT_DEBUG->r_map 链表，捕获从 solist 摘链隐身的注入模块。",
            nativeIndex = 38,
        ),
        Spec(
            id = "xx.pms_hook_and_sigkiller",
            cName = "check_pms_hook_and_sigkiller",
            jniName = "nativeCheckPmsHookAndSigkiller",
            group = "Integrity",
            title = "SignatureKiller 签名伪造与双 base.apk",
            vendors = "梆梆 / 爱加密",
            provenance = "爱加密 libexec.so / 梆梆 libbangcle_risk.so (boomApk)",
            method = "扫描 maps 中的 SignatureKiller / KillerApplication / NPManager / MTHook 痕迹，并检查是否同时映射了两个不同目录的 base.apk。",
            nativeIndex = 39,
        ),
        Spec(
            id = "xx.rwx_anonymous_or_deleted_exec_maps",
            cName = "check_rwx_anonymous_or_deleted_exec_maps",
            jniName = "nativeCheckRwxAnonymousOrDeletedExecMaps",
            group = "Injection",
            title = "匿名 rwxp 跳板页与 (deleted) 可执行段",
            vendors = "爱加密",
            provenance = "爱加密 libexec.so",
            method = "扫描 /proc/self/maps 中无文件后备的匿名 rwxp 内存页（排除 JIT 合法区）以及标记为 (deleted) 的非 memfd 可执行代码映射。",
            nativeIndex = 40,
        ),
        Spec(
            id = "xx.sandhook_pine_epic_maps",
            cName = "check_sandhook_pine_epic_maps",
            jniName = "nativeCheckSandhookPineEpicMaps",
            group = "Injection",
            title = "SandHook / Pine / Epic / Whale / TaiChi 映射",
            vendors = "梆梆 / 爱加密 / 娜迦",
            provenance = "爱加密 libexec.so / 娜迦 libxloader.so / 梆梆 libbangcle_risk.so",
            method = "扫描进程内存映射与导出符号，识别 SandHook、Pine、Epic、Whale、YAHFA、TaiChi、Dreamland 等 ART 方法级 Hook 框架。",
            nativeIndex = 41,
        ),

        // ---------------- 04_emulator_and_abi (18) ----------------
        Spec(
            id = "xx.qemu_device_pipes",
            cName = "check_qemu_device_pipes",
            jniName = "nativeCheckQemuDevicePipes",
            group = "Emulator",
            title = "QEMU 管道与 qemud 设备节点",
            vendors = "爱加密",
            provenance = "爱加密 libexec.so (/dev/qemu_pipe & /dev/socket/qemud)",
            method = "探测 /dev/qemu_pipe、/dev/qemu_trace、/dev/goldfish_pipe、/dev/socket/qemud 等模拟器宿主机通信管道。",
            nativeIndex = 42,
        ),
        Spec(
            id = "xx.qemu_tty_goldfish_driver",
            cName = "check_qemu_tty_goldfish_driver",
            jniName = "nativeCheckQemuTtyGoldfishDriver",
            group = "Emulator",
            title = "/proc/tty/drivers Goldfish 串口驱动",
            vendors = "爱加密",
            provenance = "爱加密 libexec.so (/proc/tty/drivers)",
            method = "读取 /proc/tty/drivers 检查是否存在 goldfish_tty / qemu 等虚拟串口驱动注册。",
            nativeIndex = 43,
        ),
        Spec(
            id = "xx.qemu_system_properties",
            cName = "check_qemu_system_properties",
            jniName = "nativeCheckQemuSystemProperties",
            group = "Emulator",
            title = "QEMU 内核与系统属性特征",
            vendors = "爱加密",
            provenance = "爱加密 libexec.so (ro.kernel.qemu / init.svc.qemud / qemu.sf.*)",
            method = "检查 ro.kernel.qemu、ro.boot.qemu、init.svc.qemud、init.svc.goldfish-logcat、qemu.hw.mainkeys 等属性。",
            nativeIndex = 44,
        ),
        Spec(
            id = "xx.nox_emulator_artifacts",
            cName = "check_nox_emulator_artifacts",
            jniName = "nativeCheckNoxEmulatorArtifacts",
            group = "Emulator",
            title = "夜神模拟器 (Nox) 属性与文件痕迹",
            vendors = "爱加密",
            provenance = "爱加密 libijm-emulator.so @ 0xea3c 解密特征表",
            method = "探测 init.nox.rc、/system/bin/nox-prop、persist.nox.*、init.svc.noxd 等夜神专属产物。",
            nativeIndex = 45,
        ),
        Spec(
            id = "xx.bluestacks_artifacts",
            cName = "check_bluestacks_artifacts",
            jniName = "nativeCheckBluestacksArtifacts",
            group = "Emulator",
            title = "蓝叠模拟器 (BlueStacks) 文件与属性",
            vendors = "梆梆",
            provenance = "梆梆 libDexHelper.so",
            method = "探测 /data/.bluestacks.prop、/dev/bst_*、bst.version、persist.bluestacks.* 等蓝叠模拟器特征。",
            nativeIndex = 46,
        ),
        Spec(
            id = "xx.vphonegaga_virtual_phone",
            cName = "check_vphonegaga_virtual_phone",
            jniName = "nativeCheckVphonegagaVirtualPhone",
            group = "Emulator",
            title = "光速虚拟机 (VPhoneGaGa) 环境特征",
            vendors = "娜迦",
            provenance = "娜迦 libxloader.so (com.vphonegaga)",
            method = "检测光速虚拟机内部特征包目录与系统属性，识别嵌套虚拟 ROM 运行环境。",
            nativeIndex = 47,
        ),
        Spec(
            id = "xx.x86_houdini_emulation_files",
            cName = "check_x86_houdini_emulation_files",
            jniName = "nativeCheckX86HoudiniEmulationFiles",
            group = "Emulator",
            title = "x86 Houdini 指令转译库与 fake-libs",
            vendors = "娜迦",
            provenance = "娜迦 libxloader.so (libhoudini.so / fake-libs / libEGL_emulation.so)",
            method = "检查 /system/lib(64)/libhoudini.so、/system/lib/arm、/vendor/lib(64)/libEGL_emulation.so 等跨架构转译文件。",
            nativeIndex = 48,
        ),
        Spec(
            id = "xx.system_elf_machine_mismatch",
            cName = "check_system_elf_machine_mismatch",
            jniName = "nativeCheckSystemElfMachineMismatch",
            group = "Emulator",
            title = "系统 ELF e_machine 架构失配检测",
            vendors = "爱加密",
            provenance = "爱加密 libijm-emulator.so @ 0x10bd8",
            method = "直接读取 /system/bin/sh 或 /system/lib(64)/libc.so 的 ELF Header e_machine 字段，检测 ARM 进程跑在 x86/x86_64 宿主二进制之上。",
            nativeIndex = 49,
        ),
        Spec(
            id = "xx.raw_dev_properties_emulator",
            cName = "check_raw_dev_properties_emulator",
            jniName = "nativeCheckRawDevPropertiesEmulator",
            group = "Emulator",
            title = "直读 /dev/__properties__ 模拟器痕迹",
            vendors = "爱加密",
            provenance = "爱加密 libijm-emulator.so @ 0xea3c",
            method = "绕过 libc API 直接读取 /dev/__properties__ 属性共享内存区与 build.prop，扫描 goldfish/ranchu/vbox86/sdk_gphone 等底层值。",
            nativeIndex = 50,
        ),
        Spec(
            id = "xx.cpu_freq_and_hypervisor",
            cName = "check_cpu_freq_and_hypervisor",
            jniName = "nativeCheckCpuFreqAndHypervisor",
            group = "Emulator",
            title = "CPU 调频节点缺失与 Hypervisor 标志",
            vendors = "梆梆",
            provenance = "梆梆 libDexHelper.so",
            method = "检查 /sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_max_freq 物理调频节点及 /proc/cpuinfo 中的 hypervisor / Intel / AMD 特征。",
            nativeIndex = 51,
        ),
        Spec(
            id = "xx.emulator_build_fingerprint",
            cName = "check_emulator_build_fingerprint",
            jniName = "nativeCheckEmulatorBuildFingerprint",
            group = "Emulator",
            title = "模拟器 Build Fingerprint 与硬件型号",
            vendors = "梆梆 / 爱加密 / 娜迦",
            provenance = "梆梆 libDexHelper.so / 爱加密 libexec.so / 娜迦 libxloader.so",
            method = "核查 ro.build.fingerprint、ro.product.model、ro.hardware、ro.product.board 中的 generic/sdk_gphone/ranchu/goldfish/vbox86/ttvm 标记。",
            nativeIndex = 52,
        ),
        Spec(
            id = "xx.bogus_wlan_mac_address",
            cName = "check_bogus_wlan_mac_address",
            jniName = "nativeCheckBogusWlanMacAddress",
            group = "Emulator",
            title = "模拟器固定/伪造 WLAN MAC 黑名单",
            vendors = "梆梆",
            provenance = "梆梆 libbangcle_risk.so",
            method = "读取 /sys/class/net/wlan0/address 等网卡地址，比对 02:00:00:00:00:00 以外的模拟器默认 MAC（如 00:15:5d、08:00:27、52:54:00）。",
            nativeIndex = 53,
        ),
        Spec(
            id = "xx.uname_kernel_arch_and_release",
            cName = "check_uname_kernel_arch_and_release",
            jniName = "nativeCheckUnameKernelArchAndRelease",
            group = "Emulator",
            title = "uname() 内核架构异构与模拟器版本",
            vendors = "梆梆",
            provenance = "梆梆 libDexHelper.so",
            method = "调用 uname() 检查 machine 是否为 i686/x86_64 以及 release 是否包含 goldfish、ranchu、qemu、microsoft-standard、linuxkit 等非真机内核特征。",
            nativeIndex = 54,
        ),
        Spec(
            id = "xx.cloud_phone_rockchip_board",
            cName = "check_cloud_phone_rockchip_board",
            jniName = "nativeCheckCloudPhoneRockchipBoard",
            group = "Emulator",
            title = "Rockchip 云手机板卡与阵列环境",
            vendors = "爱加密 / 娜迦",
            provenance = "爱加密 libexec.so (ro.rksdk.version) / 娜迦 libxloader.so",
            method = "检测 ro.rksdk.version、rk3399/rk3588 服务器阵列板卡属性及云手机管理服务特征。",
            nativeIndex = 55,
        ),
        Spec(
            id = "xx.bogus_device_serial_uuid",
            cName = "check_bogus_device_serial_uuid",
            jniName = "nativeCheckBogusDeviceSerialUuid",
            group = "Identity",
            title = "伪造/全零序列号与黑名单设备标识",
            vendors = "梆梆",
            provenance = "梆梆 libbangcle_risk.so (DEVICES_REUSE)",
            method = "核查 ro.serialno / ro.boot.serialno 是否命中 EMULATOR*、0123456789ABCDEF、全零或已知改机工具固定序列号黑名单。",
            nativeIndex = 56,
        ),
        Spec(
            id = "xx.egl_gl_renderer_virtual_gpu",
            cName = "check_egl_gl_renderer_virtual_gpu",
            jniName = "nativeCheckEglGlRendererVirtualGpu",
            group = "Emulator",
            title = "离屏 1x1 EGL/GLES 虚拟显卡渲染器探测",
            vendors = "虚拟GPU / EGL",
            provenance = "无头 1x1 EGL Pbuffer + libGLESv2 glGetString/glGetStringi",
            method = "创建 1x1 离屏 EGL Pbuffer 上下文，查询 EGL_VENDOR、GL_VENDOR、GL_RENDERER 与 GL_EXTENSIONS，识别 SwiftShader、llvmpipe、virgl、Mesa 及模拟器转译显卡。",
            nativeIndex = 57,
        ),
        Spec(
            id = "xx.baseband_ril_missing_or_virtual",
            cName = "check_baseband_ril_missing_or_virtual",
            jniName = "nativeCheckBasebandRilMissingOrVirtual",
            group = "Emulator",
            title = "基带 RIL 缺失与虚拟基带识别",
            vendors = "梆梆 / 爱加密",
            provenance = "爱加密 libijm-emulator.so / 梆梆 libbangcle_risk.so",
            method = "核查 gsm.version.baseband、gsm.version.ril-impl、ro.boot.noril、ro.radio.noril，识别无基带容器及 reference-ril / android模拟器虚拟基带。",
            nativeIndex = 58,
        ),
        Spec(
            id = "xx.hardware_sensors_missing_or_virtual",
            cName = "check_hardware_sensors_missing_or_virtual",
            jniName = "nativeCheckHardwareSensorsMissingOrVirtual",
            group = "Emulator",
            title = "NDK ASensorManager 传感器缺失与虚拟厂商",
            vendors = "NDK ASensorManager",
            provenance = "libandroid.so ASensorManager_getSensorList",
            method = "通过 NDK ASensorManager 枚举底层传感器清单，检测传感器总数过少（<=4）、加速度计/陀螺仪+磁力计+光线全部缺失，或 Goldfish/AOSP 虚拟传感器厂商。",
            nativeIndex = 59,
        ),

        // ---------------- 05_virtual_and_sandbox (6) ----------------
        Spec(
            id = "xx.multi_user_dual_open",
            cName = "check_multi_user_dual_open",
            jniName = "nativeCheckMultiUserDualOpen",
            group = "Hide",
            title = "多用户 / 系统双开分身 UID 段检测",
            vendors = "梆梆 / 娜迦",
            provenance = "梆梆 libDexHelper.so / 娜迦 libxloader.so",
            method = "检查 getuid()/100000 非主用户（如小米 999 双开用户段）及分身数据路径特征。",
            warnOnly = true,
            nativeIndex = 60,
        ),
        Spec(
            id = "xx.virtual_app_sandbox_path",
            cName = "check_virtual_app_sandbox_path",
            jniName = "nativeCheckVirtualAppSandboxPath",
            group = "Hide",
            title = "VirtualApp 沙箱路径与 cmdline 包名失配",
            vendors = "梆梆",
            provenance = "梆梆 libbangcle_risk.so (MULTI_OPEN / package_binding)",
            method = "比对 /proc/self/cmdline 当前包名与 /proc/self/maps 中映射的 /data/data/<host>/ 宿主目录是否一致，识别 VirtualApp / 平行空间免安装多开。",
            nativeIndex = 61,
        ),
        Spec(
            id = "xx.container_init_proc1",
            cName = "check_container_init_proc1",
            jniName = "nativeCheckContainerInitProc1",
            group = "Emulator",
            title = "/proc/1 一号进程与容器 cgroup 识别",
            vendors = "娜迦",
            provenance = "娜迦 libnMg.so (/proc/1/cmdline & /proc/1/cgroup)",
            method = "尝试读取 /proc/1/cmdline、/proc/1/cgroup、/proc/1/sched，识别 Docker / LXC / Redroid 容器化 Android 实例。",
            nativeIndex = 62,
        ),
        Spec(
            id = "xx.yunos_and_knox_env",
            cName = "check_yunos_and_knox_env",
            jniName = "nativeCheckYunosAndKnoxEnv",
            group = "Hide",
            title = "YunOS 虚拟机与三星 Knox 容器环境",
            vendors = "梆梆 / 爱加密 / 娜迦",
            provenance = "梆梆 / 爱加密 / 娜迦 (ro.yunos.* / libvmkid_lemur.so / ro.config.knox)",
            method = "检查 ro.yunos.version、libvmkid_lemur.so 及安全文件夹 Knox 容器运行标志。",
            warnOnly = true,
            nativeIndex = 63,
        ),
        Spec(
            id = "xx.instrumentation_and_classloader_tamper",
            cName = "check_instrumentation_and_classloader_tamper",
            jniName = "nativeCheckInstrumentationAndClassloaderTamper",
            group = "Injection",
            title = "沙箱跨包 DEX/SO 注入与多开引擎库",
            vendors = "梆梆 / 爱加密",
            provenance = "爱加密 libexec.so @ 0x6a6b8 / 梆梆 libDexHelper.so @ 0x100590",
            method = "扫描 maps 中来自其他三方应用 /data/user/0/<other_pkg>/ 注入的 DEX/APK/SO 以及 libva++、libsandvbox 等多开引擎库。",
            nativeIndex = 64,
        ),
        Spec(
            id = "xx.self_cgroup_and_overlay_mounts",
            cName = "check_self_cgroup_and_overlay_mounts",
            jniName = "nativeCheckSelfCgroupAndOverlayMounts",
            group = "Emulator",
            title = "自身 cgroup 与根分区 OverlayFS 容器挂载",
            vendors = "容器 / OverlayFS",
            provenance = "/proc/self/cgroup + /.dockerenv + /proc/self/mounts",
            method = "扫描 /proc/self/cgroup 中的 docker/lxc/containerd/kubepods/redroid 路径、/.dockerenv 文件，以及根分区 `/` 采用 OverlayFS upperdir/workdir 的云容器特征。",
            nativeIndex = 65,
        ),

        // ---------------- 06_network_and_device_fraud (8) ----------------
        Spec(
            id = "xx.vpn_tunnel_interface",
            cName = "check_vpn_tunnel_interface",
            jniName = "nativeCheckVpnTunnelInterface",
            group = "Network",
            title = "/proc/net/dev 活跃 VPN 隧道网卡",
            vendors = "梆梆",
            provenance = "梆梆 libbangcle_risk.so (tun / ppp / tap / wg)",
            method = "读取 /proc/net/dev 与 /sys/class/net 网卡状态，检测处于 UP/活跃收发包状态的 tun0、ppp0、wg0 等抓包/VPN 虚拟隧道。",
            warnOnly = true,
            nativeIndex = 66,
        ),
        Spec(
            id = "xx.http_wifi_proxy",
            cName = "check_http_wifi_proxy",
            jniName = "nativeCheckHttpWifiProxy",
            group = "Network",
            title = "系统属性与环境变量 HTTP 代理",
            vendors = "梆梆 / 娜迦",
            provenance = "梆梆 libbangcle_risk.so / 娜迦 libnllvm.so",
            method = "检查 http_proxy / https_proxy 环境变量与 net.gprs.http-proxy / global_http_proxy_host 属性。",
            warnOnly = true,
            nativeIndex = 67,
        ),
        Spec(
            id = "xx.mock_location_enabled",
            cName = "check_mock_location_enabled",
            jniName = "nativeCheckMockLocationEnabled",
            group = "Network",
            title = "虚拟定位属性与 FakeGPS 模块痕迹",
            vendors = "梆梆",
            provenance = "梆梆 libbangcle_risk.so (MOC_DEV)",
            method = "检查 ro.allow.mock.location 属性及常见虚拟定位/FakeGPS 注入模块目录与进程痕迹。",
            nativeIndex = 68,
        ),
        Spec(
            id = "xx.game_cheat_plugin",
            cName = "check_game_cheat_plugin",
            jniName = "nativeCheckGameCheatPlugin",
            group = "Injection",
            title = "游戏修改器与内存变速器 (GG/葫芦侠)",
            vendors = "梆梆",
            provenance = "梆梆 libbangcle_risk.so (GAME_PLUGIN)",
            method = "探测 GameGuardian、烧饼修改器、八门神器、葫芦侠、CheatEngine 等内存修改/变速插件包与共享库特征。",
            nativeIndex = 69,
        ),
        Spec(
            id = "xx.screen_sharing_display",
            cName = "check_screen_sharing_display",
            jniName = "nativeCheckScreenSharingDisplay",
            group = "Network",
            title = "无线投屏与 scrcpy 远控虚拟显示",
            vendors = "梆梆",
            provenance = "梆梆 libbangcle_risk.so (SCREEN_SHARING)",
            method = "检测 WifiDisplay (wfd) 投屏属性、scrcpy-server / minicap 远控投屏残留及虚拟显示状态。",
            warnOnly = true,
            nativeIndex = 70,
        ),
        Spec(
            id = "xx.user_mitm_ca_certificates",
            cName = "check_user_mitm_ca_certificates",
            jniName = "nativeCheckUserMitmCaCertificates",
            group = "Network",
            title = "用户证书目录 (cacerts-added) 抓包根证书",
            vendors = "梆梆 / 娜迦",
            provenance = "娜迦 libnllvm.so (HttpCaptureConfig) / 梆梆 X509TrustManager",
            method = "扫描 /data/misc/user/0/cacerts-added 与 /data/misc/keychain/cacerts-added 是否安装了用户自定义 HTTPS 抓包 CA 证书。",
            nativeIndex = 71,
        ),
        Spec(
            id = "xx.active_call_fraud_state",
            cName = "check_active_call_fraud_state",
            jniName = "nativeCheckActiveCallFraudState",
            group = "Network",
            title = "防电诈实时通话中状态探测",
            vendors = "梆梆",
            provenance = "梆梆 libbangcle_risk.so (银行反电诈 checkCallStatus)",
            method = "检测音频路由/基带通话状态属性，判断当前设备是否正在语音通话中（金融 App 防远程诱导转账风控项）。",
            warnOnly = true,
            nativeIndex = 72,
        ),
        Spec(
            id = "xx.accessibility_uiautomator_hijack",
            cName = "check_accessibility_uiautomator_hijack",
            jniName = "nativeCheckAccessibilityUiautomatorHijack",
            group = "Debug",
            title = "UIAutomator / AutoJS 自动化群控劫持",
            vendors = "梆梆",
            provenance = "梆梆 libbangcle_risk.so (setHijack / HOST_FRAUD)",
            method = "在 Native 层检测 uiautomator、appium、autojs、hamibot、airtest 等自动化点击/群控框架进程与环境痕迹。",
            nativeIndex = 73,
        ),
    )

    private val jniSpecs: List<Spec> = listOf(
        Spec(
            id = "xx.jni_debugger_connected",
            cName = "jni_debug_is_debugger_connected",
            jniName = "nativeCheckJavaDebuggerConnected",
            group = "Debug",
            title = "JNI Debug.isDebuggerConnected 调试连接",
            vendors = "梆梆 / 爱加密 / 娜迦",
            provenance = "risk_jni_bridge.c J1 (梆梆 / 爱加密 / 娜迦)",
            method = "在 C 层通过 JNIEnv 反射调用 android.os.Debug.isDebuggerConnected() 与 waitingForDebugger()。",
            isJniCheck = true,
            jniRunner = { RiskDetector.nativeCheckJavaDebuggerConnected() },
        ),
        Spec(
            id = "xx.jni_stacktrace_hooks",
            cName = "jni_thread_stacktrace_hook_frames",
            jniName = "nativeCheckJavaStackTraceHooks",
            group = "Injection",
            title = "JNI 线程调用栈 Hook 框架栈帧扫描",
            vendors = "梆梆 / 爱加密",
            provenance = "risk_jni_bridge.c J2 (爱加密 libexec.so @ 0xfd608 / 梆梆)",
            method = "在 C 层通过 JNI 抓取 Thread.currentThread().getStackTrace()，逐帧匹配 Xposed/LSPosed/SandHook/Pine/Epic/Substrate 类名。",
            isJniCheck = true,
            jniRunner = { RiskDetector.nativeCheckJavaStackTraceHooks() },
        ),
        Spec(
            id = "xx.jni_pms_proxy_classloader",
            cName = "jni_pms_proxy_instrumentation_classloader",
            jniName = "nativeCheckJavaPmsProxyAndClassLoader",
            group = "Integrity",
            title = "JNI PMS 动态代理 / Instrumentation / ClassLoader",
            vendors = "梆梆 / 爱加密",
            provenance = "risk_jni_bridge.c J3 (爱加密 libexec.so @ 0x6a6b8, 0x7b668 / 梆梆)",
            method = "在 C 层通过 JNI 核验 ActivityThread.getPackageManager() 是否为 Proxy 动态代理、mInstrumentation 是否被替换、ClassLoader 是否含 InMemoryDexClassLoader/Xposed/VA，以及正式包是否被篡改开启 FLAG_DEBUGGABLE。",
            isJniCheck = true,
            jniRunner = { ctx -> RiskDetector.nativeCheckJavaPmsProxyAndClassLoader(ctx) },
        ),
        Spec(
            id = "xx.jni_settings_adb_dev",
            cName = "jni_settings_adb_and_dev_mode",
            jniName = "nativeCheckJavaSettingsAdbAndDevMode",
            group = "Debug",
            title = "JNI Settings.Global ADB 与开发者选项",
            vendors = "梆梆 / 娜迦",
            provenance = "risk_jni_bridge.c J4 (梆梆 libbangcle_risk.so / 娜迦 libxloader.so)",
            method = "在 C 层通过 JNI 调用 Settings.Global.getInt 读取 adb_enabled 与 development_settings_enabled。",
            warnOnly = true,
            isJniCheck = true,
            jniRunner = { ctx -> RiskDetector.nativeCheckJavaSettingsAdbAndDevMode(ctx) },
        ),
        Spec(
            id = "xx.jni_vpn_http_proxy",
            cName = "jni_vpn_and_http_proxy",
            jniName = "nativeCheckJavaVpnAndHttpProxy",
            group = "Network",
            title = "JNI JVM 代理属性与 ConnectivityManager VPN",
            vendors = "梆梆 / 娜迦",
            provenance = "risk_jni_bridge.c J5 (娜迦 libnllvm.so / 梆梆 libbangcle_risk.so)",
            method = "在 C 层通过 JNI 读取 System.getProperty(\"http(s).proxyHost\") 并查询 ConnectivityManager 当前活跃网络的 TRANSPORT_VPN 能力位。",
            warnOnly = true,
            isJniCheck = true,
            jniRunner = { ctx -> RiskDetector.nativeCheckJavaVpnAndHttpProxy(ctx) },
        ),
        Spec(
            id = "xx.jni_accessibility_mock_loc",
            cName = "jni_accessibility_and_mock_location",
            jniName = "nativeCheckJavaAccessibilityAndMockLocation",
            group = "Debug",
            title = "JNI 无障碍自动化服务与 mock_location",
            vendors = "梆梆",
            provenance = "risk_jni_bridge.c J6 (梆梆 libbangcle_risk.so)",
            method = "在 C 层通过 JNI 读取 Settings.Secure 的 mock_location 与 enabled_accessibility_services，匹配 AutoJS/UIAutomator/Appium/Airtest/Hamibot 等自动化框架。",
            isJniCheck = true,
            jniRunner = { ctx -> RiskDetector.nativeCheckJavaAccessibilityAndMockLocation(ctx) },
        ),
        Spec(
            id = "xx.jni_sensor_list_anomaly",
            cName = "jni_sensor_list_missing_or_virtual",
            jniName = "nativeCheckJavaSensorListAnomaly",
            group = "Emulator",
            title = "JNI SensorManager 传感器列表与虚拟厂商校验",
            vendors = "SensorManager",
            provenance = "risk_jni_bridge.c J7 (Android 框架层与 NDK 双通道交叉校验)",
            method = "在 C 层通过 JNI 调用 SensorManager.getSensorList(TYPE_ALL)，检查传感器数量是否 <=4、核心传感器是否缺失及厂商是否为 Goldfish/AOSP/BlueStacks/Nox。",
            isJniCheck = true,
            jniRunner = { ctx -> RiskDetector.nativeCheckJavaSensorListAnomaly(ctx) },
        ),
    )

    val allSpecs: List<Spec> = nativeSpecs + jniSpecs
    val TOTAL_COUNT: Int = allSpecs.size // 74 + 7 = 81

    private val methodById: Map<String, String> = allSpecs.associate { it.id to it.method }

    fun methodOf(id: String): String? = methodById[id]

    /**
     * 预采样轻量观测上下文（一次采样复用于 81 项详情证据展示，避免重复拉进程/建 EGL 上下文）。
     */
    private class TelemetryCache(ctx: Context) {
        val props: Map<String, String> = runCatching {
            val m = HashMap<String, String>(256)
            val p = ProcessBuilder("getprop").redirectErrorStream(true).start()
            p.inputStream.bufferedReader().forEachLine { line ->
                val t = line.trim()
                if (t.startsWith("[") && t.contains("]: [")) {
                    m[t.substringAfter('[').substringBefore(']')] =
                        t.substringAfter("]: [").removeSuffix("]")
                }
            }
            p.waitFor()
            m
        }.getOrDefault(emptyMap())

        val eglSummary: String = runCatching { sampleEglStrings() }.getOrDefault("egl=unavailable")

        val sensorSummary: String = runCatching {
            val sm = ctx.getSystemService(Context.SENSOR_SERVICE) as? SensorManager
            val list = sm?.getSensorList(Sensor.TYPE_ALL).orEmpty()
            val vendors = list.mapNotNull { it.vendor?.takeIf { v -> v.isNotBlank() } }.distinct().take(4)
            "sensors=${list.size} vendors=${vendors.ifEmpty { listOf("none") }}"
        }.getOrDefault("sensors=unavailable")

        val cgroupSummary: String = runCatching {
            val cg = File("/proc/self/cgroup").takeIf { it.canRead() }
                ?.readLines()?.take(3)?.joinToString("; ") ?: "unreadable"
            val rootMnt = File("/proc/self/mounts").takeIf { it.canRead() }
                ?.useLines { seq -> seq.firstOrNull { it.split(' ').getOrNull(1) == "/" } } ?: "-"
            "cgroup=[$cg] root_mount=[$rootMnt]"
        }.getOrDefault("cgroup=unavailable")

        val classLoaderName: String = runCatching { ctx.classLoader.javaClass.name }.getOrDefault("-")
        val accessibility: String = runCatching {
            Settings.Secure.getString(ctx.contentResolver, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES)
                ?.ifBlank { "(empty)" } ?: "(empty)"
        }.getOrDefault("(unavailable)")

        fun prop(key: String): String = props[key]?.ifBlank { "(empty)" } ?: "(empty)"

        private fun sampleEglStrings(): String {
            val dpy = EGL14.eglGetDisplay(EGL14.EGL_DEFAULT_DISPLAY)
            if (dpy == EGL14.EGL_NO_DISPLAY) return "EGL_NO_DISPLAY"
            val ver = IntArray(2)
            if (!EGL14.eglInitialize(dpy, ver, 0, ver, 1)) return "eglInitialize=false"
            val eglVendor = EGL14.eglQueryString(dpy, EGL14.EGL_VENDOR) ?: "?"
            val cfgAttr = intArrayOf(
                EGL14.EGL_SURFACE_TYPE, EGL14.EGL_PBUFFER_BIT,
                EGL14.EGL_RENDERABLE_TYPE, EGL14.EGL_OPENGL_ES2_BIT,
                EGL14.EGL_NONE,
            )
            val configs = arrayOfNulls<EGLConfig>(1)
            val numCfg = IntArray(1)
            var glVendor = "?"
            var glRenderer = "?"
            if (EGL14.eglChooseConfig(dpy, cfgAttr, 0, configs, 0, 1, numCfg, 0) && numCfg[0] > 0) {
                val surf = EGL14.eglCreatePbufferSurface(
                    dpy, configs[0],
                    intArrayOf(EGL14.EGL_WIDTH, 1, EGL14.EGL_HEIGHT, 1, EGL14.EGL_NONE), 0,
                )
                val ctx = EGL14.eglCreateContext(
                    dpy, configs[0], EGL14.EGL_NO_CONTEXT,
                    intArrayOf(EGL14.EGL_CONTEXT_CLIENT_VERSION, 2, EGL14.EGL_NONE), 0,
                )
                if (surf != EGL14.EGL_NO_SURFACE && ctx != EGL14.EGL_NO_CONTEXT &&
                    EGL14.eglMakeCurrent(dpy, surf, surf, ctx)
                ) {
                    glVendor = GLES20.glGetString(GLES20.GL_VENDOR) ?: "?"
                    glRenderer = GLES20.glGetString(GLES20.GL_RENDERER) ?: "?"
                    EGL14.eglMakeCurrent(
                        dpy, EGL14.EGL_NO_SURFACE, EGL14.EGL_NO_SURFACE, EGL14.EGL_NO_CONTEXT,
                    )
                }
                if (surf != EGL14.EGL_NO_SURFACE) EGL14.eglDestroySurface(dpy, surf)
                if (ctx != EGL14.EGL_NO_CONTEXT) EGL14.eglDestroyContext(dpy, ctx)
            }
            return "EGL_VENDOR=$eglVendor GL_VENDOR=$glVendor GL_RENDERER=$glRenderer"
        }
    }

    private fun rcLabel(rc: Int): String = when (rc) {
        RiskDetector.RISK_DETECTED -> "1 (RISK_DETECTED)"
        RiskDetector.RISK_CLEAN -> "0 (RISK_CLEAN)"
        else -> "$rc (RISK_ERROR)"
    }

    private fun mapStatus(rc: Int, warnOnly: Boolean): Status = when (rc) {
        RiskDetector.RISK_DETECTED -> if (warnOnly) Status.WARN else Status.FAIL
        RiskDetector.RISK_CLEAN -> Status.PASS
        else -> Status.NA
    }

    private fun snapshotFor(spec: Spec, t: TelemetryCache): String = when (spec.id) {
        "xx.ro_debuggable_and_test_keys" ->
            "ro.debuggable=${t.prop("ro.debuggable")} ro.secure=${t.prop("ro.secure")} tags=${Build.TAGS}"
        "xx.bootloader_verified_boot_state" ->
            "flash.locked=${t.prop("ro.boot.flash.locked")} vbmeta=${t.prop("ro.boot.vbmeta.device_state")} verifiedboot=${t.prop("ro.boot.verifiedbootstate")}"
        "xx.oem_unlock_allowed" ->
            "sys.oem_unlock_allowed=${t.prop("sys.oem_unlock_allowed")} ro.oem_unlock_allowed=${t.prop("ro.oem_unlock_allowed")}"
        "xx.usb_debugging_enabled" ->
            "sys.usb.state=${t.prop("sys.usb.state")} init.svc.adbd=${t.prop("init.svc.adbd")}"
        "xx.tcp_adb_port" ->
            "service.adb.tcp.port=${t.prop("service.adb.tcp.port")} persist.adb.tcp.port=${t.prop("persist.adb.tcp.port")}"
        "xx.dalvik_vm_lib_tamper" ->
            "persist.sys.dalvik.vm.lib.2=${t.prop("persist.sys.dalvik.vm.lib.2")}"
        "xx.qemu_system_properties" ->
            "ro.kernel.qemu=${t.prop("ro.kernel.qemu")} ro.boot.qemu=${t.prop("ro.boot.qemu")} hardware=${Build.HARDWARE}"
        "xx.emulator_build_fingerprint" ->
            "fingerprint=${Build.FINGERPRINT} model=${Build.MODEL} hardware=${Build.HARDWARE}"
        "xx.uname_kernel_arch_and_release" ->
            "os.arch=${System.getProperty("os.arch")} os.version=${System.getProperty("os.version")}"
        "xx.cloud_phone_rockchip_board" ->
            "ro.rksdk.version=${t.prop("ro.rksdk.version")} board=${Build.BOARD}"
        "xx.egl_gl_renderer_virtual_gpu" ->
            "${t.eglSummary} ro.hardware.egl=${t.prop("ro.hardware.egl")}"
        "xx.baseband_ril_missing_or_virtual" ->
            "baseband=${t.prop("gsm.version.baseband")} ril=${t.prop("gsm.version.ril-impl")} noril=${t.prop("ro.boot.noril")}"
        "xx.hardware_sensors_missing_or_virtual", "xx.jni_sensor_list_missing_or_virtual", "xx.jni_sensor_list_anomaly" ->
            t.sensorSummary
        "xx.self_cgroup_and_overlay_mounts", "xx.container_init_proc1" ->
            t.cgroupSummary
        "xx.multi_user_dual_open" ->
            "uid=${android.os.Process.myUid()} userId=${android.os.Process.myUid() / 100000}"
        "xx.jni_pms_proxy_classloader" ->
            "classLoader=${t.classLoaderName} selfDebugBuild=${BuildConfig.DEBUG}"
        "xx.jni_accessibility_mock_loc", "xx.accessibility_uiautomator_hijack" ->
            "accessibility=${t.accessibility}"
        "xx.jni_vpn_http_proxy", "xx.http_wifi_proxy" ->
            "http.proxyHost=${System.getProperty("http.proxyHost") ?: "(empty)"}"
        else -> ""
    }

    /**
     * 逐项执行全部 81 个检测点（74 Native C + 7 JNI），每项开始前与完成后触发回调以驱动实时进度条。
     */
    suspend fun runAll(
        ctx: Context,
        onBeforeItem: suspend (index: Int, spec: Spec) -> Unit,
        onAfterItem: suspend (index: Int, item: ScanItem) -> Unit,
    ): List<ScanItem> {
        val telemetry = TelemetryCache(ctx)
        val out = ArrayList<ScanItem>(allSpecs.size)
        for ((idx, spec) in allSpecs.withIndex()) {
            onBeforeItem(idx, spec)
            val t0 = System.nanoTime()
            val rc = runCatching {
                if (spec.isJniCheck) {
                    spec.jniRunner?.invoke(ctx) ?: RiskDetector.RISK_ERROR
                } else {
                    RiskDetector.nativeRunCheckById(spec.nativeIndex)
                }
            }.getOrElse { RiskDetector.RISK_ERROR }
            val costUs = (System.nanoTime() - t0) / 1_000L
            val status = mapStatus(rc, spec.warnOnly)
            val snap = snapshotFor(spec, telemetry)
            val head = buildString {
                append("rc=").append(rcLabel(rc))
                if (snap.isNotBlank()) append(" | ").append(snap)
            }
            val detail = buildString {
                appendLine(head)
                appendLine("C/JNI 入口: ${spec.cName}() / RiskDetector.${spec.jniName}()")
                appendLine("厂商样本溯源: ${spec.provenance}")
                append("单点耗时: ${costUs}us")
            }
            val item = ScanItem(
                id = spec.id,
                group = spec.group,
                title = spec.title,
                status = status,
                detail = detail,
                source = if (spec.isJniCheck) "risk-jni" else "risk-c",
                vendors = spec.vendors,
            )
            out += item
            onAfterItem(idx, item)
        }
        return out
    }
}
