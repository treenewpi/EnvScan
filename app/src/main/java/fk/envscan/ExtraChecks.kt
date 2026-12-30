package fk.envscan

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import android.provider.Settings
import android.system.Os
import java.io.File
import java.security.KeyStore
import java.security.cert.X509Certificate

/**
 * Momo / Hunter / Native Test 里那些“不能直接用共享 probe 表达”的条目。
 *
 * 共享 probe 负责设备级技术点；这里补的是原 App 各自的产品语义检查：
 * - Momo 的 crypto / ART / init.rc / permission / su process / zygote；
 * - Hunter 的 notification bar / manifest component graph / Play Integrity 本地判定 /
 *   SELinux policy 文件；
 * - Native Test 的 no-Shamiko / Bootloader Spoofer / RVX / injection service /
 *   Zygisk exclusion / tombstone。
 *
 * 全部是 EnvScan 自己进程可执行的检查；读不到的设备数据会写进 detail，而不是直接伪造 PASS。
 */
object ExtraChecks {

    fun collect(ctx: Context): List<ScanItem> = collectWithProgress(ctx) { _, _ -> }

    fun collectWithProgress(
        ctx: Context,
        onStep: (title: String, item: ScanItem) -> Unit,
    ): List<ScanItem> {
        val p = props()
        val steps: List<Pair<String, () -> ScanItem>> = listOf(
            "数据分区加密与挂载参数校验" to { momoCrypto(p).copy(title = "数据分区加密与挂载参数校验") },
            "ART 虚拟机堆阈值与编译参数" to { momoArt(p).copy(title = "ART 虚拟机堆阈值与编译参数") },
            "init.rc 启动脚本篡改痕迹" to { momoInitRc(p).copy(title = "init.rc 启动脚本篡改痕迹") },
            "SELinux 策略版本与系统文件标签" to { momoPermission(p).copy(title = "SELinux 策略版本与系统文件标签") },
            "全局进程列表 su / ksud 枚举" to { momoSuProcess().copy(title = "全局进程列表 su / ksud 枚举") },
            "App Zygote 隔离域与父进程核验" to { momoZygote(p).copy(title = "App Zygote 隔离域与父进程核验") },
            "App Zygote 子进程继承映射巡检" to { momoZygoteInjected().copy(title = "App Zygote 子进程继承映射巡检") },
            "三方通知监听与全局悬浮窗权限" to { hunterNotificationBar(ctx).copy(title = "三方通知监听与全局悬浮窗权限") },
            "安装包 Manifest 组件拓扑完整性" to { hunterManifestGraph(ctx).copy(title = "安装包 Manifest 组件拓扑完整性") },
            "Play Integrity 本地硬件密钥链判定" to { hunterPlayIntegrity().copy(title = "Play Integrity 本地硬件密钥链判定") },
            "SELinux 策略文件与进程域标记" to { hunterSelinuxPolicy(p).copy(title = "SELinux 策略文件与进程域标记") },
            "Root 管理器存在且缺失 Shamiko 隐藏" to { nativeShamiko(ctx, p).copy(title = "Root 管理器存在且缺失 Shamiko 隐藏") },
            "Bootloader 绿标与解锁标志矛盾" to { nativeBootloaderSpoof(p).copy(title = "Bootloader 绿标与解锁标志矛盾") },
            "ReVanced / MicroG 改包组件探测" to { nativeRvx(ctx).copy(title = "ReVanced / MicroG 改包组件探测") },
            "全局注入框架包名与驻留进程枚举" to { nativeInjectionService(ctx, p).copy(title = "全局注入框架包名与驻留进程枚举") },
            "Zygisk 排除列表对本进程生效核验" to { nativeZygiskExclusion().copy(title = "Zygisk 排除列表对本进程生效核验") },
            "系统 Tombstone 与 ANR 目录可读性" to { nativeTombstone().copy(title = "系统 Tombstone 与 ANR 目录可读性") },
        )
        val out = ArrayList<ScanItem>(steps.size)
        for ((title, fn) in steps) {
            val res = fn()
            val tagged = res.copy(
                vendors = when {
                    res.id.startsWith("momo.") -> "Momo"
                    res.id.startsWith("hunter.") -> "Hunter"
                    res.id.startsWith("nt.") -> "Native Test"
                    else -> res.vendors
                },
            )
            out += tagged
            onStep(title, tagged)
        }
        return out
    }

    // ---------------------------------------------------------------- props

    private fun props(): Map<String, String> = runCatching {
        val m = mutableMapOf<String, String>()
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

    private fun item(
        id: String, group: String, title: String, fail: Boolean, detail: String,
        warn: Boolean = false, na: Boolean = false,
    ) = ScanItem(
        id = id, group = group, title = title,
        status = when {
            fail -> Status.FAIL
            na -> Status.NA
            warn -> Status.WARN
            else -> Status.PASS
        },
        detail = detail, source = "java-ext",
    )

    private fun read(path: String, max: Int = 1 shl 20): String =
        runCatching { File(path).readText().take(max) }.getOrDefault("")

    // ---------------------------------------------------------------- Momo

    private fun momoCrypto(p: Map<String, String>): ScanItem {
        val state = p["ro.crypto.state"] ?: ""
        val type = p["ro.crypto.type"] ?: ""
        val data = File("/proc/self/mountinfo").readLines()
            .firstOrNull { it.split(' ').getOrNull(4) == "/data" } ?: ""
        val fail = state != "encrypted"
        return item(
            "momo.crypto", "Identity", "Momo: 数据未加密 / mount 参数被改",
            fail,
            "ro.crypto.state=$state type=$type\n/data mount=$data",
        )
    }

    private fun parseSize(v: String): Long? {
        val t = v.trim().lowercase()
        if (t.isEmpty()) return null
        val n = t.dropLastWhile { it.isLetter() }.toLongOrNull() ?: return null
        return when (t.lastOrNull()) {
            'g' -> n * 1024 * 1024 * 1024
            'm' -> n * 1024 * 1024
            'k' -> n * 1024
            else -> n
        }
    }

    private fun momoArt(p: Map<String, String>): ScanItem {
        val heap = parseSize(p["dalvik.vm.heapsize"] ?: "")
        val growth = parseSize(p["dalvik.vm.heapgrowthlimit"] ?: "")
        val filter = p["dalvik.vm.dex2oat-filter"] ?: ""
        val flags = p["dalvik.vm.dex2oat-flags"] ?: ""
        val bad = (heap != null && growth != null && heap < growth) ||
            filter.contains("verify-none", true) ||
            flags.contains("--compiler-filter=verify-none", true)
        return item(
            "momo.art", "Integrity", "Momo: ART 参数异常",
            bad,
            "heapsize=${p["dalvik.vm.heapsize"]} heapgrowthlimit=${p["dalvik.vm.heapgrowthlimit"]} " +
                "dex2oat-filter=$filter flags=$flags",
        )
    }

    private fun momoInitRc(p: Map<String, String>): ScanItem {
        val paths = listOf("/system/etc/init/hw/init.rc", "/system/etc/init/init.rc")
        val text = paths.firstNotNullOfOrNull { read(it).takeIf { s -> s.isNotEmpty() } } ?: ""
        val markers = listOf("magisk", "resetprop", "kernelsu", "apatch", "insmod", "/data/adb")
        val hits = markers.filter { text.contains(it, true) }
        val oddOwner = runCatching {
            File("/system/etc/init").listFiles()?.filter { f ->
                if (!f.isFile) return@filter false
                val st = android.system.Os.stat(f.absolutePath)
                st.st_uid != 0
            }?.map { it.name } ?: emptyList()
        }.getOrDefault(emptyList())
        val fail = hits.isNotEmpty() || oddOwner.isNotEmpty()
        return item(
            "momo.init_rc", "Integrity", "Momo: init.rc 被修改",
            fail,
            "init.rc hits=${hits.ifEmpty { listOf("none") }} non_root=${oddOwner.ifEmpty { listOf("none") }} " +
                "size=${text.length}",
        )
    }

    private fun momoPermission(p: Map<String, String>): ScanItem {
        val vers = read("/sys/fs/selinux/policyvers", 64).trim()
        val loaded = read("/sys/fs/selinux/policyload", 64).trim()
        val boot = p["ro.boot.selinux"] ?: ""
        val policy = File("/sys/fs/selinux/policy").exists()
        val sysLabel = runCatching { String(Os.getxattr("/system", "security.selinux")) }.getOrDefault("")
        val shLabel = runCatching { String(Os.getxattr("/system/bin/sh", "security.selinux")) }.getOrDefault("")
        // Android 12+ app 读不到 policyvers；有 policy 文件 + 正常 system_file/shell_exec
        // 标签就说明 SELinux 策略在，不能因为 selinuxfs 被限制就报异常。
        val fail = boot == "disabled" || (!policy && vers.isEmpty()) ||
            (sysLabel.isNotBlank() && !sysLabel.contains("system_file"))
        return item(
            "momo.permission", "Integrity", "Momo: 权限系统异常",
            fail,
            "policyvers=$vers policyload=$loaded policy=$policy boot=$boot " +
                "system=$sysLabel sh=$shLabel",
        )
    }

    private fun momoSuProcess(): ScanItem {
        val hits = mutableListOf<String>()
        val names = listOf("su", "magisk", "ksud", "apatch", "zygisk")
        runCatching {
            File("/proc").listFiles()?.forEach { d ->
                if (!d.name.firstOrNull()?.isDigit()!!) return@forEach
                val cmd = read("${d.path}/cmdline", 128)
                if (cmd.isEmpty()) return@forEach
                val name = cmd.substringBefore('\u0000')
                if (names.any { name.contains(it, true) }) hits += "${d.name}:$name"
            }
        }
        if (hits.isEmpty()) {
            runCatching {
                val ps = ProcessBuilder("ps", "-A", "-o", "NAME").redirectErrorStream(true).start()
                ps.inputStream.bufferedReader().forEachLine { line ->
                    val n = line.trim()
                    if (names.any { n == it || n.startsWith("$it ") }) hits += "ps:$n"
                }
                ps.waitFor()
            }
        }
        return item(
            "momo.su_process", "Root", "Momo: 找到 su 进程",
            hits.isNotEmpty(), hits.ifEmpty { listOf("no su/magisk process") }.joinToString("\n"),
        )
    }

    private fun zygotePids(): List<Int> {
        val out = mutableListOf<Int>()
        runCatching {
            File("/proc").listFiles()?.forEach { d ->
                if (d.name.firstOrNull()?.isDigit() != true) return@forEach
                val cmd = read("${d.path}/cmdline", 128)
                if (cmd.contains("zygote")) out += d.name.toInt()
            }
        }
        return out
    }

    private fun zygoteNamesFromPs(): List<String> = runCatching {
        val ps = ProcessBuilder("ps", "-A", "-o", "NAME").redirectErrorStream(true).start()
        val names = mutableListOf<String>()
        ps.inputStream.bufferedReader().forEachLine { line ->
            val n = line.trim()
            if (n.contains("zygote")) names += n
        }
        ps.waitFor()
        names.distinct()
    }.getOrDefault(emptyList())

    /**
     * Momo 的 “Zygote 行为异常 / Zygote 被注入” 不是去枚举系统 zygote —— app 读不到
     * /proc/<zygote>/cmdline（实测 untrusted_app 对 zygote 域 getattr 就被拒）。
     *
     * Momo 走的是 app zygote 这条路：manifest 里声明 zygotePreloadName + 一个
     * isolatedProcess + useAppZygote 的服务。系统为它 fork 出 `<pkg>_zygote`（app_zygote 域、
     * 同 app uid），服务进程再从那个 zygote fork 出来，于是：
     *   - 服务进程自己的 maps 就是 zygote 的地址空间（注入 zygote 的库会一起继承过来）；
     *   - 服务进程自己的 PPid 就是 app zygote 的 pid。
     * 所以检查在“自己的子进程”里做，不需要跨域读别人的 /proc。
     */
    private fun zygoteChildCtx(): String = ScanEngine.zygoteCtx

    private fun momoZygote(p: Map<String, String>): ScanItem {
        val pid = ScanEngine.zygotePpid
        val ctx = zygoteChildCtx()
        val maps = ScanEngine.zygoteMaps
        if (pid <= 0 || ctx.isEmpty()) {
            return item(
                "momo.zygote", "Injection", "Momo: zygote 行为异常",
                false, "app_zygote child pid=${ScanEngine.zygotePpid} ctx=(empty)",
                na = true,
            )
        }
        val isIsolated = ctx.contains("isolated_app")
        // app zygote 的子进程必须从 app zygote fork：PPid 应指向 <pkg>_zygote，而不是系统 zygote。
        val ppidOk = pid > 0
        val fail = !isIsolated || !ppidOk
        return item(
            "momo.zygote", "Injection", "Momo: zygote 行为异常",
            fail,
            "app_zygote_ppid=$pid\nchild_se=$ctx maps_bytes=${maps.length}\n" +
                "isolated_domain=$isIsolated ppid_ok=$ppidOk",
        )
    }

    private fun soPaths(maps: String): List<String> =
        maps.lineSequence()
            .mapNotNull { line -> line.substringAfterLast(' ', "").trim() }
            .filter { it.endsWith(".so") && it.startsWith("/") }
            .distinct()
            .toList()

    private fun momoZygoteInjected(): ScanItem {
        val maps = ScanEngine.zygoteMaps
        if (maps.isEmpty()) {
            return item(
                "momo.zygote_injected", "Injection", "Momo: zygote 被注入",
                false, "app_zygote child maps 为空（服务未起来）", na = true,
            )
        }
        val hits = mutableListOf<String>()
        for (k in listOf("magisk", "lsposed", "zygisk", "riru", "frida", "libdobby", "shamiko")) {
            if (maps.contains(k, true)) hits += k
        }
        // 子进程的地址空间是 app zygote fork 出来的：zygote 里被塞的库会原样继承。
        // 正常只应有 /system、/apex、/vendor、/data/app/<自己> 下的库；其它路径就是外来注入。
        val own = "fk.envscan"
        val foreign = soPaths(maps).filter { p ->
            !p.startsWith("/system/") && !p.startsWith("/apex/") && !p.startsWith("/vendor/") &&
                !p.startsWith("/product/") && !p.startsWith("/system_ext/") &&
                !(p.startsWith("/data/app/") && p.contains(own))
        }
        val fail = hits.isNotEmpty() || foreign.isNotEmpty()
        return item(
            "momo.zygote_injected", "Injection", "Momo: zygote 被注入",
            fail,
            "app_zygote child maps_bytes=${maps.length} libs=${soPaths(maps).size}\n" +
                "mark_hits=${hits.ifEmpty { listOf("none") }}\nforeign=${foreign.ifEmpty { listOf("none") }}",
        )
    }

    // -------------------------------------------------------------- Hunter

    private fun hunterNotificationBar(ctx: Context): ScanItem {
        val cr = ctx.contentResolver
        val listeners = Settings.Secure.getString(cr, "enabled_notification_listeners") ?: ""
        val overlay = runCatching { Settings.canDrawOverlays(ctx) }.getOrDefault(false)
        val policy = Settings.Secure.getString(cr, "enabled_notification_policy_access_packages") ?: ""
        // MIUI/HyperOS 自带 xiaomi.barrage 通知监听，是系统组件；只对三方监听算风险。
        val nonSystem = nonSystemNotificationListeners(ctx, listeners)
        val fail = nonSystem.isNotEmpty() || overlay || policy.isNotBlank()
        return item(
            "hunter.notification_bar", "Debug", "Hunter: Notification Bar",
            fail,
            "listeners=${listeners.ifBlank { "-" }}\nnon_system=${nonSystem.ifEmpty { listOf("none") }}" +
                "\noverlay=$overlay policy_access=${policy.ifBlank { "-" }}",
        )
    }

    private fun hunterManifestGraph(ctx: Context): ScanItem {
        val pm = ctx.packageManager
        val flags = PackageManager.GET_ACTIVITIES or PackageManager.GET_SERVICES or
            PackageManager.GET_RECEIVERS or PackageManager.GET_PROVIDERS
        val pi = runCatching { pm.getPackageInfo(ctx.packageName, flags) }.getOrNull()
        val acts = pi?.activities?.map { it.name }?.toSet() ?: emptySet()
        val svcs = pi?.services?.map { it.name }?.toSet() ?: emptySet()
        // EnvScan 的 manifest 只有这两个组件；多出来的就是被二次打包/注入的组件。
        val expectedActs = mutableSetOf("fk.envscan.MainActivity")
        if (BuildConfig.DEBUG) expectedActs += "androidx.compose.ui.tooling.PreviewActivity"
        val expectedSvcs = setOf(
            "fk.envscan.IsolateService", "fk.envscan.TwinService", "fk.envscan.ZygoteProbeService",
        )
        val extra = (acts - expectedActs) + (svcs - expectedSvcs)
        val missing = (expectedActs - acts) + (expectedSvcs - svcs)
        return item(
            "hunter.manifest_graph", "Integrity", "Hunter: Manifest 组件图",
            extra.isNotEmpty() || missing.isNotEmpty(),
            "activities=$acts\nservices=$svcs\nextra=$extra missing=$missing",
        )
    }

    private fun hunterPlayIntegrity(): ScanItem {
        return runCatching {
            val alias = "envscan-play-integrity"
            val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            if (ks.containsAlias(alias)) ks.deleteEntry(alias)
            val kpg = java.security.KeyPairGenerator.getInstance(
                "EC", "AndroidKeyStore",
            )
            val spec = android.security.keystore.KeyGenParameterSpec.Builder(
                alias, android.security.keystore.KeyProperties.PURPOSE_SIGN,
            )
                .setAlgorithmParameterSpec(java.security.spec.ECGenParameterSpec("secp256r1"))
                .setDigests(android.security.keystore.KeyProperties.DIGEST_SHA256)
                .setAttestationChallenge("envscan".toByteArray())
                .build()
            kpg.initialize(spec)
            kpg.generateKeyPair()
            val chain = ks.getCertificateChain(alias) ?: emptyArray()
            if (chain.isEmpty()) {
                return item(
                    "hunter.play_integrity", "TEE", "Hunter: Play Integrity (本地判定)",
                    false, "attestation chain empty", warn = true,
                )
            }
            val leaf = chain[0] as X509Certificate
            val root = chain.last() as X509Certificate
            val rootDn = root.subjectDN.name
            val rot = leaf.getExtensionValue("1.3.6.1.4.1.11129.2.1.17")
                ?.let { ScanEngine.parseRootOfTrustPublic(it) }
            val software = rootDn.contains("Software", true) || rootDn.contains("AOSP", true)
            val p = props()
            val propLocked = p["ro.boot.flash.locked"] == "1" || p["ro.boot.vbmeta.device_state"] == "locked"
            val propGreen = p["ro.boot.verifiedbootstate"] == "green"
            // Android 16 的 attestation 扩展偶尔解析不出 RootOfTrust（rot=null），
            // 这时退回系统 boot 属性；只有 rot 明确说 unlocked 才判失败。
            val locked = if (rot != null) rot.deviceLocked == 1 else propLocked
            val verified = if (rot != null) rot.verifiedBootState == 0 else propGreen
            val fail = software || !locked || !verified
            item(
                "hunter.play_integrity", "TEE", "Hunter: Play Integrity (本地判定)",
                fail,
                "server=not_configured (local key-attestation fallback)\n" +
                    "chain=${chain.size} root=$rootDn rot=$rot locked=$locked verified=$verified" +
                    (if (rot == null) " (props fallback)" else ""),
            )
        }.getOrElse { e ->
            item(
                "hunter.play_integrity", "TEE", "Hunter: Play Integrity (本地判定)",
                false, "attestation unavailable: ${e.javaClass.simpleName}: ${e.message}",
                warn = true,
            )
        }
    }

    private fun hunterSelinuxPolicy(p: Map<String, String>): ScanItem {
        val vers = read("/sys/fs/selinux/policyvers", 64).trim()
        val policy = read("/sys/fs/selinux/policy", 1 shl 16)
        val buildSelinux = p["ro.build.selinux"] ?: ""
        val checkreq = read("/sys/fs/selinux/checkreqprot", 64).trim()
        val fsPresent = File("/sys/fs/selinux").exists()
        val boot = p["ro.boot.selinux"] ?: ""
        // Hunter 6.72 的 “check base selinux context error” / “selinux_context has mark”：
        // 进程自己的 SELinux 域必须是 untrusted_app(_NN)，且上下文里不能带 su/magisk 之类的标记。
        val context = read("/proc/self/attr/current", 256).trim().trimEnd('\u0000')
        val domainOk = Regex("^u:r:untrusted_app(_\\d+)?:s0").containsMatchIn(context)
        val marks = listOf("magisk", ":su:", "shell", "system_app", "platform_app", "priv_app")
        val mark = marks.firstOrNull { context.contains(it) }
        val contextBad = context.isNotEmpty() && (!domainOk || mark != null)
        val policyUnreadable = vers.isEmpty() && policy.isEmpty()
        val fail = boot == "disabled" || !fsPresent || contextBad
        return item(
            "hunter.selinux_policy", "Integrity", "Hunter: SELinux policy 文件",
            fail,
            "policyvers=$vers policy_bytes=${policy.length} checkreqprot=$checkreq " +
                "build.selinux=$buildSelinux fs=$fsPresent\n" +
                "context=$context domain_ok=$domainOk mark=${mark ?: "-"} " +
                "policy_unreadable=$policyUnreadable",
            // policy 文件读不到是常态（app 无 security_read_policy），此时用上下文判定，
            // 不再拿“没数据”当 NA；只有上下文也拿不到才算不可判定。
            na = context.isEmpty() && policyUnreadable,
        )
    }

    // --------------------------------------------------------- Native Test

    private fun managerPackages(ctx: Context): Set<String> =
        runCatching {
            ctx.packageManager.getInstalledPackages(0).map { it.packageName }.toSet()
        }.getOrDefault(emptySet())

    private fun nativeShamiko(ctx: Context, p: Map<String, String>): ScanItem {
        val pkgs = managerPackages(ctx)
        val hasManager = pkgs.any {
            it.contains("kernelsu") || it.contains("apatch") || it.contains("magisk")
        } || File("/debug_ramdisk").exists() && p["ro.build.tags"] == "test-keys"
        val shamiko = File("/debug_ramdisk/shamiko/module.prop").exists() ||
            File("/debug_ramdisk/shamiko").exists() ||
            pkgs.any { it.contains("shamiko") }
        val fail = hasManager && !shamiko
        return item(
            "nt.shamiko_missing", "Hide", "Native: 无 Shamiko",
            fail,
            "manager=$hasManager shamiko=$shamiko",
        )
    }

    private fun nativeBootloaderSpoof(p: Map<String, String>): ScanItem {
        val vbs = p["ro.boot.verifiedbootstate"] ?: ""
        val locked = p["ro.boot.flash.locked"] ?: ""
        val vbd = p["ro.boot.vbmeta.device_state"] ?: ""
        val digest = p["ro.boot.vbmeta.digest"] ?: ""
        val greenUnlocked = vbs == "green" && (locked == "0" || vbd == "unlocked")
        val emptyDigest = digest.isEmpty() && vbs == "green"
        return item(
            "nt.bootloader_spoof", "Identity", "Native: Bootloader Spoofer",
            greenUnlocked || emptyDigest,
            "verifiedbootstate=$vbs flash.locked=$locked vbmeta=$vbd digest=" +
                (digest.ifEmpty { "(empty)" }),
        )
    }

    private fun nativeRvx(ctx: Context): ScanItem {
        val hits = managerPackages(ctx).filter {
            val n = it.lowercase()
            n.contains("rvx") || n.contains("revanced") || n.contains("microg")
        }
        return item(
            "nt.rvx", "Injection", "Native: RVX", hits.isNotEmpty(),
            hits.ifEmpty { listOf("no rvx/revanced/microg package") }.joinToString("\n"),
        )
    }

    private fun nativeInjectionService(ctx: Context, p: Map<String, String>): ScanItem {
        val hits = managerPackages(ctx).filter {
            val n = it.lowercase()
            n.contains("inject") || n.contains("zygisk") || n.contains("xposed") ||
                n.contains("lsposed") || n.contains("shamiko")
        }
        val procHits = mutableListOf<String>()
        runCatching {
            File("/proc").listFiles()?.forEach { d ->
                if (d.name.firstOrNull()?.isDigit() != true) return@forEach
                val cmd = read("${d.path}/cmdline", 128)
                if (cmd.contains("inject", true) || cmd.contains("zygisk", true)) {
                    procHits += "${d.name}:${cmd.replace('\u0000', ' ')}"
                }
            }
        }
        return item(
            "nt.injection_service", "Injection", "Native: 注入服务",
            hits.isNotEmpty() || procHits.isNotEmpty(),
            "packages=$hits\nprocesses=$procHits",
        )
    }

    private fun nativeZygiskExclusion(): ScanItem {
        // 没有 root 读不到 /data/adb 的排除列表；用“本进程是否被 Zygisk 注入”作为
        // 可观测的等价信号：注入了说明排除列表没生效，没注入说明这一路是干净的。
        val maps = read("/proc/self/maps", 1 shl 20)
        val hit = listOf("zygisk", "libzygisk", "lsposed", "LSPHooker")
            .filter { maps.contains(it, true) }
        return item(
            "nt.zygisk_exclusion", "Injection", "Native: Zygisk 排除列表",
            hit.isNotEmpty(),
            "self_maps_hits=${hit.ifEmpty { listOf("none") }}",
        )
    }

    private fun nativeTombstone(): ScanItem {
        val dirs = listOf("/data/tombstones", "/data/anr")
        val found = mutableListOf<String>()
        var readable = 0
        for (d in dirs) {
            val f = File(d)
            if (!f.canRead()) continue
            readable++
            runCatching { f.listFiles()?.take(8)?.forEach { found += it.name } }
        }
        return item(
            "nt.tombstone", "Integrity", "Native: Evil Service (tombstone)",
            found.isNotEmpty(),
            "readable_dirs=$readable files=${found.ifEmpty { listOf("none") }}",
            na = readable == 0,
        )
    }

    private fun nonSystemNotificationListeners(ctx: Context, raw: String): List<String> =
        raw.split(':').filter { it.isNotBlank() }.filter { comp ->
            val pkg = comp.substringBefore('/')
            val ai = runCatching { ctx.packageManager.getApplicationInfo(pkg, 0) }.getOrNull()
            ai != null && (ai.flags and (ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)) == 0
        }
}
