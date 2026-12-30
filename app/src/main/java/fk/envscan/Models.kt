package fk.envscan

enum class Status { PASS, FAIL, WARN, NA }

const val DEFAULT_TOTAL_CHECKS = 192

data class ScanItem(
    val id: String,
    val group: String,
    val title: String,
    val status: Status,
    val detail: String,
    val source: String = "",
    val vendors: String = "",
)

data class ScanProgress(
    val phaseIndex: Int,
    val phaseTotal: Int,
    val phaseTitle: String,
    val completed: Int,
    val total: Int,
    val currentTitle: String,
    val currentId: String = "",
    val failCount: Int = 0,
    val warnCount: Int = 0,
    val passCount: Int = 0,
    val naCount: Int = 0,
    val elapsedMs: Long = 0L,
    val visualOverrideFraction: Float? = null,
) {
    val fraction: Float
        get() = (visualOverrideFraction
            ?: if (total <= 0) 0f else completed.toFloat() / total.toFloat()).coerceIn(0f, 1f)

    val percent: Int
        get() = (fraction * 100f).toInt().coerceIn(0, 100)
}

data class ScanReport(
    val items: List<ScanItem>,
    val isolateJson: String? = null,
    val durationMs: Long = 0L,
) {
    val fail: Int get() = items.count { it.status == Status.FAIL }
    val warn: Int get() = items.count { it.status == Status.WARN }
    val pass: Int get() = items.count { it.status == Status.PASS }
    val na: Int get() = items.count { it.status == Status.NA }

    val verdict: String
        get() = when {
            items.any { (it.id.startsWith("integ.libc") || it.id == "elf_stat_size") && it.status == Status.FAIL } ||
                items.any {
                    (it.id.contains("maps") || it.id.contains("inline_hook") || it.id.contains("crc")) &&
                        it.status == Status.FAIL &&
                        (it.detail.contains("hook", true) || it.id.startsWith("xx."))
                } ->
                "当前程序可能已被 Hook / 修改"
            fail > 0 -> "环境异常"
            else -> "环境正常"
        }
}
