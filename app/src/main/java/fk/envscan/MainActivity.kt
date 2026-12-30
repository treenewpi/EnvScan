package fk.envscan

import android.content.Context
import android.os.Bundle
import android.util.Log
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.viewModels
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.HelpOutline
import androidx.compose.material.icons.rounded.BrightnessAuto
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.ChevronRight
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.DarkMode
import androidx.compose.material.icons.rounded.Download
import androidx.compose.material.icons.rounded.ExpandLess
import androidx.compose.material.icons.rounded.ExpandMore
import androidx.compose.material.icons.rounded.Language
import androidx.compose.material.icons.rounded.LightMode
import androidx.compose.material.icons.rounded.PriorityHigh
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.core.view.WindowCompat
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private const val PREFS_NAME = "envscan_prefs"
private const val KEY_LANG_MODE = "lang_mode"
private const val KEY_THEME_MODE = "theme_mode"

class ScanViewModel : ViewModel() {
    private val _report = MutableStateFlow<ScanReport?>(null)
    val report: StateFlow<ScanReport?> = _report
    private val _busy = MutableStateFlow(false)
    val busy: StateFlow<Boolean> = _busy
    private val _progress = MutableStateFlow<ScanProgress?>(null)
    val progress: StateFlow<ScanProgress?> = _progress
    private val _error = MutableStateFlow<String?>(null)
    val error: StateFlow<String?> = _error

    fun run(activity: ComponentActivity, autorun: Boolean = false) {
        if (_busy.value) return
        viewModelScope.launch {
            _busy.value = true
            _error.value = null
            _progress.value = ScanProgress(
                phaseIndex = 1,
                phaseTotal = 4,
                phaseTitle = "隔离进程与 App Zygote 对拍",
                completed = 0,
                total = DEFAULT_TOTAL_CHECKS,
                currentTitle = "正在初始化单模块 C 探针引擎…",
                visualOverrideFraction = 0.02f,
            )
            Log.i("EnvScan", "scan start (autorun=$autorun)")
            try {
                val report = withContext(Dispatchers.IO) {
                    ScanEngine.runFullScan(
                        ctx = activity.applicationContext,
                        smoothPacing = !autorun,
                        onProgress = { p -> _progress.value = p },
                    )
                }
                val path = ScanEngine.writeReport(activity, report)
                Log.i(
                    "EnvScan",
                    "scan done items=${report.items.size} fail=${report.fail} warn=${report.warn} ms=${report.durationMs} report=$path",
                )
                _report.value = report
            } catch (t: Throwable) {
                Log.e("EnvScan", "scan failed", t)
                _error.value = "${t.javaClass.simpleName}: ${t.message}"
                runCatching {
                    val f = java.io.File(activity.getExternalFilesDir(null) ?: activity.filesDir, "envscan-error.txt")
                    f.writeText(t.stackTraceToString())
                }
            } finally {
                _busy.value = false
            }
        }
    }
}

class MainActivity : ComponentActivity() {
    private val vm by viewModels<ScanViewModel>()
    private var langModeState by mutableStateOf(LangMode.SYSTEM)
    private var themeModeState by mutableStateOf(ThemeMode.SYSTEM)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val prefs = getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        // Both language and theme default strictly to SYSTEM (跟随系统)
        langModeState = LangMode.fromPref(prefs.getString(KEY_LANG_MODE, LangMode.SYSTEM.name))
        themeModeState = ThemeMode.fromPref(prefs.getString(KEY_THEME_MODE, ThemeMode.SYSTEM.name))
        applyIntentOverrides(intent)

        if (intent?.getBooleanExtra("autorun", false) == true) {
            window.decorView.postDelayed({ vm.run(this, autorun = true) }, 350)
        }

        setContent {
            val sysDark = isSystemInDarkTheme()
            val isDark = when (themeModeState) {
                ThemeMode.SYSTEM -> sysDark
                ThemeMode.DARK -> true
                ThemeMode.LIGHT -> false
            }
            val palette = if (isDark) DarkEnvPalette else LightEnvPalette
            val appLang = EnvI18n.resolveLang(langModeState, LocalConfiguration.current)
            val s = EnvI18n.strings(appLang)
            val view = LocalView.current

            SideEffect {
                val bgArgb = palette.bg.toArgb()
                @Suppress("DEPRECATION")
                window.statusBarColor = bgArgb
                @Suppress("DEPRECATION")
                window.navigationBarColor = bgArgb
                val controller = WindowCompat.getInsetsController(window, view)
                controller.isAppearanceLightStatusBars = !isDark
                controller.isAppearanceLightNavigationBars = !isDark
            }

            CompositionLocalProvider(
                LocalEnvPalette provides palette,
                LocalAppLang provides appLang,
            ) {
                MaterialTheme(colorScheme = palette.toMaterialColorScheme()) {
                    val report by vm.report.collectAsState()
                    val busy by vm.busy.collectAsState()
                    val progress by vm.progress.collectAsState()
                    val error by vm.error.collectAsState()
                    EnvScanScreen(
                        report = report,
                        busy = busy,
                        progress = progress,
                        error = error,
                        langMode = langModeState,
                        themeMode = themeModeState,
                        onSelectLangMode = { mode ->
                            langModeState = mode
                            prefs.edit().putString(KEY_LANG_MODE, mode.name).apply()
                        },
                        onSelectThemeMode = { mode ->
                            themeModeState = mode
                            prefs.edit().putString(KEY_THEME_MODE, mode.name).apply()
                        },
                        onScan = { vm.run(this) },
                        onExport = {
                            val r = vm.report.value
                            if (r == null) {
                                Toast.makeText(this, s.toastRunScanFirst, Toast.LENGTH_SHORT).show()
                            } else {
                                val saved = ScanEngine.writeReport(this, r) ?: s.toastSaveFailed
                                Toast.makeText(this, "${s.toastReportSavedPrefix}$saved", Toast.LENGTH_LONG).show()
                            }
                        },
                    )
                }
            }
        }
    }

    override fun onNewIntent(intent: android.content.Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        applyIntentOverrides(intent)
        if (intent.getBooleanExtra("autorun", false)) {
            window.decorView.postDelayed({ vm.run(this, autorun = true) }, 350)
        }
    }

    private fun applyIntentOverrides(intent: android.content.Intent?) {
        val prefs = getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        intent?.getStringExtra("lang")?.let { raw ->
            val m = LangMode.fromPref(raw)
            langModeState = m
            prefs.edit().putString(KEY_LANG_MODE, m.name).apply()
        }
        intent?.getStringExtra("theme")?.let { raw ->
            val m = ThemeMode.fromPref(raw)
            themeModeState = m
            prefs.edit().putString(KEY_THEME_MODE, m.name).apply()
        }
    }
}

private val GroupOrder = listOf(
    "Root", "Injection", "Emulator", "Integrity", "Hide", "Identity",
    "Debug", "Network", "TEE", "Apps",
)

private enum class EngineScope {
    ALL,
    CORE_C,
    RISK_C,
}

private fun EngineScope.label(s: UiStrings): String = when (this) {
    EngineScope.ALL -> s.scopeAll
    EngineScope.CORE_C -> s.scopeCoreC
    EngineScope.RISK_C -> s.scopeRiskC
}

private fun ScanItem.isRiskCSuite(): Boolean =
    source == "risk-c" || source == "risk-jni" || id.startsWith("xx.")

private fun statusFg(status: Status, pal: EnvPalette): Color = when (status) {
    Status.FAIL -> pal.risk
    Status.WARN -> pal.warn
    Status.PASS -> pal.safe
    Status.NA -> pal.na
}

private fun statusBg(status: Status, pal: EnvPalette): Color = when (status) {
    Status.FAIL -> pal.riskWash
    Status.WARN -> pal.warnWash
    Status.PASS -> pal.safeWash
    Status.NA -> pal.naWash
}

private fun statusGlyph(status: Status): ImageVector = when (status) {
    Status.FAIL -> Icons.Rounded.Close
    Status.WARN -> Icons.Rounded.PriorityHigh
    Status.PASS -> Icons.Rounded.Check
    Status.NA -> Icons.AutoMirrored.Rounded.HelpOutline
}

private fun statusLabel(status: Status, s: UiStrings): String = when (status) {
    Status.FAIL -> s.statusFailBadge
    Status.WARN -> s.statusWarnBadge
    Status.PASS -> s.statusPassBadge
    Status.NA -> s.statusNaBadge
}

@Composable
fun EnvScanScreen(
    report: ScanReport?,
    busy: Boolean,
    progress: ScanProgress?,
    error: String?,
    langMode: LangMode,
    themeMode: ThemeMode,
    onSelectLangMode: (LangMode) -> Unit,
    onSelectThemeMode: (ThemeMode) -> Unit,
    onScan: () -> Unit,
    onExport: () -> Unit,
) {
    val pal = LocalEnvPalette.current
    val lang = LocalAppLang.current
    val s = EnvI18n.strings(lang)
    var selected by remember { mutableStateOf<ScanItem?>(null) }
    val clipboard = LocalClipboardManager.current
    val ctx = LocalContext.current

    Scaffold(containerColor = pal.bg) { padding ->
        Column(Modifier.fillMaxSize().padding(padding)) {
            EditorialTopBar(
                showActions = report != null && !busy,
                langMode = langMode,
                themeMode = themeMode,
                onSelectLangMode = onSelectLangMode,
                onSelectThemeMode = onSelectThemeMode,
                onCopySummary = {
                    val r = report ?: return@EditorialTopBar
                    val risks = r.items.filter { it.status == Status.FAIL || it.status == Status.WARN }
                    val verdict = EnvI18n.verdictText(r, lang)
                    val text = buildString {
                        appendLine("${s.summaryHeaderPrefix}$verdict")
                        appendLine(s.summaryStatsFmt.format(r.items.size, r.fail, r.warn, r.pass, r.na, r.durationMs))
                        if (risks.isNotEmpty()) {
                            appendLine()
                            appendLine(s.summaryAnomaliesHeaderFmt.format(risks.size))
                            for (it in risks) {
                                appendLine("[${it.status}] ${EnvI18n.itemTitle(it, lang)} (${it.id}) — ${it.detail.lineSequence().firstOrNull().orEmpty()}")
                            }
                        }
                    }
                    clipboard.setText(AnnotatedString(text.trim()))
                    Toast.makeText(ctx, s.toastCopiedSummaryFmt.format(risks.size), Toast.LENGTH_SHORT).show()
                },
                onExport = onExport,
            )

            when {
                busy && progress != null -> {
                    ScanningConsole(progress = progress)
                }
                report == null -> {
                    IdleWelcomeConsole(error = error, onScan = onScan)
                }
                else -> {
                    AuditReportBody(
                        report = report,
                        error = error,
                        onScan = onScan,
                        onItem = { selected = it },
                    )
                }
            }
        }
    }

    selected?.let { item ->
        DetailSheetDialog(item = item, onClose = { selected = null })
    }
}

@Composable
private fun EditorialTopBar(
    showActions: Boolean,
    langMode: LangMode,
    themeMode: ThemeMode,
    onSelectLangMode: (LangMode) -> Unit,
    onSelectThemeMode: (ThemeMode) -> Unit,
    onCopySummary: () -> Unit,
    onExport: () -> Unit,
) {
    val pal = LocalEnvPalette.current
    val lang = LocalAppLang.current
    val s = EnvI18n.strings(lang)
    var langMenuOpen by remember { mutableStateOf(false) }
    var themeMenuOpen by remember { mutableStateOf(false) }

    Row(
        Modifier.fillMaxWidth()
            .padding(start = 22.dp, end = 12.dp, top = 14.dp, bottom = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(Modifier.weight(1f)) {
            Text(
                "EnvScan",
                color = pal.ink,
                fontSize = 21.sp,
                fontFamily = FontFamily.Serif,
                fontWeight = FontWeight.Bold,
                letterSpacing = (-0.3).sp,
            )
            Text(
                s.appSubtitle,
                color = pal.inkMuted,
                fontSize = 11.5.sp,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.padding(top = 1.dp),
            )
        }

        // Language selector (defaults to Follow System)
        Box {
            IconButton(onClick = { langMenuOpen = true }, modifier = Modifier.size(36.dp)) {
                Icon(
                    Icons.Rounded.Language,
                    contentDescription = s.langMenuTitle,
                    tint = if (langMode == LangMode.SYSTEM) pal.inkBody else pal.accent,
                    modifier = Modifier.size(19.dp),
                )
            }
            DropdownMenu(
                expanded = langMenuOpen,
                onDismissRequest = { langMenuOpen = false },
                modifier = Modifier
                    .background(pal.surface)
                    .border(0.8.dp, pal.hairline, RoundedCornerShape(10.dp)),
            ) {
                MenuChoiceRow(
                    label = s.langFollowSystem,
                    selected = langMode == LangMode.SYSTEM,
                    onClick = { onSelectLangMode(LangMode.SYSTEM); langMenuOpen = false },
                )
                MenuChoiceRow(
                    label = s.langChinese,
                    selected = langMode == LangMode.ZH,
                    onClick = { onSelectLangMode(LangMode.ZH); langMenuOpen = false },
                )
                MenuChoiceRow(
                    label = s.langEnglish,
                    selected = langMode == LangMode.EN,
                    onClick = { onSelectLangMode(LangMode.EN); langMenuOpen = false },
                )
            }
        }

        // Appearance / Dark-mode selector (defaults to Follow System)
        Box {
            val themeIcon = when (themeMode) {
                ThemeMode.SYSTEM -> Icons.Rounded.BrightnessAuto
                ThemeMode.LIGHT -> Icons.Rounded.LightMode
                ThemeMode.DARK -> Icons.Rounded.DarkMode
            }
            IconButton(onClick = { themeMenuOpen = true }, modifier = Modifier.size(36.dp)) {
                Icon(
                    themeIcon,
                    contentDescription = s.themeMenuTitle,
                    tint = if (themeMode == ThemeMode.SYSTEM) pal.inkBody else pal.accent,
                    modifier = Modifier.size(19.dp),
                )
            }
            DropdownMenu(
                expanded = themeMenuOpen,
                onDismissRequest = { themeMenuOpen = false },
                modifier = Modifier
                    .background(pal.surface)
                    .border(0.8.dp, pal.hairline, RoundedCornerShape(10.dp)),
            ) {
                MenuChoiceRow(
                    label = s.themeFollowSystem,
                    selected = themeMode == ThemeMode.SYSTEM,
                    onClick = { onSelectThemeMode(ThemeMode.SYSTEM); themeMenuOpen = false },
                )
                MenuChoiceRow(
                    label = s.themeLight,
                    selected = themeMode == ThemeMode.LIGHT,
                    onClick = { onSelectThemeMode(ThemeMode.LIGHT); themeMenuOpen = false },
                )
                MenuChoiceRow(
                    label = s.themeDark,
                    selected = themeMode == ThemeMode.DARK,
                    onClick = { onSelectThemeMode(ThemeMode.DARK); themeMenuOpen = false },
                )
            }
        }

        if (showActions) {
            IconButton(onClick = onCopySummary, modifier = Modifier.size(36.dp)) {
                Icon(Icons.Rounded.ContentCopy, contentDescription = s.copySummaryDesc, tint = pal.inkBody, modifier = Modifier.size(18.dp))
            }
            IconButton(onClick = onExport, modifier = Modifier.size(36.dp)) {
                Icon(Icons.Rounded.Download, contentDescription = s.exportJsonDesc, tint = pal.inkBody, modifier = Modifier.size(20.dp))
            }
        }
    }
}

@Composable
private fun MenuChoiceRow(
    label: String,
    selected: Boolean,
    onClick: () -> Unit,
) {
    val pal = LocalEnvPalette.current
    DropdownMenuItem(
        text = {
            Text(
                label,
                color = if (selected) pal.ink else pal.inkBody,
                fontSize = 13.5.sp,
                fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Normal,
            )
        },
        trailingIcon = {
            if (selected) {
                Icon(Icons.Rounded.Check, contentDescription = null, tint = pal.accent, modifier = Modifier.size(16.dp))
            }
        },
        onClick = onClick,
    )
}

// ================================================================ State 1: Idle Welcome Console

@Composable
private fun IdleWelcomeConsole(
    error: String?,
    onScan: () -> Unit,
) {
    val pal = LocalEnvPalette.current
    val lang = LocalAppLang.current
    val s = EnvI18n.strings(lang)

    Column(
        Modifier.fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 24.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Spacer(Modifier.height(34.dp))

        // Sculpted Calibration Ring Hero
        Box(
            Modifier.size(196.dp),
            contentAlignment = Alignment.Center,
        ) {
            Canvas(Modifier.fillMaxSize()) {
                val stroke = 8.dp.toPx()
                val inset = stroke / 2f + 4.dp.toPx()
                val arcSize = Size(size.width - inset * 2, size.height - inset * 2)
                drawArc(
                    color = pal.hairline,
                    startAngle = 0f,
                    sweepAngle = 360f,
                    useCenter = false,
                    topLeft = Offset(inset, inset),
                    size = arcSize,
                    style = Stroke(width = stroke),
                )
                drawArc(
                    color = pal.accent,
                    startAngle = -90f,
                    sweepAngle = 68f,
                    useCenter = false,
                    topLeft = Offset(inset, inset),
                    size = arcSize,
                    style = Stroke(width = stroke, cap = StrokeCap.Round),
                )
            }
            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                Text(
                    "$DEFAULT_TOTAL_CHECKS",
                    color = pal.ink,
                    fontSize = 50.sp,
                    fontFamily = FontFamily.Serif,
                    fontWeight = FontWeight.Bold,
                    letterSpacing = (-1.5).sp,
                )
                Text(
                    s.atomicChecksLabel,
                    color = pal.inkMuted,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.Medium,
                )
            }
        }

        Spacer(Modifier.height(26.dp))

        Text(
            s.idleHeadline,
            color = pal.ink,
            fontSize = 20.sp,
            fontFamily = FontFamily.Serif,
            fontWeight = FontWeight.SemiBold,
            textAlign = TextAlign.Center,
        )
        Spacer(Modifier.height(8.dp))
        Text(
            s.idleDescription,
            color = pal.inkBody,
            fontSize = 13.5.sp,
            lineHeight = 21.sp,
            textAlign = TextAlign.Center,
            modifier = Modifier.padding(horizontal = 6.dp),
        )

        Spacer(Modifier.height(26.dp))

        // Clean 3-column architectural ledger card
        Row(
            Modifier.fillMaxWidth()
                .background(pal.surface, RoundedCornerShape(16.dp))
                .border(0.8.dp, pal.hairline, RoundedCornerShape(16.dp))
                .padding(vertical = 15.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            LedgerStat("157", s.statPureCProbes, Modifier.weight(1f))
            Box(Modifier.width(0.8.dp).height(28.dp).background(pal.hairline))
            LedgerStat("7", s.statCJniChecks, Modifier.weight(1f))
            Box(Modifier.width(0.8.dp).height(28.dp).background(pal.hairline))
            LedgerStat("28", s.statFrameworkIsolate, Modifier.weight(1f))
        }

        Spacer(Modifier.height(28.dp))

        Button(
            onClick = onScan,
            shape = RoundedCornerShape(14.dp),
            colors = ButtonDefaults.buttonColors(
                containerColor = pal.ink,
                contentColor = pal.bg,
            ),
            elevation = ButtonDefaults.buttonElevation(defaultElevation = 0.dp, pressedElevation = 0.dp),
            modifier = Modifier.fillMaxWidth().height(52.dp),
        ) {
            Text(
                s.startAuditBtn,
                fontSize = 15.sp,
                fontWeight = FontWeight.SemiBold,
                letterSpacing = 0.2.sp,
            )
        }

        Spacer(Modifier.height(14.dp))
        Text(
            s.offlineFootnote,
            color = pal.inkMuted,
            fontSize = 11.5.sp,
            textAlign = TextAlign.Center,
        )

        if (error != null) {
            Spacer(Modifier.height(16.dp))
            ErrorBanner(error)
        }
        Spacer(Modifier.height(32.dp))
    }
}

@Composable
private fun LedgerStat(number: String, label: String, modifier: Modifier = Modifier) {
    val pal = LocalEnvPalette.current
    Column(modifier.padding(horizontal = 4.dp), horizontalAlignment = Alignment.CenterHorizontally) {
        Text(
            number,
            color = pal.ink,
            fontSize = 20.sp,
            fontFamily = FontFamily.Serif,
            fontWeight = FontWeight.Bold,
        )
        Text(
            label,
            color = pal.inkMuted,
            fontSize = 11.sp,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.padding(top = 2.dp),
        )
    }
}

// ================================================================ State 2: Live Scanning Console

@Composable
private fun ScanningConsole(progress: ScanProgress) {
    val pal = LocalEnvPalette.current
    val lang = LocalAppLang.current
    val s = EnvI18n.strings(lang)

    val animatedFraction by animateFloatAsState(
        targetValue = progress.fraction,
        animationSpec = tween(durationMillis = 140, easing = FastOutSlowInEasing),
        label = "ring_progress",
    )

    Column(
        Modifier.fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 24.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Spacer(Modifier.height(28.dp))

        // Animated Circular Progress Gauge
        Box(
            Modifier.size(204.dp),
            contentAlignment = Alignment.Center,
        ) {
            Canvas(Modifier.fillMaxSize()) {
                val stroke = 9.dp.toPx()
                val inset = stroke / 2f + 4.dp.toPx()
                val arcSize = Size(size.width - inset * 2, size.height - inset * 2)
                drawArc(
                    color = pal.hairline,
                    startAngle = 0f,
                    sweepAngle = 360f,
                    useCenter = false,
                    topLeft = Offset(inset, inset),
                    size = arcSize,
                    style = Stroke(width = stroke),
                )
                drawArc(
                    color = pal.accent,
                    startAngle = -90f,
                    sweepAngle = 360f * animatedFraction.coerceIn(0.015f, 1f),
                    useCenter = false,
                    topLeft = Offset(inset, inset),
                    size = arcSize,
                    style = Stroke(width = stroke, cap = StrokeCap.Round),
                )
            }
            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                Row(verticalAlignment = Alignment.Bottom) {
                    Text(
                        "${progress.percent}",
                        color = pal.ink,
                        fontSize = 48.sp,
                        fontFamily = FontFamily.Serif,
                        fontWeight = FontWeight.Bold,
                        letterSpacing = (-1.5).sp,
                    )
                    Text(
                        "%",
                        color = pal.inkMuted,
                        fontSize = 18.sp,
                        fontFamily = FontFamily.Serif,
                        modifier = Modifier.padding(bottom = 8.dp, start = 2.dp),
                    )
                }
                Text(
                    "${progress.completed} / ${progress.total}  ·  %.1fs".format(progress.elapsedMs / 1000f),
                    color = pal.inkMuted,
                    fontSize = 11.5.sp,
                    fontFamily = FontFamily.Monospace,
                )
            }
        }

        Spacer(Modifier.height(24.dp))

        // 4-Stage Minimalist Stepper
        Row(
            Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            val stages = listOf(s.stageShort1, s.stageShort2, s.stageShort3, s.stageShort4)
            stages.forEachIndexed { idx, title ->
                val step = idx + 1
                val isCurrent = progress.phaseIndex == step
                val isDone = progress.phaseIndex > step
                val barColor = when {
                    isCurrent -> pal.accent
                    isDone -> pal.safe
                    else -> pal.hairline
                }
                val textColor = when {
                    isCurrent -> pal.ink
                    isDone -> pal.safe
                    else -> pal.inkMuted
                }
                Column(Modifier.weight(1f), horizontalAlignment = Alignment.CenterHorizontally) {
                    Box(
                        Modifier.fillMaxWidth()
                            .height(3.5.dp)
                            .clip(RoundedCornerShape(2.dp))
                            .background(barColor),
                    )
                    Spacer(Modifier.height(6.dp))
                    Text(
                        title,
                        color = textColor,
                        fontSize = 11.sp,
                        fontWeight = if (isCurrent) FontWeight.SemiBold else FontWeight.Normal,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }
        }

        Spacer(Modifier.height(22.dp))

        // Live Active Probe Card
        val localizedPhase = EnvI18n.phaseTitle(progress.phaseIndex, progress.phaseTitle, lang)
        val localizedStep = EnvI18n.progressStepTitle(progress, lang)

        Column(
            Modifier.fillMaxWidth()
                .background(pal.surface, RoundedCornerShape(18.dp))
                .border(0.8.dp, pal.hairline, RoundedCornerShape(18.dp))
                .padding(18.dp),
        ) {
            Text(
                s.phaseLabelFmt.format(progress.phaseIndex, progress.phaseTotal, localizedPhase),
                color = pal.accent,
                fontSize = 11.5.sp,
                fontWeight = FontWeight.SemiBold,
            )
            Spacer(Modifier.height(6.dp))
            Text(
                localizedStep,
                color = pal.ink,
                fontSize = 15.5.sp,
                fontWeight = FontWeight.Medium,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            if (progress.currentId.isNotBlank()) {
                Text(
                    progress.currentId,
                    color = pal.inkMuted,
                    fontSize = 11.sp,
                    fontFamily = FontFamily.Monospace,
                    modifier = Modifier.padding(top = 2.dp),
                )
            }

            Spacer(Modifier.height(14.dp))

            // Linear progress bar inside live card
            Box(
                Modifier.fillMaxWidth()
                    .height(6.dp)
                    .clip(RoundedCornerShape(3.dp))
                    .background(pal.well),
            ) {
                Box(
                    Modifier.fillMaxWidth(animatedFraction.coerceIn(0.02f, 1f))
                        .fillMaxHeight()
                        .clip(RoundedCornerShape(3.dp))
                        .background(pal.accent),
                )
            }

            Spacer(Modifier.height(16.dp))
            HorizontalDivider(color = pal.hairline, thickness = 0.7.dp)
            Spacer(Modifier.height(12.dp))

            Row(Modifier.fillMaxWidth()) {
                LiveCounterCell(s.metricRisk, progress.failCount, if (progress.failCount > 0) pal.risk else pal.inkMuted, Modifier.weight(1f))
                LiveCounterCell(s.metricWarn, progress.warnCount, if (progress.warnCount > 0) pal.warn else pal.inkMuted, Modifier.weight(1f))
                LiveCounterCell(s.metricPass, progress.passCount, pal.safe, Modifier.weight(1f))
            }
        }
    }
}

@Composable
private fun LiveCounterCell(label: String, count: Int, color: Color, modifier: Modifier = Modifier) {
    val pal = LocalEnvPalette.current
    Column(modifier, horizontalAlignment = Alignment.CenterHorizontally) {
        Text(
            "$count",
            color = color,
            fontSize = 20.sp,
            fontFamily = FontFamily.Serif,
            fontWeight = FontWeight.Bold,
        )
        Text(label, color = pal.inkMuted, fontSize = 11.sp)
    }
}

// ================================================================ State 3: Audit Report

@Composable
private fun AuditReportBody(
    report: ScanReport,
    error: String?,
    onScan: () -> Unit,
    onItem: (ScanItem) -> Unit,
) {
    val pal = LocalEnvPalette.current
    val lang = LocalAppLang.current
    val s = EnvI18n.strings(lang)

    var query by remember { mutableStateOf("") }
    var engineScope by remember { mutableStateOf(EngineScope.ALL) }
    var statusFilter by remember { mutableStateOf<Status?>(null) }
    var groupFilter by remember { mutableStateOf<String?>(null) }
    var restExpanded by remember { mutableStateOf(true) }

    val filteredItems = remember(report, query, engineScope, statusFilter, groupFilter, lang) {
        val q = query.trim().lowercase()
        report.items.filter { item ->
            val scopeOk = when (engineScope) {
                EngineScope.ALL -> true
                EngineScope.RISK_C -> item.isRiskCSuite()
                EngineScope.CORE_C -> !item.isRiskCSuite()
            }
            val statusOk = statusFilter == null || item.status == statusFilter
            val groupOk = groupFilter == null || item.group == groupFilter
            val locTitle = EnvI18n.itemTitle(item, lang)
            val locVendors = EnvI18n.itemVendors(item.vendors, lang)
            val queryOk = q.isEmpty() ||
                locTitle.lowercase().contains(q) ||
                item.title.lowercase().contains(q) ||
                item.id.lowercase().contains(q) ||
                locVendors.lowercase().contains(q) ||
                item.vendors.lowercase().contains(q) ||
                item.group.lowercase().contains(q) ||
                item.detail.lowercase().contains(q)
            scopeOk && statusOk && groupOk && queryOk
        }
    }

    val risks = remember(filteredItems, lang) {
        filteredItems
            .filter { it.status == Status.FAIL || it.status == Status.WARN }
            .sortedWith(
                compareBy(
                    { if (it.status == Status.FAIL) 0 else 1 },
                    { GroupOrder.indexOf(it.group).let { idx -> if (idx < 0) 99 else idx } },
                    { EnvI18n.itemTitle(it, lang) },
                ),
            )
    }
    val rest = remember(filteredItems, lang) {
        filteredItems
            .filter { it.status != Status.FAIL && it.status != Status.WARN }
            .sortedWith(
                compareBy(
                    { GroupOrder.indexOf(it.group).let { idx -> if (idx < 0) 99 else idx } },
                    { EnvI18n.itemTitle(it, lang) },
                ),
            )
    }

    val availableGroups = remember(report) {
        report.items.map { it.group }.distinct()
            .sortedBy { GroupOrder.indexOf(it).let { idx -> if (idx < 0) 99 else idx } }
    }

    val hasActiveFilter = query.isNotBlank() || engineScope != EngineScope.ALL || statusFilter != null || groupFilter != null

    LazyColumn(Modifier.fillMaxSize()) {
        item(key = "hero-verdict") {
            VerdictHeroCard(
                report = report,
                activeStatus = statusFilter,
                onToggleStatus = { st -> statusFilter = if (statusFilter == st) null else st },
                onRescan = onScan,
            )
        }

        item(key = "search-and-filters") {
            Column(Modifier.padding(top = 6.dp, bottom = 4.dp)) {
                QuietSearchBar(
                    query = query,
                    onQueryChange = { query = it },
                    modifier = Modifier.padding(horizontal = 20.dp).fillMaxWidth(),
                )
                Spacer(Modifier.height(10.dp))
                LazyRow(
                    contentPadding = PaddingValues(horizontal = 20.dp),
                    horizontalArrangement = Arrangement.spacedBy(7.dp),
                ) {
                    items(EngineScope.entries.toList(), key = { "scope_${it.name}" }) { sc ->
                        val cnt = when (sc) {
                            EngineScope.ALL -> report.items.size
                            EngineScope.CORE_C -> report.items.count { !it.isRiskCSuite() }
                            EngineScope.RISK_C -> report.items.count { it.isRiskCSuite() }
                        }
                        EditorialChip(
                            label = "${sc.label(s)} $cnt",
                            selected = engineScope == sc,
                            isAlert = false,
                            onClick = {
                                engineScope = if (engineScope == sc && sc != EngineScope.ALL) EngineScope.ALL else sc
                            },
                        )
                    }
                    items(availableGroups, key = { "grp_$it" }) { grp ->
                        val grpHits = report.items.count {
                            it.group == grp && (it.status == Status.FAIL || it.status == Status.WARN)
                        }
                        val label = EnvI18n.groupLabel(grp, lang)
                        EditorialChip(
                            label = if (grpHits > 0) "$label · $grpHits" else label,
                            selected = groupFilter == grp,
                            isAlert = grpHits > 0,
                            onClick = { groupFilter = if (groupFilter == grp) null else grp },
                        )
                    }
                }
            }
        }

        if (hasActiveFilter) {
            item(key = "filter-summary") {
                Row(
                    Modifier.fillMaxWidth().padding(horizontal = 22.dp, vertical = 4.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        s.filterShowingFmt.format(filteredItems.size, report.items.size),
                        color = pal.inkMuted,
                        fontSize = 11.5.sp,
                    )
                    Spacer(Modifier.weight(1f))
                    Text(
                        s.resetFilterBtn,
                        color = pal.accent,
                        fontSize = 11.5.sp,
                        fontWeight = FontWeight.Medium,
                        modifier = Modifier.clickable {
                            query = ""
                            engineScope = EngineScope.ALL
                            statusFilter = null
                            groupFilter = null
                        }.padding(vertical = 2.dp, horizontal = 4.dp),
                    )
                }
            }
        }

        if (error != null) {
            item(key = "error") {
                Box(Modifier.padding(horizontal = 20.dp, vertical = 6.dp)) { ErrorBanner(error) }
            }
        }

        if (filteredItems.isEmpty()) {
            item(key = "empty-filter") {
                Box(
                    Modifier.fillMaxWidth()
                        .padding(horizontal = 20.dp, vertical = 20.dp)
                        .background(pal.surface, RoundedCornerShape(16.dp))
                        .border(0.8.dp, pal.hairline, RoundedCornerShape(16.dp))
                        .padding(28.dp),
                    contentAlignment = Alignment.Center,
                ) {
                    Text(s.emptyFilterMsg, color = pal.inkMuted, fontSize = 13.sp)
                }
            }
        } else {
            if (risks.isNotEmpty()) {
                item(key = "risk-header") {
                    EditorialSectionHeader(s.sectionAnomalies, risks.size, pal.risk)
                }
                item(key = "risk-card") {
                    EditorialCheckCard(risks, onItem)
                }
            }
            if (rest.isNotEmpty()) {
                item(key = "rest-header") {
                    CollapsibleEditorialHeader(
                        title = if (risks.isEmpty()) s.sectionAllResults else s.sectionPassedAndNa,
                        count = rest.size,
                        expanded = restExpanded,
                        onToggle = { restExpanded = !restExpanded },
                    )
                }
                if (restExpanded) {
                    item(key = "rest-card") {
                        EditorialCheckCard(rest, onItem)
                    }
                }
            }
        }

        item(key = "bottom-space") { Spacer(Modifier.height(34.dp)) }
    }
}

@Composable
private fun VerdictHeroCard(
    report: ScanReport,
    activeStatus: Status?,
    onToggleStatus: (Status) -> Unit,
    onRescan: () -> Unit,
) {
    val pal = LocalEnvPalette.current
    val lang = LocalAppLang.current
    val s = EnvI18n.strings(lang)
    val total = report.items.size.coerceAtLeast(1)
    val headlineColor = if (report.fail > 0) pal.risk else pal.safe

    Column(
        Modifier.padding(horizontal = 20.dp, vertical = 8.dp)
            .fillMaxWidth()
            .background(pal.surface, RoundedCornerShape(20.dp))
            .border(0.8.dp, pal.hairline, RoundedCornerShape(20.dp))
            .padding(18.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            // Segmented Proportion Ring Gauge
            Box(Modifier.size(68.dp), contentAlignment = Alignment.Center) {
                Canvas(Modifier.fillMaxSize()) {
                    val stroke = 6.5.dp.toPx()
                    val inset = stroke / 2f + 2.dp.toPx()
                    val arcSize = Size(size.width - inset * 2, size.height - inset * 2)
                    var start = -90f
                    fun seg(cnt: Int, col: Color) {
                        if (cnt <= 0) return
                        val sweep = 360f * (cnt.toFloat() / total.toFloat())
                        drawArc(
                            color = col,
                            startAngle = start,
                            sweepAngle = sweep,
                            useCenter = false,
                            topLeft = Offset(inset, inset),
                            size = arcSize,
                            style = Stroke(width = stroke, cap = StrokeCap.Butt),
                        )
                        start += sweep
                    }
                    seg(report.fail, pal.risk)
                    seg(report.warn, pal.warn)
                    seg(report.pass, pal.safe)
                    seg(report.na, pal.hairline)
                }
                val passPct = ((report.pass.toFloat() / total.toFloat()) * 100f).toInt()
                Text(
                    "$passPct%",
                    color = pal.ink,
                    fontSize = 14.sp,
                    fontFamily = FontFamily.Serif,
                    fontWeight = FontWeight.Bold,
                )
            }

            Spacer(Modifier.width(16.dp))

            Column(Modifier.weight(1f)) {
                Text(
                    EnvI18n.verdictText(report, lang),
                    color = headlineColor,
                    fontSize = 22.sp,
                    lineHeight = 27.sp,
                    fontFamily = FontFamily.Serif,
                    fontWeight = FontWeight.Bold,
                )
                val dur = if (report.durationMs > 0) " · %.2fs".format(report.durationMs / 1000f) else ""
                Text(
                    s.checkedProbesFmt.format(report.items.size, dur),
                    color = pal.inkMuted,
                    fontSize = 12.sp,
                    modifier = Modifier.padding(top = 3.dp),
                )
            }

            // Quiet hairline rescan trigger
            Row(
                Modifier.clip(RoundedCornerShape(10.dp))
                    .background(pal.well)
                    .clickable(onClick = onRescan)
                    .padding(horizontal = 11.dp, vertical = 7.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Icon(Icons.Rounded.Refresh, contentDescription = s.rescanBtn, tint = pal.ink, modifier = Modifier.size(14.dp))
                Spacer(Modifier.width(4.dp))
                Text(s.rescanBtn, color = pal.ink, fontSize = 12.sp, fontWeight = FontWeight.Medium)
            }
        }

        Spacer(Modifier.height(16.dp))
        HorizontalDivider(color = pal.hairline, thickness = 0.7.dp)
        Spacer(Modifier.height(12.dp))

        // 4-Column Interactive Metric Strip
        Row(Modifier.fillMaxWidth()) {
            MetricFilterCol(
                count = report.fail,
                label = s.metricRisk,
                color = if (report.fail > 0) pal.risk else pal.ink,
                selected = activeStatus == Status.FAIL,
                modifier = Modifier.weight(1f),
                onClick = { onToggleStatus(Status.FAIL) },
            )
            MetricFilterCol(
                count = report.warn,
                label = s.metricWarn,
                color = if (report.warn > 0) pal.warn else pal.ink,
                selected = activeStatus == Status.WARN,
                modifier = Modifier.weight(1f),
                onClick = { onToggleStatus(Status.WARN) },
            )
            MetricFilterCol(
                count = report.pass,
                label = s.metricPass,
                color = pal.safe,
                selected = activeStatus == Status.PASS,
                modifier = Modifier.weight(1f),
                onClick = { onToggleStatus(Status.PASS) },
            )
            MetricFilterCol(
                count = report.na,
                label = s.metricNa,
                color = pal.inkMuted,
                selected = activeStatus == Status.NA,
                modifier = Modifier.weight(1f),
                onClick = { onToggleStatus(Status.NA) },
            )
        }
    }
}

@Composable
private fun MetricFilterCol(
    count: Int,
    label: String,
    color: Color,
    selected: Boolean,
    modifier: Modifier = Modifier,
    onClick: () -> Unit,
) {
    val pal = LocalEnvPalette.current
    Column(
        modifier
            .clip(RoundedCornerShape(10.dp))
            .background(if (selected) pal.well else Color.Transparent)
            .clickable(onClick = onClick)
            .padding(vertical = 6.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Text(
            "$count",
            color = color,
            fontSize = 20.sp,
            fontFamily = FontFamily.Serif,
            fontWeight = FontWeight.Bold,
        )
        Text(
            label,
            color = if (selected) pal.ink else pal.inkMuted,
            fontSize = 11.sp,
            fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Normal,
            modifier = Modifier.padding(top = 1.dp),
        )
    }
}

@Composable
private fun QuietSearchBar(
    query: String,
    onQueryChange: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    val pal = LocalEnvPalette.current
    val s = EnvI18n.strings(LocalAppLang.current)
    Row(
        modifier
            .height(40.dp)
            .background(pal.well, RoundedCornerShape(11.dp))
            .border(0.6.dp, pal.hairline.copy(alpha = 0.7f), RoundedCornerShape(11.dp))
            .padding(horizontal = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(Icons.Rounded.Search, contentDescription = null, tint = pal.inkMuted, modifier = Modifier.size(16.dp))
        Spacer(Modifier.width(8.dp))
        Box(Modifier.weight(1f), contentAlignment = Alignment.CenterStart) {
            if (query.isEmpty()) {
                Text(
                    s.searchPlaceholder,
                    color = pal.inkMuted,
                    fontSize = 12.5.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            BasicTextField(
                value = query,
                onValueChange = onQueryChange,
                singleLine = true,
                textStyle = TextStyle(color = pal.ink, fontSize = 13.sp),
                cursorBrush = SolidColor(pal.accent),
                modifier = Modifier.fillMaxWidth(),
            )
        }
        if (query.isNotEmpty()) {
            Icon(
                Icons.Rounded.Close,
                contentDescription = s.clearSearchDesc,
                tint = pal.inkBody,
                modifier = Modifier.size(16.dp).clickable { onQueryChange("") },
            )
        }
    }
}

@Composable
private fun EditorialChip(
    label: String,
    selected: Boolean,
    isAlert: Boolean,
    onClick: () -> Unit,
) {
    val pal = LocalEnvPalette.current
    val bg = when {
        selected -> pal.ink
        isAlert -> pal.riskWash.copy(alpha = if (pal.isDark) 0.85f else 0.75f)
        else -> pal.surface
    }
    val fg = when {
        selected -> pal.bg
        isAlert -> pal.risk
        else -> pal.inkBody
    }
    val borderCol = when {
        selected -> pal.ink
        isAlert -> pal.risk.copy(alpha = 0.3f)
        else -> pal.hairline
    }
    Box(
        Modifier.clip(RoundedCornerShape(9.dp))
            .background(bg)
            .border(0.8.dp, borderCol, RoundedCornerShape(9.dp))
            .clickable(onClick = onClick)
            .padding(horizontal = 11.dp, vertical = 6.dp),
    ) {
        Text(
            label,
            color = fg,
            fontSize = 12.sp,
            fontWeight = if (selected || isAlert) FontWeight.Medium else FontWeight.Normal,
        )
    }
}

@Composable
private fun EditorialSectionHeader(title: String, count: Int, accent: Color) {
    val pal = LocalEnvPalette.current
    Row(
        Modifier.fillMaxWidth()
            .padding(start = 22.dp, end = 22.dp, top = 18.dp, bottom = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(title, color = pal.ink, fontSize = 13.5.sp, fontWeight = FontWeight.SemiBold)
        Spacer(Modifier.width(7.dp))
        Text("$count", color = accent, fontSize = 12.5.sp, fontFamily = FontFamily.Serif, fontWeight = FontWeight.Bold)
    }
}

@Composable
private fun CollapsibleEditorialHeader(
    title: String,
    count: Int,
    expanded: Boolean,
    onToggle: () -> Unit,
) {
    val pal = LocalEnvPalette.current
    val s = EnvI18n.strings(LocalAppLang.current)
    Row(
        Modifier.fillMaxWidth()
            .clickable(onClick = onToggle)
            .padding(start = 22.dp, end = 18.dp, top = 18.dp, bottom = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(title, color = pal.ink, fontSize = 13.5.sp, fontWeight = FontWeight.SemiBold)
        Spacer(Modifier.width(7.dp))
        Text("$count", color = pal.inkMuted, fontSize = 12.5.sp, fontFamily = FontFamily.Serif)
        Spacer(Modifier.weight(1f))
        Text(if (expanded) s.collapseBtn else s.expandBtn, color = pal.inkMuted, fontSize = 11.5.sp)
        Spacer(Modifier.width(2.dp))
        Icon(
            if (expanded) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore,
            contentDescription = null,
            tint = pal.inkMuted,
            modifier = Modifier.size(17.dp),
        )
    }
}

@Composable
private fun EditorialCheckCard(items: List<ScanItem>, onItem: (ScanItem) -> Unit) {
    val pal = LocalEnvPalette.current
    Column(
        Modifier.padding(horizontal = 20.dp)
            .fillMaxWidth()
            .background(pal.surface, RoundedCornerShape(16.dp))
            .border(0.8.dp, pal.hairline, RoundedCornerShape(16.dp)),
    ) {
        items.forEachIndexed { index, item ->
            EditorialCheckRow(item = item, onClick = { onItem(item) })
            if (index != items.lastIndex) {
                HorizontalDivider(
                    color = pal.hairline,
                    thickness = 0.6.dp,
                    modifier = Modifier.padding(start = 56.dp, end = 16.dp),
                )
            }
        }
    }
}

@Composable
private fun EditorialCheckRow(item: ScanItem, onClick: () -> Unit) {
    val pal = LocalEnvPalette.current
    val lang = LocalAppLang.current
    val locTitle = EnvI18n.itemTitle(item, lang)
    val locVendors = EnvI18n.itemVendors(item.vendors, lang)
    val mismatchLines = remember(item.detail, item.status) {
        if (item.status != Status.FAIL && item.status != Status.WARN) {
            emptyList()
        } else {
            item.detail.lineSequence()
                .map { it.trim() }
                .filter { it.startsWith("[MISMATCH]") }
                .toList()
        }
    }

    Row(
        Modifier.fillMaxWidth()
            .clickable(onClick = onClick)
            .padding(start = 16.dp, end = 14.dp, top = 13.dp, bottom = 13.dp),
        verticalAlignment = if (mismatchLines.isEmpty()) Alignment.CenterVertically else Alignment.Top,
    ) {
        // Soft tinted circular status indicator
        Box(
            Modifier
                .padding(top = if (mismatchLines.isEmpty()) 0.dp else 2.dp)
                .size(26.dp)
                .background(statusBg(item.status, pal), CircleShape),
            contentAlignment = Alignment.Center,
        ) {
            Icon(
                statusGlyph(item.status),
                contentDescription = null,
                tint = statusFg(item.status, pal),
                modifier = Modifier.size(14.5.dp),
            )
        }

        Spacer(Modifier.width(14.dp))

        Column(Modifier.weight(1f)) {
            Text(
                locTitle,
                color = pal.ink,
                fontSize = 14.5.sp,
                fontWeight = FontWeight.Medium,
                maxLines = if (mismatchLines.isEmpty()) 1 else 2,
                overflow = TextOverflow.Ellipsis,
            )
            val subText = buildString {
                if (locVendors.isNotBlank()) {
                    append(locVendors)
                    append("  ·  ")
                }
                append(CheckGuide.method(item, lang))
            }
            Text(
                subText,
                color = pal.inkMuted,
                fontSize = 11.5.sp,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.padding(top = 3.dp),
            )
            if (mismatchLines.isNotEmpty()) {
                Column(
                    Modifier
                        .padding(top = 7.dp)
                        .fillMaxWidth()
                        .background(statusBg(item.status, pal), RoundedCornerShape(8.dp))
                        .border(0.6.dp, statusFg(item.status, pal).copy(alpha = 0.28f), RoundedCornerShape(8.dp))
                        .padding(horizontal = 9.dp, vertical = 7.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    mismatchLines.forEach { mLine ->
                        Text(
                            mLine,
                            color = statusFg(item.status, pal),
                            fontSize = 11.sp,
                            lineHeight = 15.5.sp,
                            fontFamily = FontFamily.Monospace,
                        )
                    }
                }
            }
        }

        Spacer(Modifier.width(8.dp))
        Icon(
            Icons.Rounded.ChevronRight,
            contentDescription = null,
            tint = pal.inkMuted.copy(alpha = 0.55f),
            modifier = Modifier.padding(top = if (mismatchLines.isEmpty()) 0.dp else 4.dp).size(17.dp),
        )
    }
}

@Composable
private fun ErrorBanner(error: String) {
    val pal = LocalEnvPalette.current
    Row(
        Modifier.fillMaxWidth()
            .background(pal.warnWash, RoundedCornerShape(12.dp))
            .padding(12.dp),
        verticalAlignment = Alignment.Top,
    ) {
        Icon(Icons.Rounded.PriorityHigh, contentDescription = null, tint = pal.warn, modifier = Modifier.size(16.dp))
        Spacer(Modifier.width(8.dp))
        Text(
            error.lineSequence().take(2).joinToString("\n"),
            color = pal.inkBody,
            fontSize = 11.5.sp,
            fontFamily = FontFamily.Monospace,
        )
    }
}

// ================================================================ Detail Sheet Dialog

@Composable
private fun DetailSheetDialog(item: ScanItem, onClose: () -> Unit) {
    val pal = LocalEnvPalette.current
    val lang = LocalAppLang.current
    val s = EnvI18n.strings(lang)
    val locTitle = EnvI18n.itemTitle(item, lang)
    val locVendors = EnvI18n.itemVendors(item.vendors, lang)
    val locMethod = CheckGuide.method(item, lang)
    val locReason = CheckGuide.reason(item, lang)
    val clipboard = LocalClipboardManager.current
    val ctx = LocalContext.current

    Dialog(onDismissRequest = onClose) {
        Surface(
            shape = RoundedCornerShape(22.dp),
            color = pal.surface,
            modifier = Modifier.border(0.8.dp, pal.hairline, RoundedCornerShape(22.dp)),
        ) {
            Column(
                Modifier.fillMaxWidth().heightIn(max = 650.dp).padding(22.dp),
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Box(
                        Modifier.background(statusBg(item.status, pal), RoundedCornerShape(7.dp))
                            .padding(horizontal = 9.dp, vertical = 3.5.dp),
                    ) {
                        Text(
                            statusLabel(item.status, s),
                            color = statusFg(item.status, pal),
                            fontSize = 11.5.sp,
                            fontWeight = FontWeight.SemiBold,
                        )
                    }
                    if (locVendors.isNotBlank()) {
                        Spacer(Modifier.width(8.dp))
                        Box(
                            Modifier.background(pal.well, RoundedCornerShape(7.dp))
                                .padding(horizontal = 8.dp, vertical = 3.5.dp),
                        ) {
                            Text(locVendors, color = pal.inkBody, fontSize = 11.sp, fontWeight = FontWeight.Medium)
                        }
                    }
                    Spacer(Modifier.weight(1f))
                    IconButton(onClick = onClose, modifier = Modifier.size(30.dp)) {
                        Icon(Icons.Rounded.Close, contentDescription = s.closeDesc, tint = pal.inkMuted, modifier = Modifier.size(18.dp))
                    }
                }

                Spacer(Modifier.height(10.dp))
                Text(
                    locTitle,
                    color = pal.ink,
                    fontSize = 19.sp,
                    lineHeight = 25.sp,
                    fontFamily = FontFamily.Serif,
                    fontWeight = FontWeight.Bold,
                )
                Text(
                    "${EnvI18n.groupLabel(item.group, lang)}  ·  ${item.id}  ·  ${item.source}",
                    color = pal.inkMuted,
                    fontSize = 11.sp,
                    fontFamily = FontFamily.Monospace,
                    modifier = Modifier.padding(top = 4.dp),
                )

                Spacer(Modifier.height(14.dp))
                HorizontalDivider(color = pal.hairline, thickness = 0.7.dp)
                Spacer(Modifier.height(14.dp))

                val mismatchLines = remember(item.detail) {
                    item.detail.lineSequence()
                        .map { it.trim() }
                        .filter { it.startsWith("[MISMATCH]") }
                        .toList()
                }
                Column(
                    Modifier.weight(1f, fill = false).verticalScroll(rememberScrollState()),
                ) {
                    if (mismatchLines.isNotEmpty()) {
                        DetailHeading(s.headingMismatches)
                        Column(
                            Modifier
                                .fillMaxWidth()
                                .background(statusBg(item.status, pal), RoundedCornerShape(11.dp))
                                .border(0.7.dp, statusFg(item.status, pal).copy(alpha = 0.35f), RoundedCornerShape(11.dp))
                                .padding(12.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            mismatchLines.forEach { mLine ->
                                Text(
                                    mLine,
                                    color = statusFg(item.status, pal),
                                    fontSize = 11.5.sp,
                                    lineHeight = 16.5.sp,
                                    fontFamily = FontFamily.Monospace,
                                )
                            }
                        }
                        Spacer(Modifier.height(14.dp))
                    }
                    DetailHeading(s.headingMethod)
                    Text(locMethod, color = pal.inkBody, fontSize = 13.5.sp, lineHeight = 20.5.sp)

                    Spacer(Modifier.height(14.dp))
                    DetailHeading(s.headingReason)
                    Text(locReason, color = pal.inkBody, fontSize = 13.5.sp, lineHeight = 20.5.sp)

                    Spacer(Modifier.height(14.dp))
                    DetailHeading(s.headingRawEvidence)
                    Box(
                        Modifier.fillMaxWidth()
                            .background(pal.codeWell, RoundedCornerShape(11.dp))
                            .border(0.6.dp, pal.hairline.copy(alpha = 0.6f), RoundedCornerShape(11.dp))
                            .padding(12.dp),
                    ) {
                        Text(
                            item.detail.ifBlank { s.noRawOutput },
                            color = pal.ink,
                            fontSize = 11.5.sp,
                            lineHeight = 17.sp,
                            fontFamily = FontFamily.Monospace,
                        )
                    }
                }

                Spacer(Modifier.height(16.dp))
                Row(verticalAlignment = Alignment.CenterVertically) {
                    TextButton(
                        onClick = {
                            clipboard.setText(
                                AnnotatedString(
                                    "$locTitle\n${item.id} ($locVendors)\n\n${s.headingMethod}:\n$locMethod\n\n${s.headingReason}:\n$locReason\n\n${s.headingRawEvidence}:\n${item.detail}",
                                ),
                            )
                            Toast.makeText(ctx, s.toastCopiedEvidence, Toast.LENGTH_SHORT).show()
                        },
                    ) {
                        Icon(Icons.Rounded.ContentCopy, contentDescription = null, tint = pal.inkBody, modifier = Modifier.size(15.dp))
                        Spacer(Modifier.width(6.dp))
                        Text(s.copyEvidenceBtn, color = pal.inkBody, fontSize = 12.5.sp)
                    }
                    Spacer(Modifier.weight(1f))
                    Button(
                        onClick = onClose,
                        shape = RoundedCornerShape(11.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = pal.ink, contentColor = pal.bg),
                        elevation = ButtonDefaults.buttonElevation(defaultElevation = 0.dp),
                        modifier = Modifier.height(40.dp),
                    ) {
                        Text(s.doneBtn, fontSize = 13.sp, fontWeight = FontWeight.Medium)
                    }
                }
            }
        }
    }
}

@Composable
private fun DetailHeading(text: String) {
    val pal = LocalEnvPalette.current
    Text(
        text,
        color = pal.inkMuted,
        fontSize = 11.sp,
        fontWeight = FontWeight.SemiBold,
        modifier = Modifier.padding(bottom = 4.dp),
    )
}
