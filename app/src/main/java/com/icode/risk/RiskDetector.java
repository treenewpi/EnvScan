package com.icode.risk;

/**
 * Android Environment Risk Detection JNI SDK Wrapper (74 Native C Checks + 7 JNI Framework Checks).
 *
 * <p>Return value convention for every check:
 * <ul>
 *   <li>{@link #RISK_DETECTED} (1): Environment risk indicator detected</li>
 *   <li>{@link #RISK_CLEAN} (0): Checked and no risk indicator found</li>
 *   <li>{@link #RISK_ERROR} (-1): Kernel/Android interface unavailable on current OS</li>
 * </ul>
 *
 * <p>Drop-in usage inside an Android detection App:
 * <pre>{@code
 * String jsonReport = RiskDetector.nativeRunAllChecksJson(getApplicationContext());
 * int fridaMaps = RiskDetector.nativeCheckFridaProcMaps();
 * }</pre>
 */
public final class RiskDetector {

    public static final int RISK_DETECTED = 1;
    public static final int RISK_CLEAN = 0;
    public static final int RISK_ERROR = -1;

    static {
        System.loadLibrary("envscan");
    }

    private RiskDetector() {
    }

    /* =====================================================================
     * Batch & Indexed Inspection APIs
     * ===================================================================== */
    public static native int nativeGetCheckCount();
    public static native String nativeGetCheckName(int checkId);
    public static native String nativeGetCheckCategory(int checkId);
    public static native String nativeGetCheckVendors(int checkId);
    public static native int nativeRunCheckById(int checkId);
    public static native int nativeRunCheckByName(String checkName);
    public static native int[] nativeRunAllNativeChecks();

    /**
     * Runs all 74 native C checks plus 7 Android JNI framework checks and returns a JSON report.
     *
     * @param androidContext Android {@code android.content.Context} instance (or {@code null} in CLI/JVM tests)
     * @return Full JSON report containing {@code native_checks}, {@code jni_checks}, and {@code summary}
     */
    public static native String nativeRunAllChecksJson(Object androidContext);

    /* =====================================================================
     * Android JNI Framework Reflection Checks (7)
     * ===================================================================== */
    public static native int nativeCheckJavaDebuggerConnected();
    public static native int nativeCheckJavaStackTraceHooks();
    public static native int nativeCheckJavaPmsProxyAndClassLoader(Object androidContext);
    public static native int nativeCheckJavaSettingsAdbAndDevMode(Object androidContext);
    public static native int nativeCheckJavaVpnAndHttpProxy(Object androidContext);
    public static native int nativeCheckJavaAccessibilityAndMockLocation(Object androidContext);
    public static native int nativeCheckJavaSensorListAnomaly(Object androidContext);

    /* =====================================================================
     * 01_root_and_boot (11)
     * ===================================================================== */
    public static native int nativeCheckSuStandardPaths();
    public static native int nativeCheckSuCustomRomBackdoors();
    public static native int nativeCheckFaccessatDirectSyscall();
    public static native int nativeCheckMagiskMountinfo();
    public static native int nativeCheckMagiskProcMaps();
    public static native int nativeCheckSystemPartitionRw();
    public static native int nativeCheckSelinuxPermissiveOrDisabled();
    public static native int nativeCheckRoDebuggableAndTestKeys();
    public static native int nativeCheckBootloaderVerifiedBootState();
    public static native int nativeCheckOemUnlockAllowed();
    public static native int nativeCheckRootHookManagerPackages();

    /* =====================================================================
     * 02_debugger_and_trace (13)
     * ===================================================================== */
    public static native int nativeCheckProcStatusTracerpid();
    public static native int nativeCheckTaskStatTracingStop();
    public static native int nativeCheckProcWchanPtraceStop();
    public static native int nativeCheckElfDtDebugRdebug();
    public static native int nativeCheckAtraceFtraceEnabled();
    public static native int nativeCheckUsbDebuggingEnabled();
    public static native int nativeCheckTcpAdbPort();
    public static native int nativeCheckParentProcessDebugger();
    public static native int nativeCheckPtraceTracemeOccupied();
    public static native int nativeCheckJdwpDebuggerActive();
    public static native int nativeCheckDebuggerTimingAnomaly();
    public static native int nativeCheckArtMethodTracingActive();
    public static native int nativeCheckSigactionHandlerHook();

    /* =====================================================================
     * 03_hook_and_inject (18)
     * ===================================================================== */
    public static native int nativeCheckXposedProcMaps();
    public static native int nativeCheckEdxposedRiruFiles();
    public static native int nativeCheckSubstrateProcMaps();
    public static native int nativeCheckBytehookDobbyMaps();
    public static native int nativeCheckFridaProcMaps();
    public static native int nativeCheckFridaTaskThreads();
    public static native int nativeCheckFridaServerPort();
    public static native int nativeCheckProcFdSuspiciousLinks();
    public static native int nativeCheckSystemLibPathRegex();
    public static native int nativeCheckDalvikVmLibTamper();
    public static native int nativeCheckArm64InlineHookPrologue();
    public static native int nativeCheckProcMemInotifyAccess();
    public static native int nativeCheckBlackdexAndLsphookerMaps();
    public static native int nativeCheckElfTextSegmentCrc();
    public static native int nativeCheckSolistMapsMismatch();
    public static native int nativeCheckPmsHookAndSigkiller();
    public static native int nativeCheckRwxAnonymousOrDeletedExecMaps();
    public static native int nativeCheckSandhookPineEpicMaps();

    /* =====================================================================
     * 04_emulator_and_abi (18)
     * ===================================================================== */
    public static native int nativeCheckQemuDevicePipes();
    public static native int nativeCheckQemuTtyGoldfishDriver();
    public static native int nativeCheckQemuSystemProperties();
    public static native int nativeCheckNoxEmulatorArtifacts();
    public static native int nativeCheckBluestacksArtifacts();
    public static native int nativeCheckVphonegagaVirtualPhone();
    public static native int nativeCheckX86HoudiniEmulationFiles();
    public static native int nativeCheckSystemElfMachineMismatch();
    public static native int nativeCheckRawDevPropertiesEmulator();
    public static native int nativeCheckCpuFreqAndHypervisor();
    public static native int nativeCheckEmulatorBuildFingerprint();
    public static native int nativeCheckBogusWlanMacAddress();
    public static native int nativeCheckUnameKernelArchAndRelease();
    public static native int nativeCheckCloudPhoneRockchipBoard();
    public static native int nativeCheckBogusDeviceSerialUuid();
    public static native int nativeCheckEglGlRendererVirtualGpu();
    public static native int nativeCheckBasebandRilMissingOrVirtual();
    public static native int nativeCheckHardwareSensorsMissingOrVirtual();

    /* =====================================================================
     * 05_virtual_and_sandbox (6)
     * ===================================================================== */
    public static native int nativeCheckMultiUserDualOpen();
    public static native int nativeCheckVirtualAppSandboxPath();
    public static native int nativeCheckContainerInitProc1();
    public static native int nativeCheckYunosAndKnoxEnv();
    public static native int nativeCheckInstrumentationAndClassloaderTamper();
    public static native int nativeCheckSelfCgroupAndOverlayMounts();

    /* =====================================================================
     * 06_network_and_device_fraud (8)
     * ===================================================================== */
    public static native int nativeCheckVpnTunnelInterface();
    public static native int nativeCheckHttpWifiProxy();
    public static native int nativeCheckMockLocationEnabled();
    public static native int nativeCheckGameCheatPlugin();
    public static native int nativeCheckScreenSharingDisplay();
    public static native int nativeCheckUserMitmCaCertificates();
    public static native int nativeCheckActiveCallFraudState();
    public static native int nativeCheckAccessibilityUiautomatorHijack();
}
