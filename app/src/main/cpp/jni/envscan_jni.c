/*
 * Unified Pure-C11 JNI Bridge for libenvscan.so
 * Links all 154 atomic single-file C detection points (80 core probes + 74 risk checks)
 * plus 7 JNI framework checks into a single native module.
 */

#include "core_probe_support.h"
#include "risk_checks.h"

#include <jni.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>

extern int risk_register_jni_methods(JNIEnv *env);

static int utf8_seq_len(const char *s, size_t n, size_t i, size_t *out_len)
{
    unsigned char c = (unsigned char)s[i];
    size_t k;
    size_t len;
    if (c < 0x80U) {
        *out_len = 1U;
        return 1;
    }
    if ((c & 0xE0U) == 0xC0U) len = 2U;
    else if ((c & 0xF0U) == 0xE0U) len = 3U;
    else if ((c & 0xF8U) == 0xF0U) len = 4U;
    else return 0;
    if (i + len > n) return 0;
    for (k = 1U; k < len; ++k) {
        if (((unsigned char)s[i + k] & 0xC0U) != 0x80U) {
            return 0;
        }
    }
    *out_len = len;
    return 1;
}

typedef struct {
    char *data;
    size_t len;
    size_t cap;
} JsonBuf;

static int jb_init(JsonBuf *b, size_t init_cap)
{
    b->data = (char *)malloc(init_cap);
    b->len = 0U;
    b->cap = (b->data != NULL) ? init_cap : 0U;
    if (b->data != NULL) {
        b->data[0] = '\0';
        return 1;
    }
    return 0;
}

static void jb_append_n(JsonBuf *b, const char *s, size_t n)
{
    if (b->data == NULL || s == NULL || n == 0U) {
        return;
    }
    if (b->len + n + 1U > b->cap) {
        size_t ncap = b->cap * 2U;
        char *nb;
        while (ncap < b->len + n + 1U) {
            ncap *= 2U;
        }
        nb = (char *)realloc(b->data, ncap);
        if (nb == NULL) {
            return;
        }
        b->data = nb;
        b->cap = ncap;
    }
    memcpy(b->data + b->len, s, n);
    b->len += n;
    b->data[b->len] = '\0';
}

static void jb_append(JsonBuf *b, const char *s)
{
    if (s != NULL) {
        jb_append_n(b, s, strlen(s));
    }
}

static void jb_append_escaped(JsonBuf *b, const char *s)
{
    size_t slen;
    size_t i = 0U;
    if (s == NULL) {
        return;
    }
    slen = strlen(s);
    while (i < slen) {
        size_t ulen = 0U;
        char c;
        if (!utf8_seq_len(s, slen, i, &ulen)) {
            jb_append_n(b, "?", 1U);
            ++i;
            continue;
        }
        if (ulen > 1U) {
            jb_append_n(b, s + i, ulen);
            i += ulen;
            continue;
        }
        c = s[i++];
        switch (c) {
            case '\\': jb_append_n(b, "\\\\", 2U); break;
            case '"':  jb_append_n(b, "\\\"", 2U); break;
            case '\n': jb_append_n(b, "\\n", 2U);  break;
            case '\r': jb_append_n(b, "\\r", 2U);  break;
            case '\t': jb_append_n(b, "\\t", 2U);  break;
            default:
                if ((unsigned char)c < 0x20U) {
                    char ubuf[8];
                    snprintf(ubuf, sizeof(ubuf), "\\u%04x", (unsigned int)(unsigned char)c);
                    jb_append_n(b, ubuf, 6U);
                } else {
                    jb_append_n(b, &c, 1U);
                }
                break;
        }
    }
}

static void jb_append_item(JsonBuf *b, const CoreNamedProbe *row)
{
    char detail[CP_DETAIL_CAP];
    int rc;
    const char *status = "PASS";

    cp_init_detail(detail, sizeof(detail));
    rc = row->fn(detail, sizeof(detail));

    if (strcmp(row->id, "selinux_iso") == 0) {
        int no_iso = (strstr(detail, "isolate se=-") != NULL || strstr(detail, "bind_fail") != NULL);
        int other_violation =
            (strstr(detail, "isolate secontext is not isolated_app") != NULL ||
             strstr(detail, "isolate uid not in isolated range") != NULL ||
             strstr(detail, "twin isolated_app with illegal uid") != NULL ||
             strstr(detail, "twin/isolate Seccomp=0") != NULL ||
             strstr(detail, "secontext su") != NULL);
        int nnp_only = (strstr(detail, "isolate NoNewPrivs=0") != NULL && !other_violation);
        if (no_iso) {
            cp_append(detail, sizeof(detail), "\n[EnvScan] :iso 隔离进程未就绪，无 isolated 域可比");
            status = "NA";
        } else if (nnp_only) {
            cp_append(detail, sizeof(detail), "\n[EnvScan] :iso 由 AMS 拉起，NoNewPrivs 不从 zygote 继承，记为备注");
            status = "PASS";
        } else {
            status = (rc == CP_HIT) ? "FAIL" : (rc == CP_NA ? "NA" : "PASS");
        }
    } else if ((strcmp(row->id, "iso_crc") == 0 ||
                strcmp(row->id, "twin_crc") == 0 ||
                strcmp(row->id, "crc_locality") == 0) &&
               (strstr(detail, "unavailable: empty") != NULL ||
                strstr(detail, "Location CRC map is empty") != NULL)) {
        cp_append(detail, sizeof(detail), "\n[EnvScan] iso/twin 快照为空，该侧 CRC 未实际比对");
        status = "NA";
    } else {
        status = (rc == CP_HIT) ? "FAIL" : (rc == CP_NA ? "NA" : "PASS");
    }

    jb_append(b, "{\"id\":\"");
    jb_append_escaped(b, row->id);
    jb_append(b, "\",\"group\":\"");
    jb_append_escaped(b, row->category);
    jb_append(b, "\",\"title\":\"");
    jb_append_escaped(b, row->title);
    jb_append(b, "\",\"status\":\"");
    jb_append(b, status);
    jb_append(b, "\",\"detail\":\"");
    jb_append_escaped(b, detail);
    jb_append(b, "\"}");
}

static void copy_jstr(JNIEnv *env, jstring s, char *out, size_t cap)
{
    const char *c;
    cp_init_detail(out, cap);
    if (s == NULL) {
        return;
    }
    c = (*env)->GetStringUTFChars(env, s, NULL);
    if (c != NULL) {
        cp_set_str(out, cap, c);
        (*env)->ReleaseStringUTFChars(env, s, c);
    }
}

static jbyteArray to_jbytes(JNIEnv *env, const char *data, size_t len)
{
    jbyteArray arr = (*env)->NewByteArray(env, (jsize)len);
    if (arr != NULL && len > 0U) {
        (*env)->SetByteArrayRegion(env, arr, 0, (jsize)len, (const jbyte *)data);
    }
    return arr;
}

JNIEXPORT jbyteArray JNICALL
Java_fk_envscan_NativeBridge_nativeScan(JNIEnv *env, jclass clazz)
{
    int n = 0;
    const CoreNamedProbe *rows = core_all_probes(&n);
    JsonBuf jb;
    int i;
    jbyteArray out;

    (void)clazz;
    if (!jb_init(&jb, 32768U)) {
        return NULL;
    }
    jb_append(&jb, "{\"items\":[");
    for (i = 0; i < n; ++i) {
        if (i > 0) jb_append_n(&jb, ",", 1U);
        jb_append_item(&jb, &rows[i]);
    }
    jb_append(&jb, "]}");
    out = to_jbytes(env, jb.data, jb.len);
    free(jb.data);
    return out;
}

JNIEXPORT jint JNICALL
Java_fk_envscan_NativeBridge_nativeProbeCount(JNIEnv *env, jclass clazz)
{
    int n = 0;
    (void)env;
    (void)clazz;
    (void)core_all_probes(&n);
    return (jint)n;
}

JNIEXPORT jstring JNICALL
Java_fk_envscan_NativeBridge_nativeProbeMeta(JNIEnv *env, jclass clazz, jint index)
{
    int n = 0;
    const CoreNamedProbe *rows = core_all_probes(&n);
    char meta[256];
    (void)clazz;
    if (index < 0 || index >= n) {
        return (*env)->NewStringUTF(env, "");
    }
    snprintf(meta, sizeof(meta), "%s\t%s", rows[index].id, rows[index].title);
    return (*env)->NewStringUTF(env, meta);
}

JNIEXPORT jbyteArray JNICALL
Java_fk_envscan_NativeBridge_nativeRunProbe(JNIEnv *env, jclass clazz, jint index)
{
    int n = 0;
    const CoreNamedProbe *rows = core_all_probes(&n);
    JsonBuf jb;
    jbyteArray out;

    (void)clazz;
    if (!jb_init(&jb, 2560U)) {
        return NULL;
    }
    if (index >= 0 && index < n) {
        jb_append_item(&jb, &rows[index]);
    } else {
        jb_append(&jb, "{}");
    }
    out = to_jbytes(env, jb.data, jb.len);
    free(jb.data);
    return out;
}

JNIEXPORT jint JNICALL
Java_fk_envscan_NativeBridge_nativeTracerPid(JNIEnv *env, jclass clazz)
{
    (void)env;
    (void)clazz;
    return (jint)cp_tracer_pid();
}

JNIEXPORT jstring JNICALL
Java_fk_envscan_NativeBridge_nativeIsoSnapshot(JNIEnv *env, jclass clazz)
{
    char buf[4096];
    (void)clazz;
    cp_iso_snapshot(buf, sizeof(buf));
    return (*env)->NewStringUTF(env, buf);
}

JNIEXPORT jstring JNICALL
Java_fk_envscan_NativeBridge_nativeCrcBlob(JNIEnv *env, jclass clazz)
{
    char buf[8192];
    (void)clazz;
    cp_crc_report(buf, sizeof(buf));
    return (*env)->NewStringUTF(env, buf);
}

JNIEXPORT void JNICALL
Java_fk_envscan_NativeBridge_nativeHardenIsolate(JNIEnv *env, jclass clazz)
{
    (void)env;
    (void)clazz;
    (void)prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
}

JNIEXPORT void JNICALL
Java_fk_envscan_NativeBridge_nativeSetProcCrc(JNIEnv *env, jclass clazz, jstring iso, jstring twin)
{
    char iso_buf[8192];
    char twin_buf[8192];
    (void)clazz;
    copy_jstr(env, iso, iso_buf, sizeof(iso_buf));
    copy_jstr(env, twin, twin_buf, sizeof(twin_buf));
    cp_set_proc_crc(iso_buf, twin_buf);
}

JNIEXPORT void JNICALL
Java_fk_envscan_NativeBridge_nativeSetIsolateSnap(JNIEnv *env, jclass clazz, jstring snap)
{
    char buf[4096];
    (void)clazz;
    copy_jstr(env, snap, buf, sizeof(buf));
    cp_set_isolate_snap(buf);
}

JNIEXPORT void JNICALL
Java_fk_envscan_NativeBridge_nativeSetJavaFindings(
    JNIEnv *env, jclass clazz,
    jboolean xposed_cls, jboolean lsposed_cls,
    jboolean magisk_pkg, jboolean ksu_pkg, jboolean lsp_pkg,
    jboolean stack_lsp, jboolean cl_lsp, jboolean dex_lsp, jboolean xp_meta,
    jstring pkgs)
{
    char pkgs_buf[1024];
    (void)clazz;
    copy_jstr(env, pkgs, pkgs_buf, sizeof(pkgs_buf));
    cp_set_java_findings(
        xposed_cls == JNI_TRUE, lsposed_cls == JNI_TRUE,
        magisk_pkg == JNI_TRUE, ksu_pkg == JNI_TRUE, lsp_pkg == JNI_TRUE,
        stack_lsp == JNI_TRUE, cl_lsp == JNI_TRUE, dex_lsp == JNI_TRUE, xp_meta == JNI_TRUE,
        pkgs_buf);
}

JNIEXPORT void JNICALL
Java_fk_envscan_NativeBridge_nativeSetAttest(
    JNIEnv *env, jclass clazz,
    jboolean tee_fail, jboolean aosp, jboolean keybox, jstring detail)
{
    char det_buf[1024];
    (void)clazz;
    copy_jstr(env, detail, det_buf, sizeof(det_buf));
    cp_set_attest_result(tee_fail == JNI_TRUE, aosp == JNI_TRUE, keybox == JNI_TRUE, det_buf);
}

static const JNINativeMethod g_bridge_methods[] = {
    { (char *)"nativeScan",            (char *)"()[B",                                   (void *)Java_fk_envscan_NativeBridge_nativeScan },
    { (char *)"nativeProbeCount",      (char *)"()I",                                    (void *)Java_fk_envscan_NativeBridge_nativeProbeCount },
    { (char *)"nativeProbeMeta",       (char *)"(I)Ljava/lang/String;",                  (void *)Java_fk_envscan_NativeBridge_nativeProbeMeta },
    { (char *)"nativeRunProbe",        (char *)"(I)[B",                                  (void *)Java_fk_envscan_NativeBridge_nativeRunProbe },
    { (char *)"nativeTracerPid",       (char *)"()I",                                    (void *)Java_fk_envscan_NativeBridge_nativeTracerPid },
    { (char *)"nativeIsoSnapshot",     (char *)"()Ljava/lang/String;",                   (void *)Java_fk_envscan_NativeBridge_nativeIsoSnapshot },
    { (char *)"nativeCrcBlob",         (char *)"()Ljava/lang/String;",                   (void *)Java_fk_envscan_NativeBridge_nativeCrcBlob },
    { (char *)"nativeHardenIsolate",   (char *)"()V",                                    (void *)Java_fk_envscan_NativeBridge_nativeHardenIsolate },
    { (char *)"nativeSetProcCrc",      (char *)"(Ljava/lang/String;Ljava/lang/String;)V",(void *)Java_fk_envscan_NativeBridge_nativeSetProcCrc },
    { (char *)"nativeSetIsolateSnap",  (char *)"(Ljava/lang/String;)V",                  (void *)Java_fk_envscan_NativeBridge_nativeSetIsolateSnap },
    { (char *)"nativeSetJavaFindings", (char *)"(ZZZZZZZZZLjava/lang/String;)V",         (void *)Java_fk_envscan_NativeBridge_nativeSetJavaFindings },
    { (char *)"nativeSetAttest",       (char *)"(ZZZLjava/lang/String;)V",               (void *)Java_fk_envscan_NativeBridge_nativeSetAttest }
};

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved)
{
    JNIEnv *env = NULL;
    jclass bridge_cls;

    (void)reserved;
    if ((*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6) != JNI_OK || env == NULL) {
        return JNI_ERR;
    }

    bridge_cls = (*env)->FindClass(env, "fk/envscan/NativeBridge");
    if (bridge_cls == NULL) {
        return JNI_ERR;
    }
    if ((*env)->RegisterNatives(
            env,
            bridge_cls,
            g_bridge_methods,
            (jint)(sizeof(g_bridge_methods) / sizeof(g_bridge_methods[0]))) < 0) {
        (*env)->DeleteLocalRef(env, bridge_cls);
        return JNI_ERR;
    }
    (*env)->DeleteLocalRef(env, bridge_cls);

    /* Register RiskDetector 74+7 checks in the same single libenvscan.so module */
    (void)risk_register_jni_methods(env);

    return JNI_VERSION_1_6;
}
