#include "risk_checks.h"
#include <ctype.h>
#include <stdint.h>

/*
 * Detection Point 72: Virtual GPU / software OpenGL ES renderer probe
 * Mechanism:
 *   1) Checks ro.hardware.egl / ro.kernel.qemu.gles system properties
 *   2) Dynamically loads libEGL.so + libGLESv2.so, creates an offscreen 1x1 EGL
 *      Pbuffer context (works headless without GLSurfaceView), and queries:
 *        - eglQueryString(dpy, EGL_VENDOR / EGL_EXTENSIONS)
 *        - glGetString(GL_VENDOR / GL_RENDERER / GL_VERSION)
 *        - glGetStringi(GL_EXTENSIONS, i)
 *      Flagging SwiftShader, llvmpipe, softpipe, virgl, Mesa, Android Emulator
 *      OpenGL ES Translator, VMware/SVGA3D, VirtualBox/Chromium, BlueStacks, Nox.
 */
int check_egl_gl_renderer_virtual_gpu(void)
{
    typedef void *risk_egl_display_t;
    typedef void *risk_egl_config_t;
    typedef void *risk_egl_surface_t;
    typedef void *risk_egl_context_t;
    typedef unsigned int risk_egl_bool_t;
    typedef int risk_egl_int_t;

    typedef risk_egl_display_t (*fn_eglGetDisplay)(void *);
    typedef risk_egl_bool_t (*fn_eglInitialize)(risk_egl_display_t, risk_egl_int_t *, risk_egl_int_t *);
    typedef risk_egl_bool_t (*fn_eglChooseConfig)(risk_egl_display_t, const risk_egl_int_t *, risk_egl_config_t *, risk_egl_int_t, risk_egl_int_t *);
    typedef risk_egl_surface_t (*fn_eglCreatePbufferSurface)(risk_egl_display_t, risk_egl_config_t, const risk_egl_int_t *);
    typedef risk_egl_context_t (*fn_eglCreateContext)(risk_egl_display_t, risk_egl_config_t, risk_egl_context_t, const risk_egl_int_t *);
    typedef risk_egl_bool_t (*fn_eglMakeCurrent)(risk_egl_display_t, risk_egl_surface_t, risk_egl_surface_t, risk_egl_context_t);
    typedef const char *(*fn_eglQueryString)(risk_egl_display_t, risk_egl_int_t);
    typedef risk_egl_context_t (*fn_eglGetCurrentContext)(void);
    typedef risk_egl_display_t (*fn_eglGetCurrentDisplay)(void);
    typedef risk_egl_surface_t (*fn_eglGetCurrentSurface)(risk_egl_int_t);
    typedef risk_egl_bool_t (*fn_eglDestroySurface)(risk_egl_display_t, risk_egl_surface_t);
    typedef risk_egl_bool_t (*fn_eglDestroyContext)(risk_egl_display_t, risk_egl_context_t);

    typedef const unsigned char *(*fn_glGetString)(unsigned int);
    typedef void (*fn_glGetIntegerv)(unsigned int, int *);
    typedef const unsigned char *(*fn_glGetStringi)(unsigned int, unsigned int);

    static const char *const bad_gpu_tokens[] = {
        "swiftshader",
        "llvmpipe",
        "softpipe",
        "virgl",
        "opengl es translator",
        "android emulator",
        "vmware",
        "svga3d",
        "vbox",
        "virtualbox",
        "bluestacks",
        "bignox",
        "genymotion",
        "mesa",
        "software rasterizer"
    };

    char prop[128];
    void *egl_lib;
    void *gles_lib;
    fn_eglGetDisplay p_eglGetDisplay = (fn_eglGetDisplay)0;
    fn_eglInitialize p_eglInitialize = (fn_eglInitialize)0;
    fn_eglChooseConfig p_eglChooseConfig = (fn_eglChooseConfig)0;
    fn_eglCreatePbufferSurface p_eglCreatePbufferSurface = (fn_eglCreatePbufferSurface)0;
    fn_eglCreateContext p_eglCreateContext = (fn_eglCreateContext)0;
    fn_eglMakeCurrent p_eglMakeCurrent = (fn_eglMakeCurrent)0;
    fn_eglQueryString p_eglQueryString = (fn_eglQueryString)0;
    fn_eglGetCurrentContext p_eglGetCurrentContext = (fn_eglGetCurrentContext)0;
    fn_eglGetCurrentDisplay p_eglGetCurrentDisplay = (fn_eglGetCurrentDisplay)0;
    fn_eglGetCurrentSurface p_eglGetCurrentSurface = (fn_eglGetCurrentSurface)0;
    fn_eglDestroySurface p_eglDestroySurface = (fn_eglDestroySurface)0;
    fn_eglDestroyContext p_eglDestroyContext = (fn_eglDestroyContext)0;
    fn_glGetString p_glGetString = (fn_glGetString)0;
    fn_glGetIntegerv p_glGetIntegerv = (fn_glGetIntegerv)0;
    fn_glGetStringi p_glGetStringi = (fn_glGetStringi)0;
    void *sym;
    risk_egl_display_t dpy;
    risk_egl_display_t prev_dpy = NULL;
    risk_egl_surface_t prev_draw = NULL;
    risk_egl_surface_t prev_read = NULL;
    risk_egl_context_t prev_ctx = NULL;
    risk_egl_config_t cfg = NULL;
    risk_egl_surface_t surf = NULL;
    risk_egl_context_t ctx = NULL;
    risk_egl_int_t num_cfg = 0;
    int created_temp_ctx = 0;
    int detected = RISK_CLEAN;

    RISK_GET_PROP("ro.hardware.egl", prop, sizeof(prop));
    if (prop[0] != '\0' &&
        (strstr(prop, "swiftshader") != NULL || strstr(prop, "emulation") != NULL ||
         strstr(prop, "mesa") != NULL)) {
        return RISK_DETECTED;
    }
    RISK_GET_PROP("ro.kernel.qemu.gles", prop, sizeof(prop));
    if (prop[0] != '\0' && strcmp(prop, "0") != 0) {
        return RISK_DETECTED;
    }

    egl_lib = dlopen("libEGL.so", RTLD_LAZY);
    gles_lib = dlopen("libGLESv2.so", RTLD_LAZY);
    if (egl_lib == NULL || gles_lib == NULL) {
        if (egl_lib != NULL) {
            dlclose(egl_lib);
        }
        if (gles_lib != NULL) {
            dlclose(gles_lib);
        }
        return RISK_ERROR;
    }

    sym = dlsym(egl_lib, "eglGetDisplay"); memcpy(&p_eglGetDisplay, &sym, sizeof(sym));
    sym = dlsym(egl_lib, "eglInitialize"); memcpy(&p_eglInitialize, &sym, sizeof(sym));
    sym = dlsym(egl_lib, "eglChooseConfig"); memcpy(&p_eglChooseConfig, &sym, sizeof(sym));
    sym = dlsym(egl_lib, "eglCreatePbufferSurface"); memcpy(&p_eglCreatePbufferSurface, &sym, sizeof(sym));
    sym = dlsym(egl_lib, "eglCreateContext"); memcpy(&p_eglCreateContext, &sym, sizeof(sym));
    sym = dlsym(egl_lib, "eglMakeCurrent"); memcpy(&p_eglMakeCurrent, &sym, sizeof(sym));
    sym = dlsym(egl_lib, "eglQueryString"); memcpy(&p_eglQueryString, &sym, sizeof(sym));
    sym = dlsym(egl_lib, "eglGetCurrentContext"); memcpy(&p_eglGetCurrentContext, &sym, sizeof(sym));
    sym = dlsym(egl_lib, "eglGetCurrentDisplay"); memcpy(&p_eglGetCurrentDisplay, &sym, sizeof(sym));
    sym = dlsym(egl_lib, "eglGetCurrentSurface"); memcpy(&p_eglGetCurrentSurface, &sym, sizeof(sym));
    sym = dlsym(egl_lib, "eglDestroySurface"); memcpy(&p_eglDestroySurface, &sym, sizeof(sym));
    sym = dlsym(egl_lib, "eglDestroyContext"); memcpy(&p_eglDestroyContext, &sym, sizeof(sym));

    sym = dlsym(gles_lib, "glGetString"); memcpy(&p_glGetString, &sym, sizeof(sym));
    sym = dlsym(gles_lib, "glGetIntegerv"); memcpy(&p_glGetIntegerv, &sym, sizeof(sym));
    sym = dlsym(gles_lib, "glGetStringi"); memcpy(&p_glGetStringi, &sym, sizeof(sym));

    if (p_eglGetDisplay == NULL || p_eglInitialize == NULL || p_eglQueryString == NULL ||
        p_glGetString == NULL) {
        dlclose(gles_lib);
        dlclose(egl_lib);
        return RISK_ERROR;
    }

    dpy = p_eglGetDisplay((void *)0); /* EGL_DEFAULT_DISPLAY */
    if (dpy == NULL || !p_eglInitialize(dpy, NULL, NULL)) {
        dlclose(gles_lib);
        dlclose(egl_lib);
        return RISK_ERROR;
    }

    /* Inspect EGL_VENDOR (0x3053) & EGL_EXTENSIONS (0x3055) via eglQueryString */
    {
        static const risk_egl_int_t egl_names[2] = { 0x3053, 0x3055 };
        size_t q;
        for (q = 0; q < 2U && detected == RISK_CLEAN; ++q) {
            const char *estr = p_eglQueryString(dpy, egl_names[q]);
            if (estr != NULL) {
                char lower[512];
                size_t k;
                for (k = 0; estr[k] != '\0' && k + 1U < sizeof(lower); ++k) {
                    lower[k] = (char)tolower((unsigned char)estr[k]);
                }
                lower[k] = '\0';
                for (k = 0; k < sizeof(bad_gpu_tokens) / sizeof(bad_gpu_tokens[0]); ++k) {
                    if (strstr(lower, bad_gpu_tokens[k]) != NULL) {
                        detected = RISK_DETECTED;
                        break;
                    }
                }
            }
        }
    }

    if (detected == RISK_CLEAN && p_eglGetCurrentContext != NULL) {
        prev_ctx = p_eglGetCurrentContext();
        if (prev_ctx != NULL && p_eglGetCurrentDisplay != NULL && p_eglGetCurrentSurface != NULL) {
            prev_dpy = p_eglGetCurrentDisplay();
            prev_draw = p_eglGetCurrentSurface(0x3059); /* EGL_DRAW */
            prev_read = p_eglGetCurrentSurface(0x305A); /* EGL_READ */
        }
    }

    if (detected == RISK_CLEAN && prev_ctx == NULL &&
        p_eglChooseConfig != NULL && p_eglCreatePbufferSurface != NULL &&
        p_eglCreateContext != NULL && p_eglMakeCurrent != NULL) {
        /* EGL_SURFACE_TYPE=PBUFFER(1), EGL_RENDERABLE_TYPE=OPENGL_ES2_BIT(4), EGL_NONE=0x3038 */
        static const risk_egl_int_t cfg_attrs[] = {
            0x3033, 0x0001,
            0x3040, 0x0004,
            0x3038
        };
        static const risk_egl_int_t pbuf_attrs[] = {
            0x3057, 1, /* EGL_WIDTH */
            0x3056, 1, /* EGL_HEIGHT */
            0x3038
        };
        static const risk_egl_int_t ctx_attrs[] = {
            0x3098, 2, /* EGL_CONTEXT_CLIENT_VERSION = 2 */
            0x3038
        };
        if (p_eglChooseConfig(dpy, cfg_attrs, &cfg, 1, &num_cfg) && num_cfg > 0) {
            surf = p_eglCreatePbufferSurface(dpy, cfg, pbuf_attrs);
            ctx = p_eglCreateContext(dpy, cfg, NULL, ctx_attrs);
            if (surf != NULL && ctx != NULL && p_eglMakeCurrent(dpy, surf, surf, ctx)) {
                created_temp_ctx = 1;
            }
        }
    }

    if (detected == RISK_CLEAN && (prev_ctx != NULL || created_temp_ctx)) {
        /* GL_VENDOR=0x1F00, GL_RENDERER=0x1F01, GL_VERSION=0x1F02 */
        static const unsigned int gl_enums[3] = { 0x1F00U, 0x1F01U, 0x1F02U };
        size_t g;
        for (g = 0; g < 3U && detected == RISK_CLEAN; ++g) {
            const unsigned char *gs = p_glGetString(gl_enums[g]);
            if (gs != NULL) {
                char lower[512];
                size_t k;
                for (k = 0; gs[k] != '\0' && k + 1U < sizeof(lower); ++k) {
                    lower[k] = (char)tolower((unsigned char)gs[k]);
                }
                lower[k] = '\0';
                for (k = 0; k < sizeof(bad_gpu_tokens) / sizeof(bad_gpu_tokens[0]); ++k) {
                    if (strstr(lower, bad_gpu_tokens[k]) != NULL) {
                        detected = RISK_DETECTED;
                        break;
                    }
                }
            }
        }

        /* Also inspect indexed GL_EXTENSIONS (0x1F03) via glGetStringi (GL_NUM_EXTENSIONS=0x821D) */
        if (detected == RISK_CLEAN && p_glGetIntegerv != NULL && p_glGetStringi != NULL) {
            int num_ext = 0;
            int idx;
            p_glGetIntegerv(0x821DU, &num_ext);
            if (num_ext > 256) {
                num_ext = 256;
            }
            for (idx = 0; idx < num_ext && detected == RISK_CLEAN; ++idx) {
                const unsigned char *ext = p_glGetStringi(0x1F03U, (unsigned int)idx);
                if (ext != NULL &&
                    (strstr((const char *)ext, "ANDROID_emulator") != NULL ||
                     strstr((const char *)ext, "CHROMIUM") != NULL)) {
                    detected = RISK_DETECTED;
                    break;
                }
            }
        }
    }

    if (created_temp_ctx && p_eglMakeCurrent != NULL) {
        (void)p_eglMakeCurrent((prev_dpy != NULL) ? prev_dpy : dpy, prev_draw, prev_read, prev_ctx);
    }
    if (surf != NULL && p_eglDestroySurface != NULL) {
        (void)p_eglDestroySurface(dpy, surf);
    }
    if (ctx != NULL && p_eglDestroyContext != NULL) {
        (void)p_eglDestroyContext(dpy, ctx);
    }

    dlclose(gles_lib);
    dlclose(egl_lib);
    return detected;
}
