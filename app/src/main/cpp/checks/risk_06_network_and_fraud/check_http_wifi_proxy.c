#include "risk_checks.h"
#include <stddef.h>
#include <stdlib.h>

/*
 * Detection Point 48: HTTP / Wi-Fi packet-capture proxy environment & system properties
 * Vendors:
 *   - 01_梆梆加固 (libbangcle_risk.so): HTTP_PROXY / is_http_proxy
 *   - 03_娜迦加固 (libnllvm.so & libxloader.so): http.proxyHost, http.proxyPort, "WiFi proxy"
 */
int check_http_wifi_proxy(void)
{
    static const char *const proxy_envs[] = {
        "http_proxy",
        "https_proxy",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY"
    };
    static const char *const proxy_props[] = {
        "http.proxyHost",
        "https.proxyHost",
        "net.gprs.http-proxy"
    };
    char val[128];
    size_t i;

    for (i = 0; i < sizeof(proxy_envs) / sizeof(proxy_envs[0]); ++i) {
        const char *ev = getenv(proxy_envs[i]);
        if (ev != NULL && ev[0] != '\0') {
            return RISK_DETECTED;
        }
    }

    for (i = 0; i < sizeof(proxy_props) / sizeof(proxy_props[0]); ++i) {
        RISK_GET_PROP(proxy_props[i], val, sizeof(val));
        if (val[0] != '\0') {
            return RISK_DETECTED;
        }
    }

    RISK_GET_PROP("http.proxyPort", val, sizeof(val));
    if (val[0] != '\0' && atoi(val) > 0) {
        return RISK_DETECTED;
    }

    return RISK_CLEAN;
}
