#include "risk_checks.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>

/*
 * Detection Point 25: Frida server default listening TCP ports (27042 / 27043)
 * Vendors:
 *   - 01_梆梆加固 (libbangcle_risk.so): INJECT check
 *   - 03_娜迦加固 (libxloader.so): Frida active server probe
 */
int check_frida_server_port(void)
{
    static const unsigned short ports[] = { 27042U, 27043U };
    size_t i;
    int any_sock_ok = 0;

    for (i = 0; i < sizeof(ports) / sizeof(ports[0]); ++i) {
        int sock = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in addr;
        int flags;
        int rc;

        if (sock < 0) {
            continue;
        }
        any_sock_ok = 1;
        flags = fcntl(sock, F_GETFL, 0);
        if (flags >= 0) {
            (void)fcntl(sock, F_SETFL, flags | O_NONBLOCK);
        }

        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_port = htons(ports[i]);
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

        rc = connect(sock, (struct sockaddr *)&addr, (socklen_t)sizeof(addr));
        if (rc < 0 && errno != EINPROGRESS) {
            close(sock);
            continue;
        }

        {
            fd_set wfds;
            struct timeval tv;
            FD_ZERO(&wfds);
            FD_SET(sock, &wfds);
            tv.tv_sec = 0;
            tv.tv_usec = 15000; /* 15 ms non-blocking loopback probe */
            if (select(sock + 1, NULL, &wfds, NULL, &tv) > 0) {
                int so_err = -1;
                socklen_t err_len = (socklen_t)sizeof(so_err);
                struct sockaddr_in peer;
                socklen_t peer_len = (socklen_t)sizeof(peer);
                if (getsockopt(sock, SOL_SOCKET, SO_ERROR, &so_err, &err_len) == 0 &&
                    so_err == 0 &&
                    getpeername(sock, (struct sockaddr *)&peer, &peer_len) == 0) {
                    /* Send D-Bus SASL probe "\x00AUTH\r\n" expected by frida-server */
                    static const char dbus_probe[7] = {
                        '\0', 'A', 'U', 'T', 'H', '\r', '\n'
                    };
                    if (send(sock, dbus_probe, sizeof(dbus_probe), 0) ==
                        (ssize_t)sizeof(dbus_probe)) {
                        fd_set rfds;
                        struct timeval rtv;
                        FD_ZERO(&rfds);
                        FD_SET(sock, &rfds);
                        rtv.tv_sec = 0;
                        rtv.tv_usec = 25000;
                        if (select(sock + 1, &rfds, NULL, NULL, &rtv) > 0) {
                            char resp[64];
                            ssize_t rn = recv(sock, resp, sizeof(resp) - 1, 0);
                            if (rn > 0) {
                                resp[rn] = '\0';
                                if (strstr(resp, "REJECTED") != NULL) {
                                    close(sock);
                                    return RISK_DETECTED;
                                }
                            }
                        }
                    }
                }
            }
        }
        close(sock);
    }

    if (!any_sock_ok) {
        static const char *const tcp_tables[2] = { "/proc/net/tcp", "/proc/net/tcp6" };
        int opened_any = 0;
        for (i = 0; i < 2U; ++i) {
            FILE *fp = fopen(tcp_tables[i], "r");
            char line[512];
            if (fp == NULL) {
                continue;
            }
            opened_any = 1;
            while (fgets(line, (int)sizeof(line), fp) != NULL) {
                unsigned int local_port = 0U;
                unsigned int state = 0U;
                if (sscanf(line, " %*d: %*64[0-9A-Fa-f]:%X %*64[0-9A-Fa-f]:%*X %X",
                           &local_port, &state) == 2 &&
                    state == 0x0AU &&
                    (local_port == 27042U || local_port == 27043U)) {
                    fclose(fp);
                    return RISK_DETECTED;
                }
            }
            fclose(fp);
        }
        if (!opened_any) {
            return RISK_ERROR;
        }
    }

    return RISK_CLEAN;
}
