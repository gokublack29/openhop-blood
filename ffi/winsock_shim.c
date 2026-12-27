#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mstcpip.h>

static int oh_wsa_ready = 0;

int32_t oh_wsa_init(void) {
    if (oh_wsa_ready) {
        return 0;
    }
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        return -1;
    }
    oh_wsa_ready = 1;
    return 0;
}

uint64_t oh_listen_loopback(uint16_t port) {
    if (oh_wsa_init() != 0) {
        return 0;
    }
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) {
        return 0;
    }
    BOOL exclusive = TRUE;
    setsockopt(s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char *)&exclusive, sizeof(exclusive));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(s, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        closesocket(s);
        return 0;
    }
    if (listen(s, 64) != 0) {
        closesocket(s);
        return 0;
    }
    return (uint64_t)s + 1ULL;
}

uint64_t oh_accept(uint64_t listen_handle) {
    if (listen_handle == 0) {
        return 0;
    }
    SOCKET s = accept((SOCKET)(listen_handle - 1ULL), NULL, NULL);
    if (s == INVALID_SOCKET) {
        return 0;
    }
    return (uint64_t)s + 1ULL;
}

uint64_t oh_connect_timeout(const uint8_t *host_ptr, size_t host_len, uint16_t port, uint32_t timeout_ms) {
    if (oh_wsa_init() != 0 || host_ptr == NULL || host_len == 0 || host_len > 253) {
        return 0;
    }
    char host[256];
    memcpy(host, host_ptr, host_len);
    host[host_len] = '\0';
    char port_s[16];
    snprintf(port_s, sizeof(port_s), "%u", (unsigned)port);

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_family = AF_UNSPEC;

    struct addrinfo *res = NULL;
    if (getaddrinfo(host, port_s, &hints, &res) != 0) {
        return 0;
    }

    SOCKET connected = INVALID_SOCKET;
    for (struct addrinfo *it = res; it != NULL; it = it->ai_next) {
        SOCKET s = socket(it->ai_family, it->ai_socktype, it->ai_protocol);
        if (s == INVALID_SOCKET) {
            continue;
        }
        u_long nonblock = 1;
        ioctlsocket(s, FIONBIO, &nonblock);
        int rc = connect(s, it->ai_addr, (int)it->ai_addrlen);
        if (rc == 0) {
            nonblock = 0;
            ioctlsocket(s, FIONBIO, &nonblock);
            connected = s;
            break;
        }
        int err = WSAGetLastError();
        if (err == WSAEWOULDBLOCK || err == WSAEINPROGRESS) {
            fd_set wfds;
            fd_set efds;
            FD_ZERO(&wfds);
            FD_ZERO(&efds);
            FD_SET(s, &wfds);
            FD_SET(s, &efds);
            struct timeval tv;
            tv.tv_sec = (long)(timeout_ms / 1000U);
            tv.tv_usec = (long)((timeout_ms % 1000U) * 1000U);
            int sel = select(0, NULL, &wfds, &efds, &tv);
            if (sel > 0 && FD_ISSET(s, &wfds)) {
                int so_err = 0;
                int so_len = (int)sizeof(so_err);
                if (getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&so_err, &so_len) == 0 && so_err == 0) {
                    nonblock = 0;
                    ioctlsocket(s, FIONBIO, &nonblock);
                    connected = s;
                    break;
                }
            }
        }
        closesocket(s);
    }
    freeaddrinfo(res);
    if (connected == INVALID_SOCKET) {
        return 0;
    }
    return (uint64_t)connected + 1ULL;
}

int32_t oh_set_keepalive(uint64_t handle, uint32_t idle_ms, uint32_t interval_ms) {
    if (handle == 0) {
        return -1;
    }
    SOCKET s = (SOCKET)(handle - 1ULL);
    BOOL on = TRUE;
    setsockopt(s, SOL_SOCKET, SO_KEEPALIVE, (const char *)&on, sizeof(on));
    struct tcp_keepalive ka;
    ka.onoff = 1;
    ka.keepalivetime = idle_ms;
    ka.keepaliveinterval = interval_ms;
    DWORD out_bytes = 0;
    return WSAIoctl(s, SIO_KEEPALIVE_VALS, &ka, sizeof(ka), NULL, 0, &out_bytes, NULL, NULL) == 0 ? 0 : -1;
}

int64_t oh_send_all(uint64_t handle, const uint8_t *data, size_t len) {
    if (handle == 0 || (data == NULL && len > 0)) {
        return -1;
    }
    SOCKET s = (SOCKET)(handle - 1ULL);
    size_t sent_total = 0;
    while (sent_total < len) {
        size_t chunk = len - sent_total;
        if (chunk > 65536) {
            chunk = 65536;
        }
        int n = send(s, (const char *)(data + sent_total), (int)chunk, 0);
        if (n <= 0) {
            return -1;
        }
        sent_total += (size_t)n;
    }
    return (int64_t)sent_total;
}

int64_t oh_recv_once(uint64_t handle, uint8_t *buf, size_t cap, uint32_t timeout_ms) {
    if (handle == 0 || buf == NULL || cap == 0) {
        return -1;
    }
    SOCKET s = (SOCKET)(handle - 1ULL);
    if (timeout_ms > 0) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(s, &rfds);
        struct timeval tv;
        tv.tv_sec = (long)(timeout_ms / 1000U);
        tv.tv_usec = (long)((timeout_ms % 1000U) * 1000U);
        int sel = select(0, &rfds, NULL, NULL, &tv);
        if (sel == 0) {
            return -2;
        }
        if (sel < 0) {
            return -1;
        }
    }
    int n = recv(s, (char *)buf, (int)(cap > 65536 ? 65536 : cap), 0);
    if (n < 0) {
        return -1;
    }
    return (int64_t)n;
}

int32_t oh_poll_pair(uint64_t a_handle, uint64_t b_handle, uint32_t timeout_ms) {
    if (a_handle == 0 || b_handle == 0) {
        return -1;
    }
    SOCKET a = (SOCKET)(a_handle - 1ULL);
    SOCKET b = (SOCKET)(b_handle - 1ULL);
    fd_set rfds;
    fd_set efds;
    FD_ZERO(&rfds);
    FD_ZERO(&efds);
    FD_SET(a, &rfds);
    FD_SET(b, &rfds);
    FD_SET(a, &efds);
    FD_SET(b, &efds);
    struct timeval tv;
    tv.tv_sec = (long)(timeout_ms / 1000U);
    tv.tv_usec = (long)((timeout_ms % 1000U) * 1000U);
    int sel = select(0, &rfds, NULL, &efds, &tv);
    if (sel < 0) {
        return -1;
    }
    if (sel == 0) {
        return 0;
    }
    if (FD_ISSET(a, &efds) || FD_ISSET(b, &efds)) {
        return -1;
    }
    int32_t mask = 0;
    if (FD_ISSET(a, &rfds)) {
        mask |= 1;
    }
    if (FD_ISSET(b, &rfds)) {
        mask |= 2;
    }
    return mask;
}

int32_t oh_shutdown_wr(uint64_t handle) {
    if (handle == 0) {
        return -1;
    }
    return shutdown((SOCKET)(handle - 1ULL), SD_SEND) == 0 ? 0 : -1;
}

void oh_close(uint64_t handle) {
    if (handle != 0) {
        closesocket((SOCKET)(handle - 1ULL));
    }
}
#endif
