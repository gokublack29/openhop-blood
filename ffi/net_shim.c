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

typedef SOCKET oh_sock_t;
#define OH_INVALID_SOCK INVALID_SOCKET
#define oh_close_raw(s) closesocket(s)
#define oh_shutdown_raw(s) shutdown((s), SD_SEND)
#define OH_SEND_FLAGS 0

static int oh_net_ready = 0;

int32_t oh_net_init(void) {
    if (oh_net_ready) {
        return 0;
    }
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        return -1;
    }
    oh_net_ready = 1;
    return 0;
}

static void oh_set_nonblock(oh_sock_t s, int on) {
    u_long mode = on ? 1UL : 0UL;
    ioctlsocket(s, FIONBIO, &mode);
}

static int oh_connect_in_progress(void) {
    int err = WSAGetLastError();
    return err == WSAEWOULDBLOCK || err == WSAEINPROGRESS;
}

static void oh_apply_nosigpipe(oh_sock_t s) {
    (void)s;
}

static void oh_apply_listen_opts(oh_sock_t s) {
    BOOL exclusive = TRUE;
    setsockopt(s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char *)&exclusive, sizeof(exclusive));
}

int32_t oh_set_keepalive(uint64_t handle, uint32_t idle_ms, uint32_t interval_ms) {
    if (handle == 0) {
        return -1;
    }
    oh_sock_t s = (oh_sock_t)(handle - 1ULL);
    BOOL on = TRUE;
    setsockopt(s, SOL_SOCKET, SO_KEEPALIVE, (const char *)&on, sizeof(on));
    struct tcp_keepalive ka;
    ka.onoff = 1;
    ka.keepalivetime = idle_ms;
    ka.keepaliveinterval = interval_ms;
    DWORD out_bytes = 0;
    return WSAIoctl(s, SIO_KEEPALIVE_VALS, &ka, sizeof(ka), NULL, 0, &out_bytes, NULL, NULL) == 0 ? 0 : -1;
}

static int oh_wait_writable(oh_sock_t s, uint32_t timeout_ms) {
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
    return (sel > 0 && FD_ISSET(s, &wfds)) ? 1 : 0;
}

static int oh_wait_readable(oh_sock_t s, uint32_t timeout_ms) {
    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(s, &rfds);
    struct timeval tv;
    tv.tv_sec = (long)(timeout_ms / 1000U);
    tv.tv_usec = (long)((timeout_ms % 1000U) * 1000U);
    return select(0, &rfds, NULL, NULL, &tv);
}

int32_t oh_poll_pair(uint64_t a_handle, uint64_t b_handle, uint32_t timeout_ms) {
    if (a_handle == 0 || b_handle == 0) {
        return -1;
    }
    oh_sock_t a = (oh_sock_t)(a_handle - 1ULL);
    oh_sock_t b = (oh_sock_t)(b_handle - 1ULL);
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

#else
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

typedef int oh_sock_t;
#define OH_INVALID_SOCK (-1)
#define oh_close_raw(s) close(s)
#define oh_shutdown_raw(s) shutdown((s), SHUT_WR)
#ifdef MSG_NOSIGNAL
#define OH_SEND_FLAGS MSG_NOSIGNAL
#else
#define OH_SEND_FLAGS 0
#endif

int32_t oh_net_init(void) {
    return 0;
}

static void oh_set_nonblock(oh_sock_t s, int on) {
    int flags = fcntl(s, F_GETFL, 0);
    if (flags < 0) {
        return;
    }
    if (on) {
        fcntl(s, F_SETFL, flags | O_NONBLOCK);
    } else {
        fcntl(s, F_SETFL, flags & ~O_NONBLOCK);
    }
}

static int oh_connect_in_progress(void) {
    return errno == EINPROGRESS || errno == EWOULDBLOCK || errno == EAGAIN;
}

static void oh_apply_nosigpipe(oh_sock_t s) {
#ifdef SO_NOSIGPIPE
    int on = 1;
    setsockopt(s, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof(on));
#else
    (void)s;
#endif
}

static void oh_apply_listen_opts(oh_sock_t s) {
    int reuse = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
}

int32_t oh_set_keepalive(uint64_t handle, uint32_t idle_ms, uint32_t interval_ms) {
    if (handle == 0) {
        return -1;
    }
    oh_sock_t s = (oh_sock_t)(handle - 1ULL);
    int on = 1;
    if (setsockopt(s, SOL_SOCKET, SO_KEEPALIVE, &on, sizeof(on)) != 0) {
        return -1;
    }
    int idle_s = (int)(idle_ms / 1000U);
    int intvl_s = (int)(interval_ms / 1000U);
    if (idle_s < 1) {
        idle_s = 1;
    }
    if (intvl_s < 1) {
        intvl_s = 1;
    }
#if defined(TCP_KEEPIDLE)
    setsockopt(s, IPPROTO_TCP, TCP_KEEPIDLE, &idle_s, sizeof(idle_s));
#elif defined(TCP_KEEPALIVE)
    setsockopt(s, IPPROTO_TCP, TCP_KEEPALIVE, &idle_s, sizeof(idle_s));
#endif
#ifdef TCP_KEEPINTVL
    setsockopt(s, IPPROTO_TCP, TCP_KEEPINTVL, &intvl_s, sizeof(intvl_s));
#endif
#ifdef TCP_KEEPCNT
    int cnt = 5;
    setsockopt(s, IPPROTO_TCP, TCP_KEEPCNT, &cnt, sizeof(cnt));
#endif
    return 0;
}

static int oh_wait_writable(oh_sock_t s, uint32_t timeout_ms) {
    struct pollfd pfd;
    pfd.fd = s;
    pfd.events = POLLOUT;
    pfd.revents = 0;
    int rc = poll(&pfd, 1, (int)timeout_ms);
    return (rc > 0 && (pfd.revents & POLLOUT)) ? 1 : 0;
}

static int oh_wait_readable(oh_sock_t s, uint32_t timeout_ms) {
    struct pollfd pfd;
    pfd.fd = s;
    pfd.events = POLLIN;
    pfd.revents = 0;
    return poll(&pfd, 1, (int)timeout_ms);
}

int32_t oh_poll_pair(uint64_t a_handle, uint64_t b_handle, uint32_t timeout_ms) {
    if (a_handle == 0 || b_handle == 0) {
        return -1;
    }
    struct pollfd pfds[2];
    pfds[0].fd = (oh_sock_t)(a_handle - 1ULL);
    pfds[0].events = POLLIN;
    pfds[0].revents = 0;
    pfds[1].fd = (oh_sock_t)(b_handle - 1ULL);
    pfds[1].events = POLLIN;
    pfds[1].revents = 0;
    int rc = poll(pfds, 2, (int)timeout_ms);
    if (rc < 0) {
        return -1;
    }
    if (rc == 0) {
        return 0;
    }
    if ((pfds[0].revents & POLLNVAL) || (pfds[1].revents & POLLNVAL)) {
        return -1;
    }
    int32_t mask = 0;
    if (pfds[0].revents & (POLLIN | POLLHUP | POLLERR)) {
        mask |= 1;
    }
    if (pfds[1].revents & (POLLIN | POLLHUP | POLLERR)) {
        mask |= 2;
    }
    return mask;
}
#endif

uint64_t oh_listen_loopback(uint16_t port) {
    if (oh_net_init() != 0) {
        return 0;
    }
    oh_sock_t s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == OH_INVALID_SOCK) {
        return 0;
    }
    oh_apply_listen_opts(s);
    oh_apply_nosigpipe(s);
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(s, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        oh_close_raw(s);
        return 0;
    }
    if (listen(s, 64) != 0) {
        oh_close_raw(s);
        return 0;
    }
    return (uint64_t)s + 1ULL;
}

uint64_t oh_accept(uint64_t listen_handle) {
    if (listen_handle == 0) {
        return 0;
    }
    oh_sock_t s = accept((oh_sock_t)(listen_handle - 1ULL), NULL, NULL);
    if (s == OH_INVALID_SOCK) {
        return 0;
    }
    oh_apply_nosigpipe(s);
    return (uint64_t)s + 1ULL;
}

uint64_t oh_connect_timeout(const uint8_t *host_ptr, size_t host_len, uint16_t port, uint32_t timeout_ms) {
    if (oh_net_init() != 0 || host_ptr == NULL || host_len == 0 || host_len > 253) {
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

    oh_sock_t connected = OH_INVALID_SOCK;
    for (struct addrinfo *it = res; it != NULL; it = it->ai_next) {
        oh_sock_t s = socket(it->ai_family, it->ai_socktype, it->ai_protocol);
        if (s == OH_INVALID_SOCK) {
            continue;
        }
        oh_apply_nosigpipe(s);
        oh_set_nonblock(s, 1);
        int rc = connect(s, it->ai_addr, (socklen_t)it->ai_addrlen);
        if (rc == 0) {
            oh_set_nonblock(s, 0);
            connected = s;
            break;
        }
        if (oh_connect_in_progress() && oh_wait_writable(s, timeout_ms)) {
            int so_err = 0;
            socklen_t so_len = (socklen_t)sizeof(so_err);
            if (getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&so_err, &so_len) == 0 && so_err == 0) {
                oh_set_nonblock(s, 0);
                connected = s;
                break;
            }
        }
        oh_close_raw(s);
    }
    freeaddrinfo(res);
    if (connected == OH_INVALID_SOCK) {
        return 0;
    }
    return (uint64_t)connected + 1ULL;
}

int64_t oh_send_all(uint64_t handle, const uint8_t *data, size_t len) {
    if (handle == 0 || (data == NULL && len > 0)) {
        return -1;
    }
    oh_sock_t s = (oh_sock_t)(handle - 1ULL);
    size_t sent_total = 0;
    while (sent_total < len) {
        size_t chunk = len - sent_total;
        if (chunk > 65536) {
            chunk = 65536;
        }
        long n = (long)send(s, (const char *)(data + sent_total), (int)chunk, OH_SEND_FLAGS);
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
    oh_sock_t s = (oh_sock_t)(handle - 1ULL);
    if (timeout_ms > 0) {
        int sel = oh_wait_readable(s, timeout_ms);
        if (sel == 0) {
            return -2;
        }
        if (sel < 0) {
            return -1;
        }
    }
    long n = (long)recv(s, (char *)buf, (int)(cap > 65536 ? 65536 : cap), 0);
    if (n < 0) {
        return -1;
    }
    return (int64_t)n;
}

int32_t oh_shutdown_wr(uint64_t handle) {
    if (handle == 0) {
        return -1;
    }
    return oh_shutdown_raw((oh_sock_t)(handle - 1ULL)) == 0 ? 0 : -1;
}

void oh_close(uint64_t handle) {
    if (handle != 0) {
        oh_close_raw((oh_sock_t)(handle - 1ULL));
    }
}
