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
#include <windows.h>

typedef SOCKET oh_sock_t;
#define OH_INVALID_SOCK INVALID_SOCKET
#define oh_close_raw(s) closesocket(s)
#define oh_shutdown_raw(s) shutdown((s), SD_SEND)
#define OH_SEND_FLAGS 0

static volatile LONG oh_net_state = 0;

static uint64_t oh_now_ms(void) {
    return (uint64_t)GetTickCount64();
}

uint64_t oh_unix_seconds(void) {
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    ULARGE_INTEGER uli;
    uli.LowPart = ft.dwLowDateTime;
    uli.HighPart = ft.dwHighDateTime;
    const uint64_t EPOCH_DIFF = 116444736000000000ULL;
    if (uli.QuadPart < EPOCH_DIFF) {
        return 0;
    }
    return (uli.QuadPart - EPOCH_DIFF) / 10000000ULL;
}

int32_t oh_net_init(void) {
    if (InterlockedCompareExchange(&oh_net_state, 0, 0) == 2) {
        return 0;
    }
    if (InterlockedCompareExchange(&oh_net_state, 1, 0) == 0) {
        WSADATA wsa;
        if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
            InterlockedExchange(&oh_net_state, 0);
            return -1;
        }
        InterlockedExchange(&oh_net_state, 2);
        return 0;
    }
    while (InterlockedCompareExchange(&oh_net_state, 0, 0) == 1) {
        Sleep(1);
    }
    return InterlockedCompareExchange(&oh_net_state, 0, 0) == 2 ? 0 : -1;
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
    FD_ZERO(&wfds);
    FD_SET(s, &wfds);
    struct timeval tv;
    tv.tv_sec = (long)(timeout_ms / 1000U);
    tv.tv_usec = (long)((timeout_ms % 1000U) * 1000U);
    int sel = select(0, NULL, &wfds, NULL, &tv);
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

int32_t oh_poll_pair(uint64_t a_handle, uint64_t b_handle, uint32_t timeout_ms, int32_t watch_mask) {
    int watch_a = (watch_mask & 1) != 0 && a_handle != 0;
    int watch_b = (watch_mask & 2) != 0 && b_handle != 0;
    if (!watch_a && !watch_b) {
        return 0;
    }
    fd_set rfds;
    FD_ZERO(&rfds);
    oh_sock_t a = watch_a ? (oh_sock_t)(a_handle - 1ULL) : OH_INVALID_SOCK;
    oh_sock_t b = watch_b ? (oh_sock_t)(b_handle - 1ULL) : OH_INVALID_SOCK;
    if (watch_a) {
        FD_SET(a, &rfds);
    }
    if (watch_b) {
        FD_SET(b, &rfds);
    }
    struct timeval tv;
    tv.tv_sec = (long)(timeout_ms / 1000U);
    tv.tv_usec = (long)((timeout_ms % 1000U) * 1000U);
    int sel = select(0, &rfds, NULL, NULL, &tv);
    if (sel < 0) {
        return -1;
    }
    if (sel == 0) {
        return 0;
    }
    int32_t mask = 0;
    if (watch_a && FD_ISSET(a, &rfds)) {
        mask |= 1;
    }
    if (watch_b && FD_ISSET(b, &rfds)) {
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
#include <time.h>
#include <unistd.h>

#include <stdatomic.h>
#include <pthread.h>
#include <stdlib.h>

typedef int oh_sock_t;
#define OH_INVALID_SOCK (-1)
#define oh_close_raw(s) close(s)
#define oh_shutdown_raw(s) shutdown((s), SHUT_WR)
#ifdef MSG_NOSIGNAL
#define OH_SEND_FLAGS MSG_NOSIGNAL
#else
#define OH_SEND_FLAGS 0
#endif

static uint64_t oh_now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

uint64_t oh_unix_seconds(void) {
    time_t t = time(NULL);
    return t < 0 ? 0 : (uint64_t)t;
}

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

int32_t oh_poll_pair(uint64_t a_handle, uint64_t b_handle, uint32_t timeout_ms, int32_t watch_mask) {
    struct pollfd pfds[2];
    nfds_t count = 0;
    int idx_a = -1;
    int idx_b = -1;
    if ((watch_mask & 1) != 0 && a_handle != 0) {
        idx_a = (int)count;
        pfds[count].fd = (oh_sock_t)(a_handle - 1ULL);
        pfds[count].events = POLLIN;
        pfds[count].revents = 0;
        count++;
    }
    if ((watch_mask & 2) != 0 && b_handle != 0) {
        idx_b = (int)count;
        pfds[count].fd = (oh_sock_t)(b_handle - 1ULL);
        pfds[count].events = POLLIN;
        pfds[count].revents = 0;
        count++;
    }
    if (count == 0) {
        return 0;
    }
    int rc = poll(pfds, count, (int)timeout_ms);
    if (rc < 0) {
        return -1;
    }
    if (rc == 0) {
        return 0;
    }
    for (nfds_t i = 0; i < count; i++) {
        if (pfds[i].revents & POLLNVAL) {
            return -1;
        }
    }
    int32_t mask = 0;
    if (idx_a >= 0 && (pfds[idx_a].revents & (POLLIN | POLLHUP | POLLERR))) {
        mask |= 1;
    }
    if (idx_b >= 0 && (pfds[idx_b].revents & (POLLIN | POLLHUP | POLLERR))) {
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
    for (size_t i = 0; i < host_len; i++) {
        if (host_ptr[i] == 0) {
            return 0;
        }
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

    uint64_t deadline = oh_now_ms() + (uint64_t)timeout_ms;
    oh_sock_t connected = OH_INVALID_SOCK;
    for (struct addrinfo *it = res; it != NULL; it = it->ai_next) {
        uint64_t now = oh_now_ms();
        if (now >= deadline) {
            break;
        }
        uint32_t remaining_ms = (uint32_t)(deadline - now);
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
        if (oh_connect_in_progress() && oh_wait_writable(s, remaining_ms)) {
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

#define OH_MAX_RELAYS 64
#define OH_STATE_PATH_MAX 512

struct oh_relay_args {
    oh_sock_t client;
    oh_sock_t upstream;
    uint32_t idle_ms;
    char state_path[OH_STATE_PATH_MAX];
};

static int oh_json_u64(const char *buf, const char *key, uint64_t *out) {
    const char *p = strstr(buf, key);
    if (p == NULL) {
        return 0;
    }
    p += strlen(key);
    while (*p == ' ' || *p == '\t') {
        p++;
    }
    if (*p < '0' || *p > '9') {
        return 0;
    }
    uint64_t v = 0;
    while (*p >= '0' && *p <= '9') {
        v = v * 10ULL + (uint64_t)(*p - '0');
        p++;
    }
    *out = v;
    return 1;
}

static int oh_read_rotate_sig(const char *path, uint64_t *out_sig) {
    if (path == NULL || path[0] == '\0') {
        return 0;
    }
    FILE *f = fopen(path, "rb");
    if (f == NULL) {
        return 0;
    }
    char buf[4096];
    size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    fclose(f);
    buf[n] = '\0';
    uint64_t rot = 0;
    uint64_t idx = 0;
    int has_rot = oh_json_u64(buf, "\"last_rotate_s\":", &rot);
    int has_idx = oh_json_u64(buf, "\"custom_index\":", &idx);
    if (!has_rot && !has_idx) {
        return 0;
    }
    *out_sig = (rot << 16) ^ idx;
    return 1;
}

static int oh_rotate_changed(const char *state_path, int has_init, uint64_t init_sig) {
    if (state_path == NULL || state_path[0] == '\0') {
        return 0;
    }
    uint64_t cur = 0;
    if (!oh_read_rotate_sig(state_path, &cur)) {
        return 0;
    }
    return has_init && cur != init_sig;
}

static void oh_run_relay(oh_sock_t client, oh_sock_t upstream, uint32_t idle_ms, const char *state_path) {
    char buf[16384];
    int client_open = 1;
    int upstream_open = 1;
    uint64_t last_active = oh_now_ms();
    uint64_t init_sig = 0;
    int has_init = oh_read_rotate_sig(state_path, &init_sig);
    while (client_open || upstream_open) {
        if (oh_now_ms() - last_active >= (uint64_t)idle_ms) {
            break;
        }
        if (oh_rotate_changed(state_path, has_init, init_sig)) {
            break;
        }
        int watch = (client_open ? 1 : 0) | (upstream_open ? 2 : 0);
        int32_t ready = oh_poll_pair((uint64_t)client + 1ULL, (uint64_t)upstream + 1ULL, 500U, watch);
        if (ready < 0) {
            break;
        }
        if (oh_rotate_changed(state_path, has_init, init_sig)) {
            break;
        }
        if (ready == 0) {
            continue;
        }
        last_active = oh_now_ms();
        if ((ready & 1) != 0 && client_open) {
            long n = (long)recv(client, buf, sizeof(buf), 0);
            if (n <= 0) {
                client_open = 0;
                oh_shutdown_raw(upstream);
            } else if (oh_send_all((uint64_t)upstream + 1ULL, (const uint8_t *)buf, (size_t)n) < 0) {
                break;
            }
        }
        if ((ready & 2) != 0 && upstream_open) {
            long n = (long)recv(upstream, buf, sizeof(buf), 0);
            if (n <= 0) {
                upstream_open = 0;
                oh_shutdown_raw(client);
            } else if (oh_send_all((uint64_t)client + 1ULL, (const uint8_t *)buf, (size_t)n) < 0) {
                break;
            }
        }
    }
    oh_close_raw(client);
    oh_close_raw(upstream);
}

static void oh_copy_state_path(char dst[OH_STATE_PATH_MAX], const uint8_t *ptr, size_t len) {
    dst[0] = '\0';
    if (ptr == NULL || len == 0 || len >= OH_STATE_PATH_MAX) {
        return;
    }
    for (size_t i = 0; i < len; i++) {
        if (ptr[i] == 0) {
            return;
        }
    }
    memcpy(dst, ptr, len);
    dst[len] = '\0';
}

#ifdef _WIN32
static volatile LONG oh_active_relays = 0;

static DWORD WINAPI oh_relay_thread(LPVOID param) {
    struct oh_relay_args *a = (struct oh_relay_args *)param;
    oh_run_relay(a->client, a->upstream, a->idle_ms, a->state_path);
    HeapFree(GetProcessHeap(), 0, a);
    InterlockedDecrement(&oh_active_relays);
    return 0;
}

int32_t oh_relay_async_watched(
    uint64_t client_handle,
    uint64_t upstream_handle,
    uint32_t idle_ms,
    const uint8_t *state_ptr,
    size_t state_len
) {
    if (client_handle == 0 || upstream_handle == 0) {
        return -1;
    }
    if (InterlockedIncrement(&oh_active_relays) > OH_MAX_RELAYS) {
        InterlockedDecrement(&oh_active_relays);
        return -1;
    }
    struct oh_relay_args *a = (struct oh_relay_args *)HeapAlloc(GetProcessHeap(), 0, sizeof(struct oh_relay_args));
    if (a == NULL) {
        InterlockedDecrement(&oh_active_relays);
        return -1;
    }
    a->client = (oh_sock_t)(client_handle - 1ULL);
    a->upstream = (oh_sock_t)(upstream_handle - 1ULL);
    a->idle_ms = idle_ms;
    oh_copy_state_path(a->state_path, state_ptr, state_len);
    HANDLE th = CreateThread(NULL, 0, oh_relay_thread, a, 0, NULL);
    if (th == NULL) {
        HeapFree(GetProcessHeap(), 0, a);
        InterlockedDecrement(&oh_active_relays);
        return -1;
    }
    CloseHandle(th);
    return 0;
}

int32_t oh_relay_async(uint64_t client_handle, uint64_t upstream_handle, uint32_t idle_ms) {
    return oh_relay_async_watched(client_handle, upstream_handle, idle_ms, NULL, 0);
}
#else
static atomic_int oh_active_relays = 0;

static void *oh_relay_thread(void *param) {
    struct oh_relay_args *a = (struct oh_relay_args *)param;
    oh_run_relay(a->client, a->upstream, a->idle_ms, a->state_path);
    free(a);
    atomic_fetch_sub(&oh_active_relays, 1);
    return NULL;
}

int32_t oh_relay_async_watched(
    uint64_t client_handle,
    uint64_t upstream_handle,
    uint32_t idle_ms,
    const uint8_t *state_ptr,
    size_t state_len
) {
    if (client_handle == 0 || upstream_handle == 0) {
        return -1;
    }
    if (atomic_fetch_add(&oh_active_relays, 1) >= OH_MAX_RELAYS) {
        atomic_fetch_sub(&oh_active_relays, 1);
        return -1;
    }
    struct oh_relay_args *a = (struct oh_relay_args *)malloc(sizeof(struct oh_relay_args));
    if (a == NULL) {
        atomic_fetch_sub(&oh_active_relays, 1);
        return -1;
    }
    a->client = (oh_sock_t)(client_handle - 1ULL);
    a->upstream = (oh_sock_t)(upstream_handle - 1ULL);
    a->idle_ms = idle_ms;
    oh_copy_state_path(a->state_path, state_ptr, state_len);
    pthread_t th;
    if (pthread_create(&th, NULL, oh_relay_thread, a) != 0) {
        free(a);
        atomic_fetch_sub(&oh_active_relays, 1);
        return -1;
    }
    pthread_detach(th);
    return 0;
}

int32_t oh_relay_async(uint64_t client_handle, uint64_t upstream_handle, uint32_t idle_ms) {
    return oh_relay_async_watched(client_handle, upstream_handle, idle_ms, NULL, 0);
}
#endif

void oh_close(uint64_t handle) {
    if (handle != 0) {
        oh_close_raw((oh_sock_t)(handle - 1ULL));
    }
}
