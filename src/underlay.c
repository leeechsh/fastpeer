#ifdef __APPLE__
#define __APPLE_USE_RFC_3542
#endif
#include "underlay_internal.h"
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#if defined(__linux__)
#include <net/if.h>
#endif
#ifdef __ANDROID__
#include <android/multinetwork.h>
#include <ifaddrs.h>
#include "fastp2p.h"
#endif

#ifdef __APPLE__
#include <net/if.h>
#include <net/route.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysctl.h>

/* Inspect default routes, not the longest-prefix route to the peer: TUNs
 * commonly install two /1 routes while retaining the physical default.
 * Darwin represents Wi-Fi, Ethernet and USB Ethernet ports as en<N>. */
static int physical_port(unsigned index) {
    char name[IF_NAMESIZE];
    if (!if_indextoname(index, name) || strncmp(name, "en", 2) || !name[2])
        return 0;
    return name[2 + strspn(name + 2, "0123456789")] == '\0';
}

static int zero_bytes(const unsigned char *p, size_t n) {
    while (n--)
        if (*p++) return 0;
    return 1;
}

/* Darwin's routing messages round sockaddrs to 32-bit boundaries. A
 * default netmask can be an empty sockaddr or have trailing zeros omitted. */
static unsigned default_port(const unsigned char *buf, size_t len, int family) {
    unsigned fallback = 0;
    while (len >= sizeof(struct rt_msghdr)) {
        struct rt_msghdr rt;
        memcpy(&rt, buf, sizeof(rt));
        if (rt.rtm_msglen < sizeof(rt) || rt.rtm_msglen > len)
            break;
        const unsigned char *p = buf + sizeof(rt), *end = buf + rt.rtm_msglen;
        buf = end;
        len -= rt.rtm_msglen;
        if (rt.rtm_version != RTM_VERSION || !(rt.rtm_flags & RTF_UP) ||
            (rt.rtm_flags & (RTF_HOST | RTF_REJECT | RTF_BLACKHOLE)) ||
            !(rt.rtm_addrs & RTA_DST) || !(rt.rtm_addrs & RTA_NETMASK))
            continue;
        size_t off = family == AF_INET ? offsetof(struct sockaddr_in, sin_addr)
                                       : offsetof(struct sockaddr_in6, sin6_addr);
        size_t width = family == AF_INET ? 4 : 16;
        int is_default = 0;
        for (int i = RTAX_DST; i <= RTAX_NETMASK; ++i) {
            if (!(rt.rtm_addrs & (1 << i))) continue;
            if (p >= end) break;
            size_t n = *p, step = n ? (n + 3) & ~(size_t)3 : 4;
            if (step > (size_t)(end - p)) break;
            if (i == RTAX_DST && (n < off + width || p[1] != family ||
                                  !zero_bytes(p + off, width))) break;
            if (i == RTAX_NETMASK)
                is_default = n <= off || zero_bytes(p + off, n - off);
            p += step;
        }
        if (is_default && physical_port(rt.rtm_index)) {
            if (!(rt.rtm_flags & RTF_IFSCOPE)) return rt.rtm_index;
            if (!fallback) fallback = rt.rtm_index;
        }
    }
    return fallback;
}

static unsigned darwin_default(int family) {
    int mib[] = {CTL_NET, PF_ROUTE, 0, family, NET_RT_DUMP, 0};
    unsigned index = 0;
    for (int attempt = 0; attempt < 2; ++attempt) {
        size_t len = 0;
        if (sysctl(mib, 6, NULL, &len, NULL, 0) || !len) break;
        unsigned char *buf = malloc(len);
        if (!buf) break;
        int rc = sysctl(mib, 6, buf, &len, NULL, 0);
        int retry = rc && errno == ENOMEM;
        if (!rc) index = default_port(buf, len, family);
        free(buf);
        if (!retry) break;
    }
    return index;
}
#endif

#ifdef __ANDROID__
/* The service calls native start/step on one worker thread. Keep separate
 * SDK users independent, including embedders which supply no network. */
static _Thread_local struct { uint64_t handle, generation; unsigned index; } networks[2];
static _Thread_local int networks_supplied;
void fastp2p_android_set_underlay_network(int ipv6, uint64_t network, unsigned index) {
    if (ipv6 == -1) {
        memset(networks, 0, sizeof(networks));
        networks_supplied = 0;
        return;
    }
    if (ipv6 != 0 && ipv6 != 1) return;
    if (!network || !index) { network = 0; index = 0; }
    if (networks[ipv6].handle != network || networks[ipv6].index != index) {
        networks[ipv6].handle = network;
        networks[ipv6].index = index;
        ++networks[ipv6].generation;
    }
    networks_supplied = 1;
}
#endif

#ifdef FP_SCOPED_UNDERLAY
static op_once policy_once = OP_ONCE_INIT;
static int use_system;
static atomic_int fallback;
static void read_policy(void) {
    const char *value = getenv("FASTP2P_UNDERLAY");
    use_system = value && !strcmp(value, "system");
}
#endif

int op_underlay_scoped(void) {
#ifdef FP_SCOPED_UNDERLAY
    op_once_run(&policy_once, read_policy);
#ifdef __ANDROID__
    if (!networks_supplied) return 0;
#endif
    return !use_system;
#else
    return 0;
#endif
}

int op_underlay_fallback(void) {
#ifdef FP_SCOPED_UNDERLAY
    return atomic_load_explicit(&fallback, memory_order_relaxed);
#else
    return 0;
#endif
}

void op_underlay_set_fallback(int on) {
#ifdef FP_SCOPED_UNDERLAY
    atomic_store_explicit(&fallback, on != 0, memory_order_relaxed);
#else
    (void)on;
#endif
}

int op_underlay_physical_enabled(void) {
    return op_underlay_scoped() && !op_underlay_fallback();
}

#ifdef FP_SCOPED_UNDERLAY
static unsigned physical_default(int family) {
#ifdef __ANDROID__
    return networks[family == AF_INET6].index;
#else
    /* Avoid a route table lookup per packet during a punch burst. */
    static _Thread_local struct { unsigned index; uint64_t until; } cache[2];
    int slot = family == AF_INET6;
    uint64_t now = op_monotonic_ns();
    if (now >= cache[slot].until) {
#ifdef __APPLE__
        cache[slot].index = darwin_default(family);
#else
        cache[slot].index = fp_default_route_index(family);
#endif
        cache[slot].until = now + UINT64_C(250000000);
    }
    return cache[slot].index;
#endif
}

/* Leave loopback, private LAN and shared-address overlays (e.g. Tailscale)
 * on their usual routes. This policy is only used for peer transport/NAT. */
static int public_peer(const struct sockaddr *sa, op_socklen len) {
    if (!sa || (sa->sa_family != AF_INET && sa->sa_family != AF_INET6)) return 0;
    op_addr a = {0};
    size_t n = sa->sa_family == AF_INET ? sizeof(a.u.in) : sizeof(a.u.in6);
    if ((size_t)len < n) return 0;
    memcpy(&a.u, sa, n);
    a.len = (op_socklen)n;
    op_addr_normalize(&a);
    if (op_addr_is_fake_ipv4(&a)) return 0;
    if (op_addr_family(&a) == AF_INET && (ntohl(a.u.in.sin_addr.s_addr) & 0xffc00000u) == 0x64400000u)
        return 0; /* 100.64.0.0/10 */
    return op_addr_routable(&a);
}
#endif

int op_underlay_scopes(const struct sockaddr *peer, op_socklen len) {
#ifdef FP_SCOPED_UNDERLAY
    return op_underlay_scoped() && public_peer(peer, len);
#else
    (void)peer; (void)len;
    return 0;
#endif
}

/* The interface of the policy, also during a fallback: another one is worth a new try. */
uint64_t op_underlay_path_id(int family) {
    if (!op_underlay_scoped()) return 0;
#ifdef __ANDROID__
    int slot = family == AF_INET6;
    return networks[slot].index ? networks[slot].generation : 0;
#elif defined(FP_SCOPED_UNDERLAY)
    return physical_default(family);
#else
    (void)family;
    return 0;
#endif
}

int op_pin_public_peer(op_socket fd, const struct sockaddr *peer, op_socklen len) {
#ifdef FP_SCOPED_UNDERLAY
    if (op_underlay_physical_enabled() && public_peer(peer, len)) {
#if !defined(__linux__) || defined(__ANDROID__)
        int v6 = peer->sa_family == AF_INET6;
#endif
        unsigned index = physical_default(peer->sa_family);
        if (!index) { errno = ENETUNREACH; return -1; }
#if defined(__ANDROID__)
        /* An accepted TCP socket or already-connected QUIC socket has a
         * fixed local endpoint. Android network binding is for unconnected
         * sockets. Verify the established source belongs to this link. */
        struct sockaddr_storage connected;
        op_socklen plen = sizeof(connected);
        if (!op_getpeername(fd, (struct sockaddr *)&connected, &plen)) {
            op_addr local;
            struct ifaddrs *all = NULL;
            char name[IF_NAMESIZE];
            if (op_addr_socketname(fd, &local) || !if_indextoname(index, name) || getifaddrs(&all)) return -1;
            int match = 0;
            op_addr_set_port(&local, 0);
            for (struct ifaddrs *it = all; it && !match; it = it->ifa_next) {
                if (!it->ifa_addr || it->ifa_addr->sa_family != peer->sa_family || strcmp(name, it->ifa_name)) continue;
                op_addr candidate = {.len = v6 ? sizeof(struct sockaddr_in6) : sizeof(struct sockaddr_in)};
                memcpy(&candidate.u, it->ifa_addr, candidate.len);
                op_addr_set_port(&candidate, 0);
                match = op_addr_equal(&candidate, &local);
            }
            freeifaddrs(all);
            if (!match) errno = EADDRNOTAVAIL;
            return match ? 0 : -1;
        }
        return android_setsocknetwork(networks[v6].handle, (int)fd);
#elif defined(__linux__)
        char name[IF_NAMESIZE], current[IF_NAMESIZE] = "";
        op_socklen clen = sizeof(current);
        if (!if_indextoname(index, name)) return -1;
        if (!op_getsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, current, &clen) && clen && !strcmp(name, current))
            return 0;
        return op_setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, name, (op_socklen)(strlen(name) + 1));
#elif defined(_WIN32)
        DWORD option = v6 ? index : htonl(index);
        return op_setsockopt(fd, v6 ? IPPROTO_IPV6 : IPPROTO_IP,
                             v6 ? IPV6_UNICAST_IF : IP_UNICAST_IF, &option, sizeof(option));
#else
        return op_setsockopt(fd, v6 ? IPPROTO_IPV6 : IPPROTO_IP,
                             v6 ? IPV6_BOUND_IF : IP_BOUND_IF, &index, sizeof(index));
#endif
    }
#else
    (void)fd; (void)peer; (void)len;
#endif
    return 0;
}

int op_underlay_connect(op_socket fd, const struct sockaddr *peer, op_socklen len) {
    if (op_pin_public_peer(fd, peer, len)) return -1;
    return op_connect(fd, peer, len);
}

#if defined(__APPLE__) || defined(__linux__)
static op_ssize send_from_port(op_socket fd, const void *data, size_t size, int flags,
                               const struct sockaddr *peer, op_socklen len, unsigned index) {
    int v6 = peer->sa_family == AF_INET6;
    struct iovec iov = {(void *)data, size};
    union {
        struct cmsghdr align;
        char v4[CMSG_SPACE(sizeof(struct in_pktinfo))];
        char v6[CMSG_SPACE(sizeof(struct in6_pktinfo))];
    } control = {0};
    struct msghdr msg = {0};
    msg.msg_name = (void *)peer;
    msg.msg_namelen = len;
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = &control;
    size_t info_size = v6 ? sizeof(struct in6_pktinfo) : sizeof(struct in_pktinfo);
    msg.msg_controllen = CMSG_SPACE(info_size);
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = v6 ? IPPROTO_IPV6 : IPPROTO_IP;
    cmsg->cmsg_type = v6 ? IPV6_PKTINFO : IP_PKTINFO;
    cmsg->cmsg_len = CMSG_LEN(info_size);
    if (v6) {
        struct in6_pktinfo info = {.ipi6_ifindex = index};
        memcpy(CMSG_DATA(cmsg), &info, sizeof(info));
    } else {
        struct in_pktinfo info = {.ipi_ifindex = index};
        memcpy(CMSG_DATA(cmsg), &info, sizeof(info));
    }
    return sendmsg((int)fd, &msg, flags);
}
#endif

/* Punch candidates and NAT probes may share a receive socket with LAN
 * sessions. Select the egress of this datagram without narrowing reception. */
op_ssize op_underlay_sendto(op_socket fd, const void *data, size_t size, int flags,
                            const struct sockaddr *peer, op_socklen len) {
    return op_underlay_send_index(fd, data, size, flags, peer, len, NULL);
}

op_ssize op_underlay_send_index(op_socket fd, const void *data, size_t size, int flags,
                                const struct sockaddr *peer, op_socklen len, unsigned *egress) {
    if (egress) *egress = 0;
#ifdef FP_SCOPED_UNDERLAY
    if (op_underlay_physical_enabled() && public_peer(peer, len)) {
        unsigned index = physical_default(peer->sa_family);
        if (!index) { errno = ENETUNREACH; return -1; }
        if (egress) *egress = index;
#ifdef _WIN32
        return fp_windows_send_from(fd, data, size, flags, peer, len, index);
#else
        return send_from_port(fd, data, size, flags, peer, len, index);
#endif
    }
#endif
    return op_sendto(fd, data, size, flags, peer, len);
}
