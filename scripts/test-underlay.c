/* With no arguments this test uses no public network traffic. The Linux
 * namespace harness provides isolated documentation addresses for --echo. */
#include "platform.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include "underlay_internal.h"
#include <iphlpapi.h>
#endif
#if defined(__linux__)
#include <net/if.h>
#include <unistd.h>
#endif

static unsigned bound_interface(op_socket fd, int v6) {
#ifdef _WIN32
    DWORD index = 0;
    op_socklen n = sizeof(index);
    assert(!op_getsockopt(fd, v6 ? IPPROTO_IPV6 : IPPROTO_IP,
                          v6 ? IPV6_UNICAST_IF : IP_UNICAST_IF, &index, &n));
    /* Winsock returns both interface indices in host order. Only the
     * IPv4 setter takes a network-order index. */
    return index;
#else
    (void)v6;
    char name[IF_NAMESIZE] = "";
    op_socklen n = sizeof(name);
    assert(!op_getsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, name, &n));
    return n ? if_nametoindex(name) : 0;
#endif
}

#ifdef _WIN32
static void loopback_datagram(int v6) {
    op_addr dst;
    assert(!op_addr_from_text(&dst, v6 ? "::1" : "127.0.0.1", 0));
    int family = v6 ? AF_INET6 : AF_INET;
    op_socket rx = op_socket_open(family, SOCK_DGRAM, 0), tx = op_socket_open(family, SOCK_DGRAM, 0);
    assert(rx >= 0 && tx >= 0);
    assert(!op_bind(rx, &dst.u.sa, dst.len) && !op_addr_socketname(rx, &dst));
    DWORD index = 0;
    assert(GetBestInterfaceEx(&dst.u.sa, &index) == 0 && index);
    assert(fp_windows_send_from(tx, "x", 1, 0, &dst.u.sa, dst.len, index) == 1);
    op_pollfd in = {.fd = rx, .events = POLLIN};
    char byte = 0;
    assert(op_poll(&in, 1, 1500) == 1 && op_recv(rx, &byte, 1, 0) == 1 && byte == 'x');
    assert(!bound_interface(tx, v6));
    if (!v6) {
        DWORD net = htonl(index);
        assert(!op_setsockopt(tx, IPPROTO_IP, IP_UNICAST_IF, &net, sizeof(net)));
        assert(fp_windows_send_from(tx, "y", 1, 0, &dst.u.sa, dst.len, index) == 1);
        assert(bound_interface(tx, 0) == index);
        char name[OP_IFNAME_MAX];
        const char *kind = op_socket_interface(tx, &dst, 0, name);
        assert(kind && !strcmp(kind, "bound") && name[0]);
        assert(op_poll(&in, 1, 1500) == 1 && op_recv(rx, &byte, 1, 0) == 1 && byte == 'y');
    }
    op_close(tx);
    op_close(rx);
}
#endif
int main(int argc, char **argv) {
    assert(!op_platform_init());
#ifdef __linux__
    if (argc == 4 && !strcmp(argv[1], "--watch")) {
        unsigned old = (unsigned)op_underlay_path_id(AF_INET);
        unsigned next = if_nametoindex(argv[3]);
        assert(old && next && old != next);
        FILE *ready = fopen(argv[2], "w");
        assert(ready && !fclose(ready));
        for (int i = 0; i < 60; ++i) {
            if (op_underlay_path_id(AF_INET) == next) {
                printf("IPv4 WAN changed from interface %u to %u in the same process\n", old, next);
                return 0;
            }
            usleep(50000);
        }
        assert(0 && "WAN change not detected");
    }
#endif
    int echo = argc == 2 && !strcmp(argv[1], "--echo");
    int offline = argc == 2 && !strcmp(argv[1], "--offline");
    const char *sys = getenv("FASTP2P_UNDERLAY");
    int physical = !(sys && !strcmp(sys, "system"));
    assert(op_underlay_physical_enabled() == physical);
    for (int v6 = 0; v6 <= 1; ++v6) {
        int family = v6 ? AF_INET6 : AF_INET;
#ifdef _WIN32
        loopback_datagram(v6);
#endif
        unsigned selected = (unsigned)op_underlay_path_id(family);
        if (!physical || offline) assert(!selected);
        if (echo && physical) assert(selected);
        for (int type = 0; type < 3; type++) {
            op_addr peer, lan;
            assert(!op_addr_from_text(&peer, v6 ? "2001:db8:2::7" : "192.0.2.7", 44041));
            assert(!op_addr_from_text(&lan, v6 ? "fd00::1" : "100.64.0.1", 44041));
            op_socket fd = op_socket_open(family, type == 0 ? SOCK_STREAM : SOCK_DGRAM, 0);
            assert(fd >= 0);
            assert(!op_pin_public_peer(fd, &lan.u.sa, lan.len) && !bound_interface(fd, v6));
            if (!v6) {
                op_addr fake;
                assert(!op_addr_from_text(&fake, "198.18.0.56", 27180));
                assert(!op_pin_public_peer(fd, &fake.u.sa, fake.len) && !bound_interface(fd, v6));
            }
            if (type < 2) {
                int rc = op_pin_public_peer(fd, &peer.u.sa, peer.len);
                if (physical && !selected) assert(rc < 0 && errno == ENETUNREACH);
                else {
                    int saved_errno = errno;
                    unsigned actual = bound_interface(fd, v6);
                    if (rc || actual != selected)
                        fprintf(stderr, "IPv%d socket type %d: pin rc=%d errno=%d expected=%u got=%u\n",
                                v6 ? 6 : 4, type, rc, saved_errno, selected, actual);
                    assert(!rc && actual == selected);
                }
            } else if (physical && !selected) {
                assert(op_underlay_sendto(fd, "x", 1, 0, &peer.u.sa, peer.len) < 0 && errno == ENETUNREACH);
            }
            if (echo) {
                if (type == 2) {
                    assert(op_underlay_sendto(fd, "x", 1, 0, &peer.u.sa, peer.len) == 1);
                    assert(!bound_interface(fd, v6));
                } else {
                    if (op_underlay_connect(fd, &peer.u.sa, peer.len)) {
                        assert(errno == EINPROGRESS);
                        op_pollfd out = {.fd = fd, .events = POLLOUT};
                        assert(op_poll(&out, 1, 1500) == 1);
                        int error = 0;
                        op_socklen n = sizeof(error);
                        assert(!op_getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &n) && !error);
                    }
                    assert(op_send(fd, "x", 1, 0) == 1);
                }
                op_pollfd poll = {.fd = fd, .events = POLLIN};
                char byte = 0;
                assert(op_poll(&poll, 1, 1500) == 1);
                assert(op_recv(fd, &byte, 1, 0) == 1 && byte == (physical ? 'W' : 'T'));
            }
            op_close(fd);
        }
        printf("IPv%d interface %u, %s\n", v6 ? 6 : 4, selected, echo ? "three echoes verified" : "socket policy verified");
    }
}
