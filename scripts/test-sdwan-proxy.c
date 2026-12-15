/* Exercise the Windows proxy's portable packet logic without opening a socket. */
#include "sdwan_proxy_core.h"
#include <assert.h>
#include <string.h>

static const uint32_t peer = 0x0a010102u, local = 0x0a010101u, target = 0xc0000201u;
static void put16(uint8_t *p, uint16_t n) {
    p[0] = (uint8_t)(n >> 8);
    p[1] = (uint8_t)n;
}
static void tcp(uint8_t *p, uint32_t src, uint32_t dst, uint16_t from, uint16_t to) {
    memset(p, 0, 40);
    p[0] = 0x45;
    p[3] = 40;
    p[8] = 64;
    p[9] = 6;
    put16(p + 12, (uint16_t)(src >> 16));
    put16(p + 14, (uint16_t)src);
    put16(p + 16, (uint16_t)(dst >> 16));
    put16(p + 18, (uint16_t)dst);
    put16(p + 20, from);
    put16(p + 22, to);
    p[32] = 0x50;
    p[33] = 2;
    put16(p + 10, fp_sdwan_ipv4_csum(p, 20));
    put16(p + 36, fp_sdwan_l4_csum(src, dst, 6, p + 20, 20));
}

static void test_tcp_translation(void) {
    fp_sdwan_tcp_nat nat;
    fp_sdwan_tcp_nat_init(&nat);
    uint8_t p[40], expected[40];
    tcp(p, peer, target, 52001, 443);
    assert(fp_sdwan_tcp_nat_inbound(&nat, p, sizeof(p), local, 5555, 1) == 1);
    uint16_t mapped = (uint16_t)((p[20] << 8) | p[21]);
    tcp(expected, peer, local, mapped, 5555);
    assert(!memcmp(p, expected, sizeof(p)));
    uint32_t ip = 0;
    uint16_t port = 0;
    assert(fp_sdwan_tcp_nat_accept(&nat, peer + 1, mapped, 2, &ip, &port) < 0);
    int slot = fp_sdwan_tcp_nat_accept(&nat, peer, mapped, 2, &ip, &port);
    assert(slot >= 0 && ip == target && port == 443);
    tcp(p, local, peer, 5555, mapped);
    assert(fp_sdwan_tcp_nat_outbound(&nat, p, sizeof(p), local, 5555, 3) == 1);
    tcp(expected, target, peer, 443, 52001);
    assert(!memcmp(p, expected, sizeof(p)));
    fp_sdwan_tcp_nat_close(&nat, slot, 4);
    fp_sdwan_tcp_nat_reap(&nat, 5 + FP_SDWAN_PROXY_TCP_CLOSE_MS);
    assert(nat.entries[slot].state == FP_TCP_NAT_FREE);
}

struct fragments {
    unsigned n;
    uint8_t packet[3][FP_SDWAN_MTU];
    size_t size[3];
};
static void collect(void *user, const uint8_t *packet, size_t n) {
    struct fragments *f = user;
    assert(f->n < 3 && n <= FP_SDWAN_MTU && !fp_sdwan_ipv4_csum(packet, 20));
    memcpy(f->packet[f->n], packet, n);
    f->size[f->n++] = n;
}
static void test_udp_reassembly(void) {
    uint8_t payload[3001], out[sizeof(payload) + 8];
    for (size_t i = 0; i < sizeof(payload); ++i)
        payload[i] = (uint8_t)i;
    struct fragments f = {0};
    assert(fp_sdwan_compose_udp_ipv4(peer, 5000, target, 53, payload, sizeof(payload),
                                    42, FP_SDWAN_MTU, collect, &f) == 3);
    fp_sdwan_ip_reasm reasm;
    fp_sdwan_ip_reasm_init(&reasm);
    size_t n = 0;
    for (int i = 2; i >= 0; --i)
        assert(fp_sdwan_ip_reasm_feed(&reasm, f.packet[i], f.size[i], 3 - i,
                                      out, sizeof(out), &n) == (i == 0));
    assert(n == sizeof(out) && !memcmp(out + 8, payload, sizeof(payload)));
    assert(!fp_sdwan_l4_csum(peer, target, 17, out, n));
}
int main(void) {
    assert(!strcmp(fp_sdwan_nat_name(FP_SDWAN_NAT_WIN_PROXY), "win-proxy"));
    assert(!strcmp(fp_sdwan_nat_name(1), "nft"));
    fp_sdwan config = {.address = local};
    config.table.count = 1;
    config.table.routes[0] = (fp_sdwan_route){local, 32, FP_SDWAN_LOCAL, 0};
    assert(!fp_sdwan_has_local_routes(&config));
    config.table.routes[0].bits = 24;
    assert(fp_sdwan_has_local_routes(&config));
    assert(!fp_sdwan_proxy_target_allowed(peer, local, 24, local));
    assert(!fp_sdwan_proxy_target_allowed(0x7f000001u, local, 24, local));
    assert(fp_sdwan_proxy_target_allowed(target, local, 24, local));
    test_tcp_translation();
    test_udp_reassembly();
    return 0;
}
