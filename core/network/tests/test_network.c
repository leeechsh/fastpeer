#include "fp_network.h"
#include <assert.h>
#include <string.h>

static fp_net_table routes(void) {
    fp_net_table table = {0};
    assert(!fp_net_add(&table, 0x0a000001, 32, FP_SDWAN_LOCAL, 0));
    assert(!fp_net_add(&table, 0x0a000002, 32, 0, 0));
    assert(!fp_net_add(&table, 0x0a000003, 32, 1, 0));
    return table;
}

static void test_lookup(void) {
    fp_net_table t = {0};
    const uint32_t ip = 0x0a010203;
    assert(fp_net_owner(&t, ip) == FP_SDWAN_NO_ROUTE);
    assert(!fp_net_add(&t, 0x0a000000, 8, 1, 1));
    assert(fp_net_owner(&t, ip) == 1);
    assert(!fp_net_add(&t, 0x0a010200, 24, 0, 1));
    assert(fp_net_owner(&t, ip) == 0);
    assert(fp_net_add(&t, 0x0a010200, 24, 1, 1));
    assert(fp_net_add(&t, ip, 33, 0, 1));
    assert(fp_net_add(&t, ip, 24, 0, 1));
    fp_net_skip(&t, 0);
    assert(fp_net_owner(&t, ip) == 1);
    fp_net_skip(&t, 1);
    assert(fp_net_owner(&t, ip) == FP_SDWAN_NO_ROUTE);
    fp_net_reset_skips(&t);
    assert(fp_net_owner(&t, ip) == 0);
}

static void test_packets(void) {
    fp_net_table t = routes();
    fp_net_packet r;
    uint8_t ip[24] = {0x46,0,0,24,0,0,0,0,2,17,0,0,10,0,0,1,10,0,0,2,1,1,0,0};
    assert(fp_net_inspect(&t, 2, FP_NET_LOCAL, ip, 20, &r) == FP_NET_MALFORMED);
    assert(fp_net_inspect(&t, 2, FP_NET_LOCAL, ip, 24, &r) == FP_NET_OK);
    assert(r.from == FP_SDWAN_LOCAL && r.to == 0);
    assert(fp_net_inspect(&t, 2, FP_NET_NATIVE, ip, 24, &r) == FP_NET_BAD_SOURCE);
    ip[15] = 3;
    assert(fp_net_inspect(&t, 2, FP_NET_LOCAL, ip, 24, &r) == FP_NET_BAD_SOURCE);
    assert(fp_net_inspect(&t, 2, FP_NET_RELAY, ip, 24, &r) == FP_NET_BAD_DEST);
    assert(fp_net_inspect(&t, 2, FP_NET_NATIVE, ip, 24, &r) == FP_NET_OK);
    assert(fp_net_hop(r.from, true, FP_SDWAN_LOCAL) == 1);
    assert(fp_net_hop(r.from, true, 0) == 0 && fp_net_hop(r.from, false, 0) == 1);
    assert(!fp_net_forward(&r, false, ip, sizeof(ip)) && ip[8] == 2);
    assert(fp_net_forward(&r, true, ip, sizeof(ip)) && ip[8] == 1);
    unsigned sum = 0;
    for (unsigned i = 0; i < sizeof(ip); i += 2)
        sum += ((unsigned)ip[i] << 8) | ip[i+1];
    assert((sum & 65535) + (sum >> 16) == 65535);
    assert(!fp_net_forward(&r, true, ip, sizeof(ip)));
    ip[19] = 1;
    assert(fp_net_inspect(&t, 2, FP_NET_RELAY, ip, 24, &r) == FP_NET_OK);
    ip[19] = 9;
    assert(fp_net_inspect(&t, 2, FP_NET_NATIVE, ip, 24, &r) == FP_NET_BAD_DEST);
    uint8_t syn[44] = {0x45,0,0,44,0,0,0,0,64,6};
    syn[32] = 0x60;
    syn[33] = 2;
    syn[40] = 2;
    syn[41] = 4;
    syn[42] = 5;
    syn[43] = 180;
    fp_sdwan_clamp_tcp_mss(syn, sizeof(syn), 1240);
    assert(syn[42] == 4 && syn[43] == 216 && syn[37] == 220);
}

typedef struct {
    fp_net_retry result[2];
    unsigned calls, order;
} fake_link;

static fp_net_retry retry(void *user, unsigned owner, uint8_t *data, unsigned len, uint64_t now) {
    fake_link *link = user;
    assert(owner < 2 && len == 20 && now > 0);
    ++link->calls;
    link->order = link->order * 10 + data[5];
    return link->result[owner];
}

static void test_queue(void) {
    fp_net_table t = routes();
    fp_net_queue q = {0};
    fake_link link = {{FP_NET_WAIT, FP_NET_SENT}, 0, 0};
    uint8_t ip[20] = {0x45,0,0,20,0,0,0,0,64,17,0,0,10,0,0,1,10,0,0,2};
    for (unsigned i = 1; i <= 3; ++i) {
        ip[5] = i;
        ip[19] = i == 2 ? 3 : 2;
        assert(fp_net_enqueue(&q, 2, ip[19] - 2, ip, sizeof(ip), 0, 0));
    }
    fp_net_batch b = fp_net_flush(&q, &t, 2, 1, retry, &link);
    assert(b.sent == 1 && !b.rejected && !b.failed && q.count == 2);
    assert(link.order == 12 && !q.items[2].data[0]);
    link.result[0] = FP_NET_FAILED;
    b = fp_net_flush(&q, &t, 2, 2, retry, &link);
    assert(link.order == 1213 && !q.count && b.failed == 2);
    assert(fp_net_enqueue(&q, 2, 0, ip, sizeof(ip), 0, 0));
    assert(fp_net_owner(&t, 0x0a000002) == 0);
    /* The new best match still has a valid owner, but differs from the
     * queued owner. Do not silently redirect this packet. */
    assert(!fp_net_add(&t, 0x0a000000, 24, 1, 1));
    fp_net_skip(&t, 1);
    assert(fp_net_owner(&t, 0x0a000002) == 1);
    b = fp_net_flush(&q, &t, 2, 3, retry, &link);
    assert(b.rejected == 1 && !q.count && link.calls == 4);
    fp_net_reset_skips(&t);
    assert(fp_net_enqueue(&q, 2, 0, ip, sizeof(ip), 0, 0));
    b = fp_net_flush(&q, &t, 2, 1500000000, retry, &link);
    assert(b.rejected == 1 && !q.count && link.calls == 4);
    for (unsigned i = 0; i < FP_NET_QUEUE_LIMIT; ++i)
        assert(fp_net_enqueue(&q, 8, i % 8, ip, sizeof(ip), 0, 1));
    assert(!fp_net_enqueue(&q, 8, 0, ip, sizeof(ip), 0, 1));
    assert(fp_net_clear(&q) == FP_NET_QUEUE_LIMIT && !q.count);
    for (size_t i = 0; i < sizeof(q.items); ++i)
        assert(!((unsigned char *)q.items)[i]);
}

int main(void) {
    test_lookup();
    test_packets();
    test_queue();
    for (unsigned i = 0; i < 8; ++i) {
        fp_route_kind pick = fp_net_choose(FP_ROUTE_DIRECT, i & 4, i & 2, i & 1);
        assert(pick == ((i & 4) ? FP_ROUTE_DIRECT : (i & 2) ? FP_ROUTE_NODE :
                        (i & 1) ? FP_ROUTE_SITE : FP_ROUTE_DIRECT));
        assert(fp_net_wait(pick, i & 4, true) == (i == 0));
    }
    assert(fp_net_choose(FP_ROUTE_RELAY, false, false, false) == FP_ROUTE_RELAY);
    assert(fp_net_wait(FP_ROUTE_NONE, false, false));
    assert(!fp_net_wait(FP_ROUTE_DIRECT, false, false));
    return 0;
}
