/* The route NAT discovery takes when nothing comes back by the physical interface. Nothing is
 * sent: the probes are counted by the route they would have taken, and answered by the test. */
#include "platform.h"
static op_ssize probe_sent(op_socket fd, const void *data, size_t size, int flags,
                           const struct sockaddr *peer, op_socklen len);
#define op_underlay_sendto probe_sent
#include "client.c"
#undef op_underlay_sendto
#include <assert.h>

static int by_physical, by_system, answers_physical, answers_system, answer;
static op_ssize probe_sent(op_socket fd, const void *data, size_t size, int flags,
                           const struct sockaddr *peer, op_socklen len) {
    (void)fd; (void)data; (void)flags; (void)peer; (void)len;
    int physical = op_underlay_physical_enabled();
    ++*(physical ? &by_physical : &by_system);
    answer = physical ? answers_physical : answers_system;
    return (op_ssize)size;
}

static fastp2p_client *client(void) {
    fastp2p_client *c = calloc(1, sizeof(*c));
    assert(c);
    for (int f = 0; f < OP_FAM_COUNT; ++f)
        c->udp_listener[f] = c->listener[f] = c->nat[f].fd = c->nat[f].fd2 = -1;
    assert(!op_addr_from_text(&c->gateway_addr[OP_FAM_V4], "192.0.2.7", 27183));
    c->gateway_families = c->families_wanted = FAM_V4;
    by_physical = by_system = 0;
    return c;
}

/* Runs the discovery to its end, with the clock at each deadline that passes unanswered. */
static void discover(fastp2p_client *c) {
    nat_discovery *n = &c->nat[OP_FAM_V4];
    assert(nat_discovery_open(c, OP_FAM_V4));
    for (int steps = 0; n->fd >= 0; ++steps) {
        assert(steps < 20);
        if (!answer) {
            tick_nat_family(c, OP_FAM_V4, n->deadline + 1);
            continue;
        }
        op_buffer b = {0};
        const char *seen = "{\"IP\":\"198.51.100.9\",\"port\":40000}";
        assert(!op_frame_add(&b, 2, 1, seen, strlen(seen)));
        op_addr from = c->gateway_addr[OP_FAM_V4];
        op_addr_set_port(&from, (uint16_t)(27179 + n->phase));
        assert(nat_discovery_reply(c, OP_FAM_V4, b.data, b.len, &from, mono()));
        op_buffer_clear(&b);
    }
}

int main(void) {
    assert(!op_platform_init());
    if (!op_underlay_scoped())
        return 0;
    nat_discovery *n;

    /* The physical interface answers: the system's route isn't asked. */
    fastp2p_client *c = client();
    answers_physical = 1, answers_system = 1;
    discover(c);
    n = &c->nat[OP_FAM_V4];
    assert(n->type == NAT_CONE && by_physical == 2 && !by_system);
    assert(!op_underlay_fallback() && !c->route_changed);

    /* Only the system's route answers: it is kept, and what the old one measured is redone. */
    answers_physical = 0;
    by_physical = by_system = 0;
    discover(c);
    assert(n->type == NAT_CONE && by_physical == 3 && by_system == 2);
    assert(op_underlay_fallback() && !op_underlay_physical_enabled() && c->route_changed);

    /* The next measurement starts with the route that worked. */
    c->route_changed = 0;
    by_physical = by_system = 0;
    discover(c);
    assert(n->type == NAT_CONE && !by_physical && by_system == 2 && !c->route_changed);

    /* The interface of the policy is still watched, and a socket is no longer tied to it. */
    op_addr peer;
    assert(!op_addr_from_text(&peer, "192.0.2.7", 44041));
    op_socket fd = op_socket_open(AF_INET, SOCK_DGRAM, 0);
    assert(fd >= 0 && !op_pin_public_peer(fd, &peer.u.sa, peer.len));
    op_close(fd);
    assert(op_underlay_scopes(&peer.u.sa, peer.len));
    uint64_t id = op_underlay_path_id(AF_INET);
    op_underlay_set_fallback(0);
    assert(id == op_underlay_path_id(AF_INET));
    op_underlay_set_fallback(1);

    /* The proxy is gone and only the physical interface answers: back to it. */
    answers_physical = 1, answers_system = 0;
    discover(c);
    assert(n->type == NAT_CONE && !op_underlay_fallback() && c->route_changed);

    /* Neither answers: nothing changes, and the discovery ends. */
    for (int start = 0; start <= 1; ++start) {
        answers_physical = answers_system = 0;
        c->route_changed = 0;
        by_physical = by_system = 0;
        op_underlay_set_fallback(start);
        discover(c);
        assert(n->type == NAT_UNKNOWN && by_physical == 3 && by_system == 3);
        assert(op_underlay_fallback() == start && !c->route_changed);
    }
    op_underlay_set_fallback(0);

    /* A direct path in use isn't moved. One being made isn't in the way (somebody connects at
     * once), nor is one over the local network. */
    answers_system = 1;
    c->tunnels[0].state = T_PROBE;
    discover(c);
    assert(n->type == NAT_CONE && op_underlay_fallback());
    op_underlay_set_fallback(0);
    c->tunnels[0].state = T_ACTIVE;
    by_system = 0;
    discover(c);
    assert(n->type == NAT_UNKNOWN && !by_system && !op_underlay_fallback());
    c->tunnels[0].lan = 1;
    discover(c);
    assert(n->type == NAT_CONE && op_underlay_fallback());
    op_underlay_set_fallback(0);

    /* A gateway on the local network never took the physical route. */
    assert(!op_addr_from_text(&c->gateway_addr[OP_FAM_V4], "127.0.0.1", 27183));
    answers_system = 0;
    by_physical = by_system = 0;
    c->tunnels[0].state = T_FREE;
    discover(c);
    assert(n->type == NAT_UNKNOWN && by_physical == 3 && !by_system && !op_underlay_fallback());
    free(c);

    /* A route that never answered is given up sooner than one that did. */
    c = client();
    answers_physical = 0, answers_system = 1;
    uint64_t start = mono();
    assert(nat_discovery_open(c, OP_FAM_V4) && c->nat[OP_FAM_V4].deadline - start < 3 * NS / 2);
    discover(c);
    assert(c->nat[OP_FAM_V4].type == NAT_CONE && by_physical == 3 && by_system == 2); /* one of them opened above */
    assert(op_underlay_fallback() && c->route_answered);
    op_underlay_set_fallback(0);
    free(c);
    puts("underlay fallback verified");
}
