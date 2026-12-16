/* Exercise the fixed listener with a real QUIC Initial generated on loopback.
 * Only the source address passed to dispatch is substituted, to emulate NAT. */
#include "client.c"
#include <assert.h>
#include <fcntl.h>
#include <time.h>

/* Populate the fixed TCP listener's pending queue with a framed handshake. */
static int try_tcp(const char *ip) {
    fastp2p_client *c = calloc(1, sizeof(*c));
    assert(c);
    c->listener[0] = c->listener[1] = -1;
    for (int i = 0; i < NP; ++i)
        c->pending[i].fd = -1;
    tunnel *t = &c->tunnels[0];
    t->id = 42;
    t->state = T_TCP_CONNECT;
    t->server = 1;
    t->transport = FASTP2P_TRANSPORT_TCP;
    t->fd = t->listen_fd = t->alternate_fd = t->cgn_sidecar_fd = t->cgn_udp_sidecar_fd = -1;
    t->udp_sample.fd = t->probes[0].fd = t->probes[1].fd = -1;
    t->tcp_direct_port = 6098;
    t->peer_ready[0] = 1;
    address_copy(t->peer_text[0], "198.51.100.10");
    json_object *j = json_tokener_parse("{\"v4Pool\":[\"203.0.113.7\"]}");
    assert(j);
    learn_peer_v4_egress_pool(c, t, j);
    json_object_put(j);
    int pair[2];
    assert(!socketpair(AF_UNIX, SOCK_STREAM, 0, pair));
    assert(!fcntl(pair[0], F_SETFL, O_NONBLOCK));
    pending *p = &c->pending[0];
    p->fd = pair[0];
    p->deadline = mono() + NS;
    assert(!op_addr_from_text(&p->peer, ip, 54146));
    uint8_t id[8];
    op_put64(id, t->id);
    tcp_iperf_stream mask = {0};
    assert(!tcp_begin_tx_iperf(&p->rx, &mask));
    assert(!tcp_iperf_frame_add(&p->rx, &mask, 4, 2, id, sizeof(id)));
    tick_accept(c, mono());
    int ok = t->state == T_ACTIVE;
    if (t->fd >= 0)
        op_close(t->fd);
    if (p->fd >= 0)
        op_close(p->fd);
    op_close(pair[1]);
    op_buffer_clear(&t->tx);
    op_buffer_clear(&t->rx);
    op_buffer_clear(&p->rx);
    free(c);
    return ok;
}

static op_addr endpoint(const char *ip, uint16_t port) {
    op_addr a;
    assert(!op_addr_from_text(&a, ip, port));
    return a;
}
static int has_endpoint(const op_addr *targets, unsigned n, const char *ip, uint16_t port) {
    op_addr a = endpoint(ip, port);
    for (unsigned i = 0; i < n; ++i)
        if (same_ip(&a, &targets[i]) && op_addr_port(&targets[i]) == port)
            return 1;
    return 0;
}

/* Replay the 62418/4741 discrepancy with synthetic public endpoints. */
static void test_udp_verification(void) {
    fastp2p_client *c = calloc(1, sizeof(*c));
    assert(c);
    tunnel *t = &c->tunnels[0], *peer = &c->tunnels[1];
    const uint64_t now = mono();
    t->peer_id = 42;
    t->transport = FASTP2P_TRANSPORT_QUIC;
    strcpy(t->mode, "udppunch");
    t->family = OP_FAM_V4;
    t->state = T_PUNCH;
    t->local_port = 62418;
    t->mapped_port = t->mapped_ports[OP_FAM_V4] = 4741;
    strcpy(t->mapped_ip, "203.0.113.7");
    c->nat[OP_FAM_V4].type = NAT_UNKNOWN;
    c->gateway_addr[OP_FAM_V4] = endpoint("198.18.0.5", 27180);
    assert(udp_verify_needed(c, t));
    t->lan = 1;
    assert(!udp_verify_needed(c, t));
    t->lan = 0;
    t->family = OP_FAM_V6;
    assert(!udp_verify_needed(c, t));
    t->family = OP_FAM_V4;
    c->gateway_addr[OP_FAM_V4] = endpoint("192.0.2.1", 27180);
    assert(!udp_verify_needed(c, t));
    c->udp_multi_egress_preserved = 1;
    assert(udp_verify_needed(c, t));
    c->udp_multi_egress_preserved = 0;
    /* A delayed STUN reply must
     * neither consume the first-packet log nor inhibit fallback. */
    int pair[2];
    assert(!socketpair(AF_UNIX, SOCK_DGRAM, 0, pair));
    assert(!fcntl(pair[0], F_SETFL, O_NONBLOCK));
    t->id = 42;
    t->fd = pair[0];
    uint8_t stun[32] = {1, 1, 0, 12, 0x21, 0x12, 0xa4, 0x42};
    assert(send(pair[1], stun, sizeof(stun), 0) == sizeof(stun));
    op_addr other = endpoint("203.0.113.1", 3000);
    read_udp_punch(c, 0, other, NULL, now);
    assert(!t->punch_rx_logged && t->state == T_PUNCH);
    op_close(pair[0]);
    op_close(pair[1]);
    t->fd = -1;
    t->punch_rx_logged = 1;
    assert(!mapping_retry(c, t, now, 1));
    t->punch_rx_logged = 0;
    t->path_count = 1;
    assert(!mapping_retry(c, t, now, 1));
    t->path_count = 0;
    assert(mapping_retry(c, t, now, 1) == 1);
    assert(mapping_retry(c, t, now, 1) == 2);
    t->peer_id = 43;
    assert(!mapping_retry(c, t, now, 0));
    t->peer_id = 42;
    t->node_grant = 1;
    assert(!mapping_retry(c, t, now, 0));
    t->node_grant = 0;
    t->mapping_misses = (uint8_t)mapping_retry(c, t, now, 0);
    assert(udp_verify_needed(c, t));
    assert(!mapping_retry(c, t, now + 121 * NS, 0));
    mapping_retry(c, t, now, -1);
    assert(!mapping_retry(c, t, now, 0));

    udp_blade_sample *s = &t->udp_sample;
    s->verify_mapping = 1;
    s->probe_count = s->blade_count = 3;
    s->blade_done[0] = 1;
    s->blade_mapped[0] = endpoint("203.0.113.7", 62418);
    assert(!udp_direct_mapping(c, t, now));
    s->blade_done[1] = 1;
    s->blade_mapped[1] = endpoint("198.51.100.3", 7012);
    assert(!udp_direct_mapping(c, t, now) && t->mapped_port == 4741);
    s->blade_done[2] = 1;
    s->blade_mapped[2] = endpoint("198.51.100.4", 62418);
    assert(udp_direct_mapping(c, t, now));
    assert(t->mapped_port == 62418 && t->verified_exits == 2);
    assert(!strcmp(t->mapped_ip, "198.51.100.4"));
    assert(t->udp_pool_blade_count == 3 && t->udp_pool_blades[2].port == 4741);
    json_object *j = json_object_new_object();
    assert(announce_sym_window(c, t, j, OP_FAM_V4) == 2);
    learn_sym_window_client(c, peer, j);
    assert(peer->peer_udp_blade_count == 3 && peer->sym_base == 62418);
    assert(!peer->peer_udp_multi_egress_preserved && !peer->peer_udp_addr_only);
    assert(peer->peer_path_check && !t->own_udp_multi_egress_preserved);
    t->peer_path_check = t->udp_punch_order = t->udp_punch_role = 1;
    t->udp_punch_kind = t->udp_peer_kind = 2;
    t->sym_count = t->peer_udp_blade_count = 1;
    assert(udp_path_enabled(t));
    json_object_put(j);
    j = json_object_new_object();
    t->mapping_misses = 0;
    assert(announce_sym_window(c, t, j, OP_FAM_V4) == 2);
    assert(op_integer(j, "udpAddrOnly") == 1);
    json_object_put(j);
    /* Only an entirely port-preserving pool may opt out of path checks. */
    j = json_object_new_object();
    t->udp_pool_blade_count = t->verified_exits;
    assert(announce_sym_window(c, t, j, OP_FAM_V4) == 2);
    assert(op_integer(j, "udpMultiEgressPreserved") == 1);
    assert(t->own_udp_multi_egress_preserved && !udp_path_enabled(t));
    json_object_put(j);
    free(c);
}

static void test_egress(void) {
    fastp2p_client *c = calloc(1, sizeof(*c));
    assert(c);
    tunnel *tx = &c->tunnels[0], *rx = &c->tunnels[1];
    tx->transport = FASTP2P_TRANSPORT_TCP;
    tx->family = OP_FAM_V4;
    tx->tcp_mapping = FP_TCP_MAP_STABLE;
    tx->local_port = 65309;
    c->gateway_addr[OP_FAM_V4] = endpoint("192.0.2.1", 27183);
    c->gateway = endpoint("198.18.0.56", 27183);
    op_addr low = endpoint("198.17.255.255", 1), high = endpoint("198.20.0.0", 1);
    assert(!op_addr_is_fake_ipv4(&low) && !op_addr_is_fake_ipv4(&high));
    assert(op_addr_is_fake_ipv4(&c->gateway) && !public_ipv4(&c->gateway));
    c->stun_count = 2;
    strcpy(c->stun_host[0], "198.18.0.9");
    strcpy(c->stun_host[1], "203.0.113.55");
    c->stun_port[0] = c->stun_port[1] = 3478;
    udp_stun_resolve_start(c);
    assert(c->stun_resolve_state[0] == 2 && c->stun_resolve_state[1] == 1);
    rx->peer_ready[OP_FAM_V4] = 1;
    rx->mapped_ports[OP_FAM_V4] = 4321;
    address_copy(rx->mapped_text[OP_FAM_V4], "203.0.113.5");
    address_copy(rx->peer_text[OP_FAM_V4], "192.0.2.1");
    assert(!family_usable(c, rx, OP_FAM_V4));
    address_copy(rx->peer_text[OP_FAM_V4], "198.18.0.56");
    assert(!family_usable(c, rx, OP_FAM_V4));
    address_copy(rx->peer_text[OP_FAM_V4], "198.51.100.10");
    assert(family_usable(c, rx, OP_FAM_V4));
    fp_tcp_family *cat = &c->tcp_nat.family[OP_FAM_V4];
    cat->target_count = 3;
    cat->targets[0].address = c->gateway;
    cat->targets[1].address = endpoint("203.0.113.55", 3478);
    cat->targets[2].address = endpoint("203.0.113.56", 3478);
    op_addr source = endpoint("198.18.0.1", tx->local_port);
    op_addr first = endpoint("203.0.113.7", 14723);
    fp_tcp_family *probe = fp_tcp_punch_sample_start(cat, &source, &first);
    assert(probe && op_addr_port(&probe->source) == tx->local_port);
    if (op_underlay_physical_enabled())
        assert(addr_is_unspecified(&probe->source));
    fp_tcp_punch_sample_free(probe);
    op_addr votes[FP_TCP_PROBE_MAX];
    fp_tcp_family sample = {0};
    sample.samples = 5;
    sample.source_port = tx->local_port;
    sample.mapped[0] = endpoint("203.0.113.7", 14723);
    for (unsigned i = 1; i <= 3; ++i) {
        sample.mapped[i] = endpoint("198.51.100.10", 6009);
        sample.local_ports[i] = tx->local_port;
    }
    sample.mapped[4] = endpoint("198.51.100.10", 5555);
    sample.local_ports[4] = 5555; /* another socket */
    /* A proxy STUN reply may report a real gateway unknown to this side. */
    sample.target_used[1] = endpoint("198.18.0.8", 3478);
    assert(tcp_sample_egress(c, tx, &sample, votes) == 3);
    sample.target_used[1] = endpoint("203.0.113.55", 3478);
    assert(tcp_sample_egress(c, tx, &sample, votes) == 4);
    assert(tx->egress_count == 2);
    tx->pool_addr_count = 3;
    tx->pool_addrs[0] = endpoint("192.0.2.1", 1234);
    tx->pool_addrs[1] = endpoint("198.19.255.255", 1234);
    tx->pool_addrs[2] = endpoint("203.0.113.9", 1234); /* old catalog */
    json_object *j = json_tokener_parse("{\"fromIP\":\"198.51.100.10\",\"coneNatPort\":6009}");
    publish_tcp_pool(c, tx, j);
    assert(json_object_array_length(json_object_object_get(j, "v4Pool")) == 3);
    assert(json_object_object_get(j, "tcpEgress"));
    rx->peer_addr = sample.mapped[1];
    learn_tcp_mapping_client(c, rx, j);
    op_addr targets[TCP_EGRESS_TARGET_MAX];
    unsigned n = tcp_egress_targets(c, rx, mono(), 6009, targets);
    assert(n == 2 && has_endpoint(targets, n, "203.0.113.7", 14723));
    assert(has_endpoint(targets, n, "198.51.100.10", 6009));
    json_object_put(j);
    /* Real STUN observations from the punch socket can disagree with a
     * proxy's mapping. Never promote a singleton or mismatched ports. */
    tx->mapped_port = 22104;
    udp_blade_sample *udp = &tx->udp_sample;
    udp->blade_count = 3;
    udp->blade_done[0] = udp->blade_done[1] = udp->blade_done[2] = 1;
    udp->blade_mapped[0] = endpoint("198.51.100.10", 7020);
    udp->blade_mapped[1] = endpoint("192.0.2.1", 7020);
    udp->blade_mapped[2] = udp->blade_mapped[0];
    assert(!udp_direct_mapping(c, tx, mono()));
    udp->blade_mapped[2] = endpoint("203.0.113.7", 7021);
    assert(!udp_direct_mapping(c, tx, mono()) && tx->mapped_port == 22104);
    op_addr_set_port(&udp->blade_mapped[2], 7020);
    assert(udp_direct_mapping(c, tx, mono()) && tx->mapped_port == 7020);
    assert(tx->udp_pool_blade_count == 2 && tx->mapped_ports[OP_FAM_V4] == 7020);
    assert(!strcmp(tx->mapped_text[OP_FAM_V4], "198.51.100.10"));

    /* The gateway and STUN can see the same address but different ports. */
    tx->pool_addr_count = 0;
    sample.mapped[0] = endpoint("198.51.100.10", 14731);
    for (unsigned i = 1; i <= 3; ++i)
        op_addr_set_port(&sample.mapped[i], 6027);
    assert(tcp_sample_egress(c, tx, &sample, votes) == 4);
    j = json_tokener_parse("{\"fromIP\":\"198.51.100.10\",\"coneNatPort\":6027}");
    publish_tcp_pool(c, tx, j);
    assert(!json_object_object_get(j, "v4Pool"));
    learn_tcp_mapping_client(c, rx, j);
    n = tcp_egress_targets(c, rx, mono(), 6027, targets);
    assert(n == 2 && has_endpoint(targets, n, "198.51.100.10", 6027));
    assert(has_endpoint(targets, n, "198.51.100.10", 14731));
    assert(op_addr_port(&targets[0]) == 6027);
    rx->lan = 1;
    assert(!tcp_egress_targets(c, rx, mono(), 6027, targets));
    rx->lan = 0;
    sample.fresh_source = 1;
    assert(!tcp_sample_egress(c, tx, &sample, votes));
    assert(!tx->egress_count);
    json_object_put(j);

    /* A hint cannot add new destinations, privileged ports or duplicate IPs. */
    j = json_tokener_parse("{\"fromIP\":\"203.0.113.7\",\"tcpEgress\":["
        "\"203.0.113.9\",6009,0,\"203.0.113.7\",22,0,\"203.0.113.7\",6009,65536,"
        "\"203.0.113.7\",\"6009\",0,\"203.0.113.7\",6027,6027,\"203.0.113.7\",6028,0]}");
    learn_tcp_mapping_client(c, rx, j);
    n = tcp_egress_targets(c, rx, mono(), 6009, targets);
    assert(n == 1 && has_endpoint(targets, n, "203.0.113.7", 6027));
    json_object_put(j);

    /* Old peers supply IPs only, sometimes with a per-IP blade port. */
    j = json_tokener_parse("{\"v4Pool\":[\"192.0.2.1\",\"198.18.0.56\",\"10.0.0.1\",\"203.0.113.7\"],"
        "\"tcpPoolAddr\":[\"192.0.2.1\",\"198.51.100.10\"],\"tcpPoolSpan\":[2000,2010],"
        "\"tcpPoolBlades\":[\"192.0.2.1\",6009,0,\"203.0.113.7\",14723,0],"
        "\"udpPoolBlades\":[\"192.0.2.1\",6009,0,\"203.0.113.7\",6009,0],"
        "\"symBase\":6009,\"symCount\":128}");
    learn_tcp_mapping_client(c, rx, j);
    learn_sym_window_client(c, rx, j);
    assert(!rx->peer_egress_count && rx->peer_pool_addr_count == 2);
    assert(rx->peer_udp_blade_count == 1 && rx->peer_blade_count == 1);
    n = tcp_egress_targets(c, rx, mono(), 6009, targets);
    assert(n == 2 && has_endpoint(targets, n, "203.0.113.7", 14723));
    assert(has_endpoint(targets, n, "198.51.100.10", 6009));
    json_object_put(j);
    free(c);
}

static void test_mixed_tcp_mapping(void) {
    fastp2p_client *c = calloc(1, sizeof(*c));
    assert(c);
    tunnel *t = &c->tunnels[0], *rx = &c->tunnels[1];
    t->family = rx->family = OP_FAM_V4;
    t->transport = FASTP2P_TRANSPORT_TCP;
    t->local_port = 15732;
    op_addr source = endpoint("192.0.2.10", t->local_port);
    op_addr gateway_mapping = endpoint("203.0.113.7", 41180);
    fp_tcp_family *cat = &c->tcp_nat.family[OP_FAM_V4];
    cat->targets[0].address = endpoint("192.0.2.1", 27180);
    cat->targets[1] = (fp_tcp_probe_target){endpoint("192.0.2.2", 3478), 1};
    cat->targets[2] = (fp_tcp_probe_target){endpoint("192.0.2.2", 19302), 1};
    cat->targets[3] = (fp_tcp_probe_target){endpoint("192.0.2.3", 3478), 1};
    cat->target_count = 4;
    for (unsigned i = 0; i < 3; ++i) {
        cat->target_used[i] = cat->targets[i + 1].address;
        cat->mapped[i] = endpoint("203.0.113.7", 60897);
        cat->local_ports[i] = 60897;
    }
    cat->samples = 2;
    assert(!tcp_mixed_sample_start(c, &source, &gateway_mapping, NULL));
    cat->samples = 3;
    fp_tcp_family *s = tcp_mixed_sample_start(c, &source, &gateway_mapping, NULL);
    assert(s && s->target_count == 2 && s->source_port == t->local_port && !s->fresh_source);
    assert(!same_ip(&s->targets[0].address, &s->targets[1].address));
    for (unsigned i = 1; i <= 2; ++i) {
        s->samples = i + 1;
        s->target_used[i] = s->targets[i - 1].address;
        s->local_ports[i] = t->local_port;
        s->mapped[i] = endpoint("203.0.113.7", t->local_port);
        tcp_note_mixed_egress(c, t, s);
        assert(t->egress_count == (i == 2));
    }
    json_object *j = json_tokener_parse("{\"fromIP\":\"203.0.113.7\"}");
    publish_tcp_pool(c, t, j);
    learn_tcp_egress(c, rx, j);
    op_addr pair[2];
    assert(tcp_peer_port_pair(rx, pair));
    assert(has_endpoint(pair, 1, "203.0.113.7", 15732));
    assert(has_endpoint(pair + 1, 1, "203.0.113.7", 41180));
    assert(!c->tcp_port_preserving_v4 && t->tcp_mapping != FP_TCP_MAP_STABLE);
    s->mapped[2] = endpoint("203.0.113.8", t->local_port);
    tcp_note_mixed_egress(c, t, s);
    assert(!t->egress_count);
    json_object_put(j);
    fp_tcp_punch_sample_free(s);
    free(c);
}

static void test_mixed_tcp_connect(void) {
    fastp2p_client *c = calloc(1, sizeof(*c));
    assert(c);
    tunnel *t = &c->tunnels[0];
    op_socket listeners[2];
    for (unsigned i = 0; i < 2; ++i) {
        listeners[i] = socket_bound(0, "127.0.0.1", 0, BIND_DEFAULT);
        assert(listeners[i] >= 0 && !op_listen(listeners[i], 1));
    }
    op_socket source = socket_bound(0, "127.0.0.1", 0, BIND_REUSE_PORT);
    assert(source >= 0);
    t->local_port = socket_port(source);
    t->family = OP_FAM_V4;
    t->peer_addr = endpoint("127.0.0.1", socket_port(listeners[0]));
    address_copy(c->local_ip[OP_FAM_V4], "127.0.0.1");
    /* The parser test above exercises the public-IP ACL. Substitute loopback
     * after parsing so both real connect attempts stay on this host. */
    t->peer_egress[0] = (tcp_egress){INADDR_LOOPBACK, socket_port(listeners[0]), socket_port(listeners[1])};
    t->peer_egress_count = 1;
    t->state = T_TCP_CONNECT;
    t->spray_passes = 1;
    t->spray_plan_birthday = 1;
    t->spray_plan_total = 2;
    tcp_spray_inject_batch(c, t, mono());
    assert(t->spray_count == 2 && t->spray_plan_cursor == t->spray_plan_total);
    for (unsigned i = 0; i < 2; ++i) {
        op_pollfd ready = {listeners[i], POLLIN, 0};
        assert(op_poll(&ready, 1, 1000) == 1);
        op_addr from = {0};
        from.len = sizeof(from.u.storage);
        op_socket accepted = op_accept(listeners[i], &from.u.sa, &from.len);
        assert(accepted >= 0 && op_addr_port(&from) == t->local_port);
        tunnel connected = {.fd = accepted, .transport = FASTP2P_TRANSPORT_TCP};
        connected.peer_addr = endpoint("192.0.2.9", 9); /* must ignore the signalled candidate */
        json_object *o = json_object_new_object();
        report_direct(&connected, mono(), o);
        char expected[48];
        snprintf(expected, sizeof(expected), "127.0.0.1:%u", (unsigned)t->local_port);
        assert(!strcmp(op_string(o, "remote"), expected));
        assert(!strcmp(op_string(o, "protocol"), "tcp"));
        assert(!strcmp(op_string(o, "interfaceSource"), "source"));
        assert(op_string(o, "interface")[0]);
        json_object_put(o);
        op_close(accepted);
        op_close(listeners[i]);
    }
    tcp_spray_close(c, t);
    op_close(source);
    free(c);
}

/* Drive the legacy UDP receiver with real datagrams and a synthetic clock. */
static void test_udp_nomination(int confirmed, int via_node) {
    fastp2p_client *c = calloc(1, sizeof(*c));
    assert(c);
    tunnel *t = &c->tunnels[0];
    t->state = T_PUNCH;
    t->id = 42;
    t->transport = FASTP2P_TRANSPORT_QUIC;
    t->udp_punch_role = UDP_PUNCH_RECEIVE;
    t->relay_wait = via_node;
    t->node_grant = via_node ? 7 : 0;
    t->fd = socket_bound(1, "127.0.0.1", 0, 0);
    t->udp_candidates[0] = socket_bound(1, "127.0.0.1", 0, 0);
    t->udp_candidate_count = 1;
    op_socket sender = socket_bound(1, "127.0.0.1", 0, 0);
    assert(t->fd >= 0 && t->udp_candidates[0] >= 0 && sender >= 0);
    op_addr first = endpoint("127.0.0.1", socket_port(t->fd));
    op_addr second = endpoint("127.0.0.1", socket_port(t->udp_candidates[0]));
    op_addr peer = endpoint("127.0.0.1", socket_port(sender));
    json_object *j = json_tokener_parse("{\"id\":42}");
    uint64_t now = mono();
    t->deadline = now + 3 * NS;
    assert(!udp_packet(sender, &first, 4, 0, j));
    op_pollfd readable = {t->fd, POLLIN, 0};
    assert(op_poll(&readable, 1, 1000) == 1);
    read_udp_punch(c, 0, peer, j, now);
    assert(t->udp_sub0_seen && !t->udp_sub1_seen);
    read_udp_punch(c, 0, peer, j, now + 300 * MS);
    assert(t->state == T_PUNCH && t->udp_candidate_count == 1);
    if (confirmed) {
        assert(!udp_packet(sender, &second, 4, 2, j));
        readable = (op_pollfd){t->udp_candidates[0], POLLIN, 0};
        assert(op_poll(&readable, 1, 1000) == 1);
        read_udp_punch(c, 0, peer, j, now + 320 * MS);
    } else {
        read_udp_punch(c, 0, peer, j, now + UDP_PUNCH_MULTIPATH_WAIT);
    }
    assert(t->state == T_UNDERLAY && !t->udp_candidate_count);
    assert(socket_port(t->fd) == op_addr_port(confirmed ? &second : &first));
    json_object_put(j);
    op_close(t->fd);
    op_close(sender);
    free(c);
}

/* The gateway grants a separate QUIC leg. Its relay frame state must not
 * force legacy punching when R advertises an ordered mapping window. */
static void test_node_udp_role(void) {
    fastp2p_client *c = calloc(1, sizeof(*c));
    assert(c);
    tunnel *t = &c->tunnels[0];
    t->family = OP_FAM_V4;
    t->transport = FASTP2P_TRANSPORT_QUIC;
    strcpy(t->mode, "udppunch");
    t->peer_ready[OP_FAM_V4] = 1;
    strcpy(t->peer_text[OP_FAM_V4], "203.0.113.9");
    strcpy(t->mapped_text[OP_FAM_V4], "198.51.100.7");
    t->local_port = t->mapped_port = t->mapped_ports[OP_FAM_V4] = 32000;
    t->udp_punch_order = 1;
    t->udp_peer_kind = 2;
    t->sym_base = t->remote_ports[OP_FAM_V4] = 34000;
    t->sym_count = 128;
    assert(ordered_udp_role(c, t) == UDP_PUNCH_SEND && udp_window_allowed(t));
    t->relay_wait = 1;
    assert(ordered_udp_role(c, t) == UDP_PUNCH_LEGACY && !udp_window_allowed(t));
    t->node_grant = 7;
    assert(ordered_udp_role(c, t) == UDP_PUNCH_SEND && !udp_window_allowed(t));
    t->mapped_port = t->mapped_ports[OP_FAM_V4] = 32001;
    assert(udp_window_allowed(t));
    t->sym_count = 0;
    assert(ordered_udp_role(c, t) == UDP_PUNCH_LEGACY);
    t->udp_punch_kind = 2;
    assert(ordered_udp_role(c, t) == UDP_PUNCH_RECEIVE);
    t->state = T_PUNCH;
    t->initiator = t->keyed = 1;
    assert(node_can_retry(t));
    fp_node_dial *d = node_dial(c, 0);
    assert(d && !node_dial(c, 99));
    d->grant = 99;
    d->until = 100;
    d->session = 7;
    assert(node_dial(c, 99) == d);
    node_redial(c, d, 100);
    assert(!node_dial(c, 99) && !d->session);
    t->node_fast_at = 10;
    assert(!node_fast_retry_due(t, 9) && node_fast_retry_due(t, 10));
    t->node_progress = true;
    assert(!node_fast_retry_due(t, 11));
    t->node_progress = false;
    t->state = T_REPLY;
    assert(node_fast_retry_due(t, 11));
    t->state = T_QUIC;
    assert(!node_can_retry(t));
    t->state = T_PUNCH;
    t->node_retries = FP_NODE_QUICK_TRIES;
    assert(node_can_retry(t) && !node_fast_retry_due(t, 11));
    t->node_retries = FP_NODE_RETRIES;
    assert(!node_can_retry(t) && node_can_rebind(t));
    t->state = T_PROBE;
    assert(node_can_rebind(t));
    t->state = T_TIME;
    assert(node_can_rebind(t));
    t->state = T_QUIC;
    assert(!node_can_rebind(t));
    t->state = T_PUNCH;
    t->node_retries = FP_NODE_RETRIES - 1;
    assert(node_can_retry(t));
    t->crypto.tx_seq = 1;
    assert(!node_can_retry(t) && !node_can_rebind(t));
    t->crypto.tx_seq = 0;
    t->crypto.rx_started = 1;
    assert(!node_can_retry(t));
    t->crypto.rx_started = 0;
    t->state = T_ACTIVE;
    assert(!node_can_retry(t));
    t->transport = FASTP2P_TRANSPORT_TCP;
    assert(ordered_udp_role(c, t) == UDP_PUNCH_LEGACY && !udp_window_allowed(t));
    free(c);
}

/* Feed authenticated outer frames through the real parser. A and B share
 * carriers with independent sessions. No network service is involved. */
static void mux_input(fastp2p_client *c, int i, fp_crypto *peer, uint8_t *msg, size_t n) {
    uint8_t wire[2048];
    size_t used;
    assert(!fp_seal(peer, TUN_NODE_MUX, 0, msg, n, wire, sizeof(wire), &used));
    tunnel_message(c, i, TUN_NODE_MUX, wire, used);
}

/* Pump the real sealed MUX frames between a consumer and a provider. */
static void move_frame(tunnel *from, fastp2p_client *to) {
    uint16_t main, sub;
    uint8_t *body;
    size_t n;
    assert(op_frame_take(&from->tx, &main, &sub, &body, &n) == 1);
    assert(main == 4 && sub == TUN_NODE_MUX);
    tunnel_message(to, 0, sub, body, n);
    free(body);
}

static void test_paired_move(opq *quic) {
    fastp2p_client *a = calloc(1, sizeof(*a)), *r = calloc(1, sizeof(*r));
    assert(a && r);
    a->node_id = op_node_id("a");
    r->node_id = op_node_id("r");
    a->node_use = r->node_serve = true;
    a->login_ok = a->ws_connected = r->login_ok = r->ws_connected = 1;
    uint64_t now = mono();
    uint8_t key[32] = {4}, request[FP_SITE_REQUEST_SIZE], reply[66] = {0};
    fp_sdwan mesh = {0};
    a->sdwan = &mesh;
    mesh.peer_count = mesh.table.count = 1;
    mesh.address = 0x0a000001;
    mesh.table.routes[0] = (fp_sdwan_route){.network = mesh.address + 1, .bits = 32, .owner = 0};
    strcpy(mesh.peers[0].node, "b");
    a->site_mesh = fp_site_mesh_create(NULL, site_deliver, a);
    assert(fp_site_mesh_request(a->site_mesh, &mesh, a->node_id, now, request) == 8);
    memcpy(reply, request, 8);
    op_put64(reply + 10, op_node_id("b"));
    reply[18] = reply[22] = 10;
    reply[21] = 1;
    reply[25] = 2;
    op_put64(reply + 26, 42);
    memcpy(reply + 34, key, sizeof(key));
    fp_site_mesh_apply(a->site_mesh, &mesh, a->node_id, now, reply, sizeof(reply));
    assert(fp_site_mesh_grant(a->site_mesh, &mesh, 0, now) == 42);
    tunnel *pa = &a->tunnels[0], *pr = &r->tunnels[0], *u = &a->tunnels[1], *v = &r->tunnels[1];
    for (int i = 0; i < 4; ++i) {
        tunnel *t = (i & 1 ? r : a)->tunnels + (i / 2);
        tunnel_reset_empty(t);
        t->state = T_ACTIVE;
        t->transport = FASTP2P_TRANSPORT_QUIC;
        t->quic = quic;
        t->id = i < 2 ? 11 : 12;
        t->peer_id = (i & 1 ? a : r)->node_id;
        strcpy(t->peer, i & 1 ? "a" : "r");
        t->site_verified_until = now + 10 * NS;
        t->site_last_proof = now;
        if (i < 2) {
            t->keyed = t->key_acked = t->cert_checked = 1;
            assert(!fp_crypto_init(&t->crypto, key, 11, a->node_id, r->node_id, i == 0));
        }
    }
    u->relay_ready = v->relay_ready = u->relay_wait = u->keyed = 1;
    strcpy(u->relay_peer, "b");
    u->node_until = now + 10 * NS;
    u->node_grant = 42;
    u->session = v->node_pair = 100;
    v->relay_link = 0;
    r->relays[0] = (relay_link){.used = 1, .session = 100, .ta = 1, .tb = 2};
    fp_node_permit *permit = &r->node_permits.permits[0];
    permit->session = 100;
    permit->expires = now + 10 * NS;
    permit->joined[0] = permit->joined[1] = true;
    assert(!fp_crypto_init(&u->crypto, key, 100, a->node_id, op_node_id("b"), 1));
    u->crypto.tx_seq = 57;
    u->crypto.rx_started = 1;
    u->crypto.rx_max = 83;
    fp_crypto saved = u->crypto;
    pa->mux.capable = true;
    mux_move_start(a, u, now);
    assert(!op_buffer_size(&pa->tx)); /* FPM1 only */
    pa->mux.movable = true;
    a->relay_gap_until = now + NS;
    mux_move_start(a, u, now + 100 * MS);
    assert(!op_buffer_size(&pa->tx));
    a->relay_gap_until = 0;
    mux_move_start(a, u, now + 200 * MS);
    permit->expires = now;
    move_frame(pa, r);
    assert(!op_buffer_size(&pr->tx) && !v->mux.carrier);
    permit->expires = now + 10 * NS;
    mux_move_start(a, u, now + 3 * NS);
    move_frame(pa, r);
    /* A recycled parent slot cannot confirm the old proposal. */
    ++pa->id;
    move_frame(pr, a);
    --pa->id;
    assert(!op_buffer_size(&pa->tx) && !u->mux.carrier);
    mux_move_start(a, u, now + 5 * NS);
    move_frame(pa, r);
    move_frame(pr, a);
    assert(!u->mux.carrier && !v->mux.carrier && u->mux.move.phase == FP_MUX_COMMIT);
    /* Losing proof before commit leaves the working pair untouched. */
    pr->site_verified_until = 0;
    move_frame(pa, r);
    move_frame(pr, a);
    assert(!u->mux.carrier && !v->mux.carrier && !u->mux.move.phase);
    pr->site_verified_until = now + 10 * NS;
    mux_move_start(a, u, now + 6 * NS);
    move_frame(pa, r);
    move_frame(pr, a);
    move_frame(pa, r);
    assert(!u->mux.carrier && v->mux.carrier);
    move_frame(pr, a);
    assert(fp_mux_bound(&u->mux, 0, 11, 100) && fp_mux_bound(&v->mux, 0, 11, 100));
    assert(!memcmp(&saved, &u->crypto, sizeof(saved)) && u->node_grant == 42);
    assert(v->relay_link == 0 && r->relays[0].ta == 1 && r->relays[0].tb == 2);
    assert(permit->joined[0] && permit->joined[1] && u->mux.drain_until && v->mux.drain_until);
    assert(u->site_test_next == 0 && u->site_verified_until > now);
    /* Carrier and old QUIC objects are borrowed from the listener fixture. */
    pa->quic = pr->quic = u->quic = v->quic = NULL;
    close_tunnel(a, 0, NULL);
    close_tunnel(r, 0, NULL);
    assert(!u->state && !v->state && !r->relays[0].used);
    fp_site_mesh_free(a->site_mesh);
    free(a);
    free(r);
}

static void test_node_mux(opq *quic) {
    fastp2p_client *c = calloc(1, sizeof(*c));
    assert(c);
    c->node_serve = c->login_ok = 1;
    uint8_t secret[FP_SESSION_SECRET] = {9};
    fp_crypto peers[2] = {0};
    for (int i = 0; i < 2; ++i) {
        tunnel *t = &c->tunnels[i];
        tunnel_reset_empty(t);
        t->state = T_ACTIVE;
        t->id = 30 + i;
        t->peer_id = 8 + i;
        t->transport = FASTP2P_TRANSPORT_QUIC;
        t->quic = quic;
        t->keyed = t->key_acked = t->cert_checked = true;
        assert(!fp_crypto_init(&t->crypto, secret, t->id, 7, t->peer_id, 1));
        assert(!fp_crypto_init(&peers[i], secret, t->id, 7, t->peer_id, 0));
        assert(mux_direct(t));
    }
    c->node_sync = c->ws_connected = true;
    c->node_next = 3 * NS;
    assert(node_due(c, 0, 1, 0, 0) && c->node_next == 270 * MS);
    assert(node_due(c, 1, 2, 99, 0));
    c->node_held[1] = 99;
    assert(!node_due(c, 1, 2, 99, 270 * MS));
    assert(node_due(c, 0, 1, 0, 270 * MS) && c->node_ask[0].next == 720 * MS);
    assert(node_due(c, 0, 1, 0, 720 * MS) && c->node_ask[0].next == 2220 * MS);
    assert(node_due(c, 1, 2, 0, 730 * MS));
    tunnel *p = &c->tunnels[0];
    strcpy(p->peer, "provider");
    p->peer_id = op_node_id(p->peer);
    p->site_verified_until = 100;
    p->site_last_proof = 3;
    p->mux.capable = true;
    c->mux_backoff[0].grant = 9;
    c->mux_backoff[0].failed = 4;
    c->mux_backoff[0].until = 7;
    assert(node_shared_slot(c, 9, p->peer, 8) < 0);
    p->site_last_proof = 5;
    assert(node_shared_slot(c, 9, p->peer, 6) < 0);
    assert(node_shared_slot(c, 9, p->peer, 7) == 0);
    c->relay_gap_until = 25;
    assert(node_shared_slot(c, 9, p->peer, 8) < 0);
    c->relay_gap_until = 0;
    assert(node_shared_slot(c, 9, "provider2", 8) < 0);
    assert(node_shared_slot(c, 9, p->peer, 100) < 0);
    tunnel retry = {0};
    retry.state = T_ACTIVE;
    retry.node_grant = 9;
    retry.session = 100;
    mux_attach(&retry, p, 0, 100, NS);
    assert(!mux_join_due(&retry, NS + 59 * MS));
    assert(mux_join_due(&retry, NS + 60 * MS));
    retry.mux.join_retries++;
    assert(!mux_join_due(&retry, NS + 159 * MS));
    assert(mux_join_due(&retry, NS + 160 * MS));
    retry.mux.accepted = NS + 170 * MS;
    assert(!mux_join_due(&retry, 2 * NS));
    retry.mux.accepted = 0;
    assert(!mux_join_due(&retry, 3 * NS));
    retry.mux.join_retries = 5;
    assert(!mux_join_due(&retry, NS + 1500 * MS));
    p->peer_id = 8;
    p->peer[0] = 0;
    uint8_t m[128] = {0};
    for (int j = 0; j < 2; ++j) {
        uint8_t permit[56] = {0};
        op_put64(permit, 100 + j);
        op_put64(permit + 8, 8);
        op_put64(permit + 16, 9);
        permit[24] = 5;
        permit[40] = 6;
        op_put64(m, 100 + j);
        op_put16(m + 8, TUN_RELAY_JOIN);
        op_put64(m + 10, 100 + j);
        op_put64(m + 18, 9);
        /* Before control delivery, even a valid JOIN cannot allocate a slot.
         * A later identical request is accepted once, after the permit. */
        m[26] = 5;
        mux_input(c, 0, &peers[0], m, 42);
        assert(!c->relays[0].used && !c->tunnels[2].state);
        assert(fp_node_allow(&c->node_permits, permit, sizeof(permit), mono()));
        m[26] = 1;
        mux_input(c, 0, &peers[0], m, 42);
        assert(!c->relays[0].used);
        m[26] = 5;
        mux_input(c, 0, &peers[0], m, 42);
        assert(c->relays[0].used && c->relays[0].tb < 0);
        mux_input(c, 0, &peers[0], m, 42);
        assert(!c->tunnels[3].state);
        if (!j) {
            op_put64(m + 18, 8);
            m[26] = 6;
            mux_input(c, 1, &peers[1], m, 42);
        } else {
            /* A shared leg must interoperate with B's dedicated JOIN. */
            tunnel *b = &c->tunnels[3];
            tunnel_reset_empty(b);
            b->state = T_ACTIVE;
            b->peer_id = 9;
            op_put64(m + 18, 8);
            m[26] = 6;
            relay_receive(c, 3, m + 10, 32);
        }
        assert(c->relays[0].tb == 3 && c->tunnels[2].relay_ready);
        assert(fp_mux_bound(&c->tunnels[2].mux, 0, 30, 100 + j));
        assert(!fp_mux_bound(&c->tunnels[2].mux, 0, 31, 100 + j));
        op_put16(m + 8, TUN_NODE_MUX);
        mux_input(c, 0, &peers[0], m, 54);
        op_put16(m + 8, TUN_SDWAN_IPV4);
        mux_input(c, 0, &peers[0], m, 53);
        assert(c->node_forwarded_packets == (unsigned)j);
        mux_input(c, 0, &peers[0], m, 54);
        assert(c->node_forwarded_bytes == (unsigned)(j + 1) * 20);
        op_put16(m + 8, FP_MUX_CLOSE);
        mux_input(c, 0, &peers[0], m, 10);
        assert(!c->relays[0].used && !c->tunnels[2].state && !c->tunnels[3].state);
        assert(mux_direct(&c->tunnels[0]) && mux_direct(&c->tunnels[1]));
    }
    for (int i = 0; i < 2; ++i) {
        c->tunnels[i].quic = NULL;
        close_tunnel(c, i, NULL);
        fp_crypto_clear(&peers[i]);
    }
    free(c);
}

/* Every half-open JOIN consumes capacity. A renewing pair can still
 * complete after a shrink; unrelated new sessions must wait. */
static void test_provider_capacity(void) {
    fastp2p_client *c = calloc(1, sizeof(*c));
    assert(c);
    c->node_serve = true;
    c->node_capacity = FP_NODE_CAPACITY;
    for (int i = 0; i < FP_NODE_CAPACITY; ++i) {
        uint8_t permit[56] = {0}, join[32] = {0};
        op_put64(permit, 100 + i);
        op_put64(permit + 8, 8);
        op_put64(permit + 16, 9 + i);
        permit[24] = 1;
        permit[40] = 2;
        assert(fp_node_allow(&c->node_permits, permit, sizeof(permit), mono()));
        op_put64(join, 100 + i);
        op_put64(join + 8, 9 + i);
        join[16] = 1;
        tunnel *t = &c->tunnels[i];
        tunnel_reset_empty(t);
        t->state = T_ACTIVE;
        t->peer_id = 8;
        relay_receive(c, i, join, sizeof(join));
        assert(t->relay_link == i && count_active_relays(c) == (unsigned)i + 1);
    }
    c->node_capacity = 1;
    assert(count_active_relays(c) == FP_NODE_CAPACITY);
    for (int i = 0; i < FP_NODE_CAPACITY; ++i)
        close_tunnel(c, i, NULL);
    assert(!count_active_relays(c));
    free(c);
}

static void test_filtered_egress_and_path_preference(void) {
    fastp2p_client *c = calloc(1, sizeof(*c));
    assert(c);
    tunnel *t = c->tunnels;
    c->gateway = endpoint("192.0.2.1", 27183);
    remember_known_v4_egress(c, &c->gateway);
    remember_known_v4_egress_text(c, "198.18.0.44");
    remember_known_v4_egress_text(c, "203.0.113.9");
    remember_known_v4_egress_text(c, "203.0.113.9");
    assert(c->known_v4_egress_count == 1);
    t->peer_addr = endpoint("198.51.100.10", 6009);
    json_object *j = json_tokener_parse("{\"v4Pool\":[\"192.0.2.1\",\"198.18.0.44\","
        "\"203.0.113.7\",\"203.0.113.7\",\"203.0.113.8\\u0000extra\"]}");
    assert(j);
    learn_peer_v4_egress_pool(c, t, j);
    assert(!t->peer_v4_egress_multi && t->peer_pool_addr_count == 2);
    json_object_put(j);
    j = json_tokener_parse("{\"v4Pool\":[\"203.0.113.7\",\"203.0.113.8\"]}");
    assert(j);
    learn_peer_v4_egress_pool(c, t, j);
    assert(t->peer_v4_egress_multi && t->peer_v4_pool_added_extra && t->peer_pool_addr_count == 3);
    json_object_put(j);

    app rule = {.sdwan = 1, .transport = FASTP2P_TRANSPORT_QUIC};
    strcpy(rule.peer, "remote-test");
    for (int i = 0; i < 4; ++i) {
        t[i].state = T_ACTIVE;
        t[i].relay_link = -1;
        t[i].keyed = t[i].key_acked = t[i].cert_checked = 1;
        t[i].transport = rule.transport;
        t[i].active_since = (unsigned)i + 1;
        strcpy(t[i].peer, rule.peer);
    }
    t[0].relay_wait = t[0].relay_ready = 1;
    strcpy(t[0].relay_peer, rule.peer);
    t[1].transport = FASTP2P_TRANSPORT_TCP;
    t[3].node_grant = 1;
    assert(active_rule_tunnel(c, &rule) == 2);
    t[2].key_acked = 0;
    assert(active_rule_tunnel(c, &rule) == 1);
    rule.sdwan = 0;
    assert(active_rule_tunnel(c, &rule) == 0);
    rule.no_relay = 1;
    assert(active_rule_tunnel(c, &rule) == -1);
    free(c);
}

/* A deterministic outgoing probe trace, independent of traffic and wall time.
 * Skipped sequence numbers simulate missing responses, not a failed socket. */
static void direct_reply(fastp2p_client *c, int ti, unsigned sequence, uint64_t sent, unsigned ms) {
    tunnel *t = &c->tunnels[ti];
    t->site_checks[0].sent = sent;
    t->site_checks[0].sequence = sequence;
    op_put64(t->site_checks[0].nonce, sequence);
    native_proof(c, ti, t->site_checks[0].nonce, sent + ms * MS, false, false);
}

static void test_direct_recovery(void) {
    fastp2p_client *c = calloc(1, sizeof(*c));
    assert(c);
    tunnel *t = &c->tunnels[0], *other = &c->tunnels[1];
    t->state = T_ACTIVE;
    t->keyed = t->key_acked = 1;
    t->relay_link = -1;
    t->transport = FASTP2P_TRANSPORT_TCP;
    app a = {.synced = 1, .tunnel_index = 0};
    uint64_t at = NS;
    direct_reply(c, 0, 1, at, 20);
    assert(!preferred_proof(t, at + 20 * MS));
    /* No fallback: never suppress the only working tunnel. */
    assert(mesh_choose(c, 0, &a, at + 20 * MS).kind == FP_ROUTE_DIRECT);
    for (unsigned i = 2; i <= 3; ++i)
        direct_reply(c, 0, i, at + (i - 1) * SITE_NATIVE_PROBE, 20);
    uint64_t expiry = t->site_verified_until;
    assert(preferred_proof(t, expiry - 1) && !preferred_proof(t, expiry));
    /* Cross-expiry, out-of-order and replayed proofs cannot advance recovery. */
    direct_reply(c, 0, 4, expiry - MS, 10);
    assert(t->site_verified_until == expiry);
    direct_reply(c, 0, 5, expiry, 20);
    direct_reply(c, 0, 7, expiry + 400 * MS, 20);
    direct_reply(c, 0, 6, expiry + 200 * MS, 240);
    direct_reply(c, 0, 7, expiry + 400 * MS, 60);
    assert(t->direct.consecutive == 1);
    direct_reply(c, 0, 8, expiry + 600 * MS, 20);
    assert(!preferred_proof(t, expiry + 620 * MS));
    direct_reply(c, 0, 9, expiry + 800 * MS, 20);
    assert(preferred_proof(t, expiry + 820 * MS));

    /* Two more short-lived recoveries lengthen the observation window.
     * Simultaneously keep the opposite direction healthy. */
    unsigned sequence = 10, reverse = 0;
    uint64_t next_reverse = t->site_verified_until - 2 * SITE_NATIVE_PROBE;
    for (unsigned round = 1; round <= 3; ++round) {
        at = t->site_verified_until;
        unsigned steps = round == 1 ? 5 : 10;
        for (unsigned i = 0; i <= steps; ++i) {
            uint64_t sent = at + i * SITE_NATIVE_PROBE;
            direct_reply(c, 0, sequence++, sent, 15);
            while (next_reverse <= sent) {
                direct_reply(c, 1, ++reverse, next_reverse, 30);
                next_reverse += SITE_NATIVE_PROBE;
            }
            assert(preferred_proof(t, sent + 30 * MS) == (i == steps));
            assert(preferred_proof(other, sent + 30 * MS));
        }
        assert(!preferred_proof(t, t->site_verified_until));
    }
    at = t->site_verified_until + 31 * NS;
    for (unsigned i = 0; i < 3; ++i)
        direct_reply(c, 0, sequence++, at + i * SITE_NATIVE_PROBE, 20);
    assert(preferred_proof(t, at + 420 * MS) && !t->direct.penalty);

    /* The active lease absorbs jitter but stays below the idle deadline.
     * A hard failure overrides an unexpired proof. */
    t->site_active_until = at + 10 * NS;
    at += 600 * MS;
    direct_reply(c, 0, sequence++, at, 20);
    assert(t->site_verified_until == at + SITE_BUSY_LEASE);
    bool extended = false;
    for (int i = 0; i < 20; ++i) {
        at += 130 * MS;
        direct_reply(c, 0, sequence++, at, i % 2 ? 5 : 118);
        assert(t->site_verified_until <= at + SITE_NATIVE_LEASE);
        extended |= t->site_verified_until > at + SITE_WAN_LEASE;
    }
    assert(extended && preferred_proof(t, at + 120 * MS));
    t->state = 0;
    assert(mesh_choose(c, 0, &a, at + 120 * MS).kind == FP_ROUTE_NONE);

    /* One answer per second for 12 seconds would produce 24 switches with
     * immediate promotion. With a ready site, the sender should stay put. */
    fp_route_stats stats = {0}, immediate = {0};
    t->state = T_ACTIVE;
    at += 2 * NS;
    fp_route_sent(&stats, FP_ROUTE_SITE, 20, at, 0, 0);
    fp_route_sent(&immediate, FP_ROUTE_SITE, 20, at, 0, 0);
    for (unsigned i = 0; i < 12; ++i) {
        at += NS;
        sequence += 5;
        direct_reply(c, 0, sequence, at, 20);
        for (unsigned ms = 20; ms <= 920; ms += 900) {
            uint64_t now = at + ms * MS;
            bool valid = t->site_verified_until > now;
            assert(valid == (ms == 20));
            fp_route_kind old = fp_net_choose(FP_ROUTE_DIRECT, valid, false, true);
            fp_route_sent(&immediate, old, 20, now, valid, !valid);
            fp_route_kind kind = fp_net_choose(FP_ROUTE_DIRECT, preferred_proof(t, now), false, true);
            fp_route_sent(&stats, kind, 20, now, valid, !valid);
        }
    }
    assert(immediate.switches == 24 && !stats.switches && stats.last == FP_ROUTE_SITE);
    free(c);
}

static int diagnostic_input(void *arg, uint8_t *packet, size_t cap) {
    (void)arg; (void)packet; (void)cap;
    return 0;
}

/* Exercise the actual encoder with a fake clock. The baseline enables the
 * old full-field serializer for this benchmark only, never on a live WSS. */
static void report_cost(fastp2p_client *c, uint64_t start, int active, int layered) {
    unsigned rounds = getenv("FASTPEER_REPORT_BENCH") ? 500 : 1;
    size_t bytes = 0, frames = 0;
    clock_t begin = clock();
    for (unsigned j = 0; j < rounds; ++j) {
        memset(&c->reports, 0, sizeof(c->reports));
        c->sdwan_report_at = 0;
        c->reports.request = layered;
        c->reports.until = layered ? 0 : UINT64_MAX;
        for (unsigned i = 0; i < 12; ++i) {
            if (active)
                c->sdwan->peers[0].traffic.bytes[FP_ROUTE_DIRECT].rx += 64;
            report_sdwan(c, start + i * 5 * NS);
            size_t n = op_buffer_size(&c->ws_tx);
            frames += n > 0;
            bytes += n;
            op_buffer_consume(&c->ws_tx, n);
        }
    }
    assert(frames == rounds * (layered && !active ? 2u : 12u));
    if (rounds > 1)
        printf("reports active=%d layered=%d frames=%zu bytes=%zu cpu_us=%.2f\n",
               active, layered, frames / rounds, bytes / rounds,
               1e6 * (clock() - begin) / CLOCKS_PER_SEC / rounds);
}

static json_object *take_report(fastp2p_client *c, uint16_t expected, const char *kind) {
    uint16_t main, sub;
    uint8_t *body;
    size_t len;
    assert(op_frame_take(&c->ws_tx, &main, &sub, &body, &len) == 1);
    assert(main == 6 && sub == expected && !op_buffer_size(&c->ws_tx));
    json_object *j = op_json(body, len);
    assert(j && (!kind || !strcmp(op_string(j, "kind"), kind)));
    assert(!strstr((char *)body, "\"remote\"") && !strstr((char *)body, "\"probeUs\""));
    if (getenv("FASTPEER_TEST_REPORTS"))
        printf("%s\n", (char *)body);
    free(body);
    return j;
}

static void test_report_modes(fastp2p_client *c, uint64_t start) {
    fp_sdwan *s = c->sdwan;
    const char *off = "{\"version\":1,\"request\":2,\"seconds\":0}";
    control_message(c, 6, 12, (const uint8_t *)off, strlen(off));
    assert(!c->reports.until && c->reports.request == 2);
    report_sdwan(c, start);
    json_object *j = take_report(c, 13, "full");
    assert(op_integer(j, "seq") == 1 && !op_integer(j, "detail"));
    json_object_put(j);
    report_sdwan(c, start + 5*NS);
    assert(!op_buffer_size(&c->ws_tx));
    sdwan_queued(s, 0, NULL, FP_ROUTE_DIRECT, 64, start + 6*NS);
    report_sdwan(c, start + 6*NS);
    j = take_report(c, 13, "event");
    json_object *l = json_object_array_get_idx(op_get(j, "links"), 0);
    json_object *h = op_get(op_get(l, "diagnostics"), "history");
    assert(json_object_array_length(h) == 1 && op_integer(json_object_array_get_idx(h, 0), "seq") == 2);
    json_object_put(j);
    s->peers[0].traffic.bytes[FP_ROUTE_DIRECT].rx++;
    report_sdwan(c, start + 10*NS);
    j = take_report(c, 13, "delta");
    assert(op_integer(j, "seq") == 3);
    assert(!op_get(json_object_array_get_idx(op_get(j, "links"), 0), "diagnostics"));
    json_object_put(j);
    report_sdwan(c, start + 40*NS);
    j = take_report(c, 13, "delta");
    assert(!json_object_array_length(op_get(j, "links")));
    json_object_put(j);
    report_sdwan(c, start + 60*NS);
    json_object_put(take_report(c, 13, "full"));
    c->reports.until = start + 61*NS;
    report_sdwan(c, start + 61*NS);
    json_object_put(take_report(c, 13, "full"));
    c->ws = NULL;
    s->peers[0].traffic.bytes[FP_ROUTE_DIRECT].rx++;
    report_sdwan(c, start + 66*NS);
    assert(c->reports.seq == 6 && !c->sdwan_report_at);
    c->ws = (CURL *)c;
    report_sdwan(c, start + 67*NS);
    json_object_put(take_report(c, 13, "full"));
    s->peer_count = 0;
    report_sdwan(c, start + 72*NS);
    j = take_report(c, 13, "full");
    assert(!json_object_array_length(op_get(j, "links")));
    json_object_put(j);
    s->peer_count = 1;
    memset(&c->reports, 0, sizeof(c->reports));
    c->sdwan_report_at = 0;
    report_sdwan(c, start + 75*NS);
    json_object_put(take_report(c, 11, NULL));
    /* A burst from peer 0 must not accelerate peer 1 counter updates. */
    c->reports.request = 3;
    c->sdwan_report_at = 0;
    s->peer_count = 2;
    s->peers[1].app_index = 1;
    strcpy(s->peers[1].node, "other-peer");
    strcpy(c->apps[1].peer, "other-peer");
    report_sdwan(c, start + 76*NS);
    op_buffer_clear(&c->ws_tx);
    ++s->peers[1].traffic.bytes[FP_ROUTE_SITE].rx;
    sdwan_queued(s, 0, NULL, FP_ROUTE_SITE, 64, start + 76*NS + MS);
    report_sdwan(c, start + 76*NS + MS);
    assert(!op_buffer_size(&c->ws_tx));
    report_sdwan(c, start + 76*NS + 250*MS);
    assert(op_buffer_size(&c->ws_tx) && !s->peers[1].reported.bytes[FP_ROUTE_SITE].rx);
    op_buffer_clear(&c->ws_tx);
    report_sdwan(c, start + 81*NS);
    assert(op_buffer_size(&c->ws_tx) && s->peers[1].reported.bytes[FP_ROUTE_SITE].rx == 1);
    op_buffer_clear(&c->ws_tx);
    s->peer_count = 1;
    for (int active = 0; active <= 1; ++active)
        for (int layered = 0; layered <= 1; ++layered)
            report_cost(c, start + 85*NS, active, layered);
    op_buffer_clear(&c->ws_tx);
}

/* Use an actual shared QUIC socket, a synthetic proof clock and the normal
 * overlay frame encoder. No gateway, login credentials or public traffic. */
static void test_diagnostic_frame(opq *dial, uint16_t remote) {
    fastp2p_client *c = calloc(1, sizeof(*c));
    fp_sdwan state = {.address = 1, .peer_count = 1};
    assert(c);
    c->running = 1;
    c->state = FASTP2P_ONLINE;
    c->sdwan = &state;
    c->ip_port.read = diagnostic_input;
    c->ws = (CURL *)c; /* ws_frame only checks for non-NULL */
    app *a = &c->apps[0];
    a->used = a->synced = a->sdwan = 1;
    strcpy(a->peer, "test-peer");
    strcpy(state.peers[0].node, a->peer);
    tunnel *t = &c->tunnels[0];
    strcpy(t->peer, a->peer);
    t->relay_link = t->fd = -1;
    t->keyed = t->key_acked = t->cert_checked = 1;
    t->transport = FASTP2P_TRANSPORT_QUIC;
    t->state = T_ACTIVE;
    t->quic = dial;
    t->peer_addr = endpoint("192.0.2.9", 9);
    t->created_at = NS;
    t->active_since = NS + 147 * MS;
    for (unsigned i = 1; i <= 3; ++i) {
        t->site_cursor = i;
        t->probe_sent = 2*NS + i*SITE_NATIVE_PROBE;
        direct_reply(c, 0, i, t->probe_sent, 25);
    }
    uint64_t expiry = t->site_verified_until;
    t->site_cursor += 2;
    t->site_checks[1].sent = expiry - 600 * MS;
    t->site_checks[2].sent = t->probe_sent = expiry - 80 * MS;
    sdwan_queued(&state, 0, t, FP_ROUTE_DIRECT, 88, expiry - MS);
    sdwan_queued(&state, 0, t, FP_ROUTE_SITE, 88, expiry + MS);
    sdwan_queued(&state, 0, t, FP_ROUTE_SITE, 88, expiry + 2*MS);
    c->report_ok = c->login_ok = 1;
    const char *on = "{\"version\":1,\"request\":1,\"seconds\":300}";
    control_message(c, 6, 12, (const uint8_t *)on, strlen(on));
    assert(c->reports.request == 1 && c->reports.until > c->last_rx);
    uint64_t start = expiry + 3*MS;
    c->reports.since = expiry;
    c->reports.until = start + 300*NS; /* synthetic clock */
    report_sdwan(c, start);
    uint16_t main, sub;
    uint8_t *body;
    size_t len;
    assert(op_frame_take(&c->ws_tx, &main, &sub, &body, &len) == 1 && main == 6 && sub == 13);
    json_object *root = op_json(body, len);
    assert(root);
    json_object *link = json_object_array_get_idx(op_get(root, "links"), 0);
    json_object *d = op_get(link, "diagnostics"), *traffic = op_get(link, "traffic");
    char address[48];
    snprintf(address, sizeof(address), "127.0.0.1:%u", (unsigned)remote);
    assert(d && !strcmp(op_string(d, "remote"), address));
    assert(!strcmp(op_string(d, "protocol"), "quic") && op_integer(d, "setupMs") == 147);
    assert(!strcmp(op_string(d, "proofState"), "expired") && op_integer(d, "probeUs") == 25000);
    assert(!strcmp(op_string(traffic, "lastTx"), "site") && op_integer(traffic, "switches") == 1);
    assert(!strcmp(op_string(traffic, "preferred"), "direct")); /* no active fallback */
    json_object *e = json_object_array_get_idx(op_get(d, "history"), 0);
    assert(e && op_integer(e, "seq") == 1 && op_integer(e, "ageMs") == 2);
    assert(!strcmp(op_string(e, "reason"), "direct_expired"));
    assert(op_integer(e, "proofMs") == 851 && op_integer(e, "leaseMs") == 850);
    assert(op_integer(e, "replies") == 3 && op_integer(e, "attempts") == 5);
    assert(op_integer(e, "pending") == 1 && op_integer(e, "overdue") == 1);
    assert(op_integer(e, "probeMs") == 81);
    if (getenv("FASTPEER_TEST_PRINT_DIAGNOSTICS"))
        printf("%s\n", (char *)body);
    json_object_put(root);
    free(body);
    op_buffer_clear(&c->ws_tx);
    test_report_modes(c, start + NS);
    t->node_grant = 42;
    json_object *without = json_object_new_object();
    report_diagnostics(&state.peers[0], t, expiry + NS, without, 1, 0, 0);
    assert(!op_get(op_get(without, "diagnostics"), "remote"));
    assert(op_get(op_get(without, "diagnostics"), "history"));
    json_object_put(without);
    free(c);
}

static void test_gateway_stream_recovery(void) {
    fastp2p_client *c = calloc(1, sizeof(*c));
    assert(c);
    c->ws_connected_at = 20 * NS;
    c->ws_connected = c->login_ok = c->report_ok = c->running = 1;
    c->node_id = 250;
    assert(!gateway_stream_retry_ms(c, CURLE_RECV_ERROR, 35 * NS - 1));
    assert(gateway_stream_retry_ms(c, CURLE_RECV_ERROR, 35 * NS) == 350);
    assert(!gateway_stream_retry_ms(c, CURLE_RECV_ERROR, NS));
    c->gateway_early_retry_after = 100 * NS;
    assert(!gateway_stream_retry_ms(c, CURLE_RECV_ERROR, 100 * NS - 1));
    assert(gateway_stream_retry_ms(c, CURLE_RECV_ERROR, 100 * NS) == 350);
    c->gateway_early_retry_after = 0;
    assert(!gateway_stream_retry_ms(c, CURLE_OPERATION_TIMEDOUT, 80 * NS));
    assert(!gateway_stream_retry_ms(c, CURLE_SSL_CONNECT_ERROR, 80 * NS));
    c->login_ok = 0;
    assert(!gateway_stream_retry_ms(c, CURLE_RECV_ERROR, 80 * NS));
    c->login_ok = 1;
    c->report_ok = 0;
    assert(!gateway_stream_retry_ms(c, CURLE_SEND_ERROR, 80 * NS));
    c->report_ok = c->stopping = 1;
    assert(!gateway_stream_retry_ms(c, CURLE_SEND_ERROR, 80 * NS));
    c->stopping = 0;
    assert(gateway_stream_retry_ms(c, CURLE_SEND_ERROR, 80 * NS) == 350);
    c->node_id = 251;
    c->gateway_retry_ms = gateway_stream_retry_ms(c, CURLE_RECV_ERROR, 80 * NS);
    assert(gateway_retry_delay(c) == 100 * MS);
    assert(!c->gateway_retry_ms && !c->reconnect_attempt);
    for (unsigned i = 0; i < 8; ++i) {
        assert(gateway_retry_delay(c) == (NS << (i > 5 ? 5 : i)));
        assert(!gateway_stream_retry_ms(c, CURLE_SEND_ERROR, 80 * NS));
    }
    c->gateway_dual = 1;
    c->login_ok = 0;
    gateway_retry_next_family(c, 1);
    assert(gateway_retry_delay(c) == 50 * MS);
    assert(!c->gateway_retry_ms);

    /* Replay both observed failures through cleanup without network I/O. */
    c->gateway_dual = c->reconnect_attempt = 0;
    c->node_id = 251;
    c->tunnels[0].state = T_ACTIVE;
    c->tunnels[0].relay_link = -1;
    c->tunnels[0].transport = FASTP2P_TRANSPORT_QUIC;
    c->tunnels[0].keyed = c->tunnels[0].key_acked = c->tunnels[0].cert_checked = 1;
    for (unsigned i = 0; i < 2; ++i) {
        uint64_t begin = mono();
        if (begin <= 24 * NS)
            break; /* machine just booted, synthetic boundary tests above still run */
        c->ws_connected_at = begin - 24 * NS;
        c->last_rx = begin - 21776 * MS;
        c->login_ok = c->report_ok = c->ws_connected = 1;
        c->reports.until = begin + NS;
        gateway_failed_curl(c, i ? CURLE_SEND_ERROR : CURLE_RECV_ERROR);
        assert(c->state == FASTP2P_RECONNECTING && !c->ws_connected && !c->reports.until);
        assert(tunnel_ready(&c->tunnels[0]));
        uint64_t delay = i ? NS : 100 * MS;
        assert(c->reconnect_at >= begin + delay && c->reconnect_at <= mono() + delay);
        assert(c->gateway_early_retry_after >= begin + 60 * NS || i == 1);
    }
    c->reconnect_attempt = 0;
    uint64_t normal = mono();
    gateway_failed_curl(c, CURLE_COULDNT_CONNECT);
    assert(c->reconnect_at >= normal + NS && c->reconnect_attempt == 1);
    free(c);
}

/* Reproduce the tray's local control snapshot with no relay grant. */
static int snapshot_presence(fastp2p_client *c) {
    json_object *status = json_object_new_object();
    fp_ui_add_network_status(c, status);
    json_object *peer = json_object_array_get_idx(op_get(status, "peers"), 0);
    assert(peer && !strcmp(op_string(peer, "name"), "FastRemote"));
    json_object *online = op_get(peer, "gatewayOnline");
    int result = online ? json_object_get_boolean(online) : -1;
    json_object_put(status);
    return result;
}

static void test_peer_presence(void) {
    fastp2p_client *c = calloc(1, sizeof(*c));
    fp_sdwan s = {.address = 1, .peer_count = 1};
    assert(c);
    c->running = c->login_ok = c->report_ok = c->ws_connected = 1;
    c->state = FASTP2P_ONLINE;
    c->sdwan = &s;
    c->ws = (CURL *)c; /* queue frames only */
    strcpy(s.peers[0].node, "FastRemote");
    const char missing[] = "{\"peerNode\":\"FastRemote\"}";
    const char offline[] = "{\"peerNode\":\"FastRemote\",\"online\":0}";
    const char online[] = "{\"peerNode\":\"FastRemote\",\"online\":1}";
    const char push[] = "{\"node\":\"FastRemote\"}";
    const char error[] = "{\"error\":1,\"detail\":\"peer offline\",\"peer\":\"FastRemote\"}";
    assert(snapshot_presence(c) == -1);
    control_message(c, 7, 1, (const uint8_t *)missing, strlen(missing));
    assert(snapshot_presence(c) == -1 && !op_buffer_size(&c->ws_tx));
    tick_peer_presence(c, mono());
    assert(!op_buffer_size(&c->ws_tx));
    s.peers[0].presence_at = 0;
    tick_peer_presence(c, mono() + NS);
    assert(s.peers[0].lookup_inflight && op_buffer_size(&c->ws_tx));
    op_buffer_clear(&c->ws_tx);
    tick_peer_presence(c, mono() + 2 * NS);
    assert(!op_buffer_size(&c->ws_tx));
    control_message(c, 7, 1, (const uint8_t *)offline, strlen(offline));
    assert(snapshot_presence(c) == 0);
    tick_peer_presence(c, mono() + 20 * NS);
    assert(!op_buffer_size(&c->ws_tx));
    control_message(c, 3, PUSH_ONLINE, (const uint8_t *)push, strlen(push));
    assert(snapshot_presence(c) == 1);
    control_message(c, 3, 0, (const uint8_t *)error, strlen(error));
    assert(snapshot_presence(c) == 0);
    control_message(c, 7, 1, (const uint8_t *)online, strlen(online));
    assert(snapshot_presence(c) == 1);
    c->ws = NULL;
    close_gateway(c);
    c->login_ok = 1;
    assert(snapshot_presence(c) == -1);

    /* One working direct path plus five unreachable peers. Read-only UI
     * refreshes do not trigger lookups, and the next tick reaches peer 5. */
    c->ws = (CURL *)c;
    c->report_ok = c->ws_connected = 1;
    c->apps[0].used = c->apps[0].synced = c->apps[0].sdwan = 1;
    strcpy(c->apps[0].peer, s.peers[0].node);
    tunnel *t = &c->tunnels[0];
    strcpy(t->peer, c->apps[0].peer);
    t->state = T_ACTIVE;
    t->relay_link = -1;
    t->keyed = t->key_acked = 1;
    t->transport = FASTP2P_TRANSPORT_TCP;
    s.peer_count = 6;
    for (unsigned i = 1; i < s.peer_count; ++i) {
        snprintf(s.peers[i].node, sizeof(s.peers[i].node), "test-peer-%u", i);
        s.peers[i].app_index = -1;
    }
    c->presence_cursor = 0;
    uint64_t now = mono() + 30 * NS;
    for (int i = 0; i < 10; ++i)
        assert(snapshot_presence(c) == -1);
    assert(!op_buffer_size(&c->ws_tx));
    tick_peer_presence(c, now);
    assert(!s.peers[0].lookup_inflight && !s.peers[5].lookup_inflight);
    for (unsigned i = 1; i <= 4; ++i)
        assert(s.peers[i].lookup_inflight);
    op_buffer_clear(&c->ws_tx);
    tick_peer_presence(c, now + 900 * MS);
    assert(!op_buffer_size(&c->ws_tx));
    tick_peer_presence(c, now + NS);
    assert(!s.peers[0].lookup_inflight && s.peers[5].lookup_inflight);
    op_buffer_clear(&c->ws_tx);
    free(c);
}

int main(void) {
    test_peer_presence();
    test_gateway_stream_recovery();
    test_direct_recovery();
    test_filtered_egress_and_path_preference();
    test_provider_capacity();
    fastp2p_client *on_demand = calloc(1, sizeof(*on_demand));
    fp_sdwan group = {0};
    group.peer_count = 1;
    strcpy(group.peers[0].node, "remote-a");
    on_demand->sdwan = &group;
    on_demand->node_use = true;
    on_demand->node_next = 3 * NS;
    node_activity(on_demand, 0, NS);
    assert(!on_demand->node_next && on_demand->node_wakes == 1);
    node_activity(on_demand, 0, 2 * NS);
    assert(on_demand->node_wakes == 1);
    on_demand->node_request[0] = on_demand->node_held[0] = 12;
    on_demand->node_ask[0].grant = on_demand->node_dials[0].grant = 99;
    on_demand->node_dials[0].secret[0] = 1;
    node_retire(on_demand, 0, -1, &on_demand->node_dials[0]);
    assert(!on_demand->node_request[0] && !on_demand->node_held[0]);
    assert(!on_demand->node_ask[0].grant && !on_demand->node_dials[0].secret[0]);
    assert(on_demand->node_reclaims == 1);
    tunnel *setup = &on_demand->tunnels[0];
    setup->state = T_PROBE;
    for (int i = 0; i < 3; ++i)
        assert(!setup_yield(on_demand, true, 1000));
    assert(setup_yield(on_demand, true, 1000));
    for (int i = 0; i < 5; ++i) {
        assert(!setup_yield(on_demand, false, 10));
        assert(!setup_yield(on_demand, true, 300000));
    }
    setup->state = T_FREE;
    for (int i = 0; i < 3; ++i)
        assert(!setup_yield(on_demand, true, 10));
    assert(setup_yield(on_demand, true, 10));
    on_demand->login_ok = 1;
    for (int i = 0; i < 5; ++i)
        assert(!setup_yield(on_demand, true, 10));
    group.table.routes[0] = (fp_sdwan_route){.network=0x0a000001, .bits=32, .owner=FP_SDWAN_LOCAL};
    group.table.routes[1] = (fp_sdwan_route){.network=0x0a000002, .bits=32, .owner=0};
    group.table.count = 2;
    on_demand->login_ok = 1;
    on_demand->auto_site = 1;
    on_demand->apps[0].tunnel_index = -1;
    uint8_t warm[20] = {0x45,0,0,20,0,0,0,0,64,17,0,0,10,0,0,1,10,0,0,2};
    for (unsigned i = 0; i < 8; ++i)
        assert(mesh_buffer(on_demand, 0, warm, sizeof(warm), NS));
    assert(!mesh_buffer(on_demand, 0, warm, sizeof(warm), NS));
    assert(!mesh_buffer(on_demand, 1, warm, sizeof(warm), NS));
    mesh_flush(on_demand, 2 * NS);
    assert(group.backlog.count == 8 && !on_demand->discarded);
    mesh_flush(on_demand, 2500 * MS);
    assert(group.backlog.count == 0 && on_demand->discarded == 8 && !group.backlog.items[0].data[0]);
    assert(mesh_buffer(on_demand, 0, warm, sizeof(warm), 3 * NS));
    on_demand->opening_until = 9 * NS;
    for (int i = 1; i < 20; ++i)
        assert(mesh_buffer(on_demand, 0, warm, sizeof(warm), 3 * NS));
    assert(!mesh_buffer(on_demand, 0, warm, sizeof(warm), 3 * NS));
    mesh_flush(on_demand, 7 * NS);
    assert(group.backlog.count == 19);
    group.peers[0].app_index = -1;
    mesh_flush(on_demand, 7 * NS);
    assert(!group.backlog.count && on_demand->discarded == 28);
    free(on_demand);
    tunnel *probe = calloc(1, sizeof(*probe));
    assert(probe && node_probe_size(probe, NS) == FP_SDWAN_MTU);
    probe->node_grant = 1;
    probe->site_verified_until = 20 * NS;
    assert(node_probe_size(probe, NS) == FP_SDWAN_MTU);
    assert(node_probe_size(probe, 2 * NS) == FP_SDWAN_MTU);
    probe->compact_capable = true;
    assert(node_probe_size(probe, 3 * NS) == 32);
    assert(node_probe_size(probe, 4 * NS) == FP_SDWAN_MTU);
    probe->compact_proven = true;
    assert(node_probe_size(probe, 5 * NS) == 32);
    assert(node_probe_size(probe, 11 * NS) == FP_SDWAN_MTU);
    assert(node_probe_size(probe, 20 * NS) == FP_SDWAN_MTU);
    assert(!probe->compact_proven);
    assert(fp_mux_length(16, 56, 1280, 24) && !fp_mux_length(17, 57, 1280, 24));
    free(probe);
    test_udp_verification();
    test_egress();
    test_mixed_tcp_mapping();
    test_mixed_tcp_connect();
    test_node_udp_role();
    for (int via_node = 0; via_node <= 1; ++via_node) {
        test_udp_nomination(0, via_node);
        test_udp_nomination(1, via_node);
    }
    assert(try_tcp("198.51.100.10"));
    assert(!try_tcp("203.0.113.8"));
    int tcp = try_tcp("203.0.113.7");
    assert(tcp);
    fastp2p_client *c = calloc(1, sizeof(*c));
    assert(c);
    tunnel *t = &c->tunnels[0];
    t->state = T_UDP_DIRECT;
    t->id = UINT64_C(0x123456789abcde);
    t->server = 1;
    t->transport = FASTP2P_TRANSPORT_QUIC;
    t->peer_ready[OP_FAM_V4] = 1;
    t->deadline = mono() + 10 * NS;
    t->fd = t->probes[0].fd = t->probes[1].fd = -1;
    address_copy(t->peer_text[OP_FAM_V4], "198.51.100.10");
    op_addr dst, alternate, unknown;
    op_socket rx = socket_bound(1, "127.0.0.1", 0, 0);
    op_socket tx = socket_bound(1, "127.0.0.1", 0, 0);
    assert(rx >= 0 && tx >= 0);
    c->udp_listener[OP_FAM_V4] = rx;
    t->udp_direct_port = socket_port(rx);
    assert(!op_addr_from_text(&dst, "127.0.0.1", t->udp_direct_port));
    assert(!op_addr_from_text(&alternate, "203.0.113.7", 54840));
    assert(!op_addr_from_text(&unknown, "203.0.113.8", 54840));
    uint8_t id[8], buf[2048];
    op_put64(id, t->id);
    opq *dial = opq_dial_listener(tx, &dst.u.sa, dst.len, id, NULL);
    assert(dial && !opq_step(dial));
    test_diagnostic_frame(dial, t->udp_direct_port);
    test_node_mux(dial);
    test_paired_move(dial);
    op_addr observed = {0};
    observed.len = sizeof(observed.u.storage);
    op_pollfd pfd = {rx, POLLIN, 0};
    assert(op_poll(&pfd, 1, 1500) > 0);
    op_ssize n = op_recvfrom(rx, buf, sizeof(buf), MSG_DONTWAIT, &observed.u.sa, &observed.len);
    assert(n >= 1200 && opq_initial_tunnel_id(buf, (size_t)n, id) && op_u64(id) == t->id);
    json_object *j = json_tokener_parse(
        "{\"symBase\":12345,\"symCount\":128,\"udpPoolBlades\":[\"203.0.113.7\",12345,0]}");
    assert(j);
    learn_sym_window_client(c, t, j);
    json_object_put(j);
    assert(t->peer_udp_blade_count == 1);
    dispatch_udp_listener(c, OP_FAM_V4, &unknown, buf, (size_t)n, mono());
    assert(!t->quic);
    ++t->id;
    dispatch_udp_listener(c, OP_FAM_V4, &alternate, buf, (size_t)n, mono());
    assert(!t->quic);
    --t->id;
    dispatch_udp_listener(c, OP_FAM_V4, &alternate, buf, (size_t)n, t->deadline);
    assert(!t->quic);
    dispatch_udp_listener(c, OP_FAM_V4, &alternate, buf, (size_t)n, mono());
    int accepted = t->quic && t->state == T_QUIC && t->remote_port == 54840 &&
                   op_addr_equal(&t->peer_addr, &alternate);
    assert(accepted);
    if (t->quic)
        opq_free(t->quic);
    opq_free(dial);
    op_close(rx);
    op_close(tx);
    free(c);
    return 0;
}
