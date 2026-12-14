/* Isolated two-process site test. Unix substitutes a datagram pair at the
 * TUN file descriptor. Windows uses a new test-only Wintun adapter. */
#include "client.c"
#ifndef _WIN32
#include <fcntl.h>
#include <sys/uio.h>
#include <unistd.h>
#elif !defined(FP_ISOLATED_SITE_TEST)
#error Never use the normal Windows adapter in this harness
#endif

static fp_sdwan mesh;
static fastp2p_client *lab;
static void cleanup_lab(void) {
    if (!lab) return;
    lab->running = 0;
    fp_site_mesh_free(lab->site_mesh);
    fp_site_destroy(lab->site);
    if (lab->ws) {
        curl_multi_remove_handle(lab->multi, lab->ws);
        curl_easy_cleanup(lab->ws);
    }
    curl_slist_free_all(lab->resolve);
    op_buffer_clear(&lab->ws_rx);
    op_buffer_clear(&lab->ws_tx);
    curl_multi_cleanup(lab->multi);
#ifdef _WIN32
    if (mesh.windows)
        fp_sdwan_stop(&mesh);
#endif
    OPENSSL_cleanse(lab,sizeof(*lab));
    free(lab);
    lab = NULL;
    curl_global_cleanup();
}

#define REQUIRE(x) do { if (!(x)) { fprintf(stderr,"mesh fixture failed at line %d\n",__LINE__); \
    exit(1); } } while(0)

#ifndef _WIN32
static int tun;
static void put_ip(const uint8_t *pkt, size_t n) {
#ifdef __APPLE__
    uint32_t af = htonl(AF_INET);
    struct iovec v[2] = {{&af,4},{(void *)pkt,n}};
    REQUIRE(writev(tun,v,2) == (ssize_t)n+4);
#else
    REQUIRE(write(tun,pkt,n) == (ssize_t)n);
#endif
}
static int get_ip(uint8_t *pkt) {
#ifdef __APPLE__
    uint32_t af;
    struct iovec v[2] = {{&af,4},{pkt,FP_SDWAN_MTU}};
    ssize_t n = readv(tun,v,2);
    return n < 4 ? -1 : (int)n-4;
#else
    return (int)read(tun,pkt,FP_SDWAN_MTU);
#endif
}
/* Carry one probe inside the fixture's first echo, so the other process
 * can verify it with its independently received, opposite-direction grant. */
static void check_probe(uint8_t *p, int incoming) {
    uint64_t remote = op_node_id(mesh.peers[0].node), now = mono();
    if (!incoming) {
        op_put32(p, FP_ALT_SIZE - 8);
        op_put16(p + 4, 4);
        op_put16(p + 6, FP_ALT_REPLY);
        op_put64(p + 8, 987);
        fp_random(p + 16, 16);
        REQUIRE(fp_site_mesh_probe(lab->site_mesh, &mesh, remote, now, false, p));
        REQUIRE(!fp_site_mesh_probe(lab->site_mesh, &mesh, remote, now, true, p));
        return;
    }
    REQUIRE(fp_site_mesh_probe(lab->site_mesh, &mesh, remote, now, true, p));
    REQUIRE(!fp_site_mesh_probe(lab->site_mesh, &mesh, remote, now + 41 * NS, true, p));
    REQUIRE(!fp_site_mesh_probe(lab->site_mesh, &mesh, remote ^ 1, now, true, p));
    for (int i = 0; i < FP_ALT_SIZE; ++i) {
        p[i] ^= 1;
        REQUIRE(!fp_site_mesh_probe(lab->site_mesh, &mesh, remote, now, true, p));
        p[i] ^= 1;
    }
    tunnel *t = &lab->tunnels[0];
    t->transport = FASTP2P_TRANSPORT_QUIC;
    t->family = OP_FAM_V4;
    t->relay_link = -1;
    t->peer_id = remote;
    t->id = 987;
    t->alt_deadline = now + NS;
    memcpy(t->alt_nonce, p + 16, 16);
    op_addr src;
    REQUIRE(!op_addr_from_text(&src, "1.1.1.1", 40404));
    op_addr_copy(&t->alt_source, &src);
    op_addr_set_port(&src, 40405);
    REQUIRE(!alt_confirm(lab, t, &src, p, now));
    op_addr_set_port(&src, 40404);
    REQUIRE(!alt_confirm(lab, t, &src, p, t->alt_deadline));
    t->alt_nonce[0] ^= 1;
    REQUIRE(!alt_confirm(lab, t, &src, p, now));
    t->alt_nonce[0] ^= 1;
    REQUIRE(alt_confirm(lab, t, &src, p, now));
    REQUIRE(!alt_confirm(lab, t, &src, p, now));
    tunnel_reset_empty(t);
}
static void make_packet(uint8_t *pkt, uint8_t seq) {
    memset(pkt,0,FP_SDWAN_MTU);
    pkt[0]=0x45;
    pkt[2]=5;
    pkt[8]=64;
    pkt[9]=17;
    uint32_t src=htonl(0x0aefc602), dst=htonl(0x0aefc601);
    memcpy(pkt+12,&src,4);
    memcpy(pkt+16,&dst,4);
    pkt[20]=0xac;
    pkt[21]=0x11;
    pkt[22]=0xab;
    pkt[23]=0x11;
    pkt[24]=4;
    pkt[25]=236;
    pkt[28]=seq;
    unsigned sum=0;
    for(int i=0;i<20;i+=2) sum+=(unsigned)pkt[i]*256+pkt[i+1];
    while(sum>>16) sum=(sum&65535)+(sum>>16);
    pkt[10]=(uint8_t)(~sum>>8);
    pkt[11]=(uint8_t)~sum;
}
#endif

/* Exercise the final guard immediately before the OS write, even with
 * an authenticated outer peer. Nothing here should reach the TUN. */
static void reject_invalid_sources(int sender) {
    uint8_t pkt[20] = {0x45, 0, 0, 20, 0, 0, 0, 0, 64, 17, 0, 0,
                       10, 239, 198, 1, 10, 239, 198, 2};
    pkt[15] = sender ? 1 : 2;
    pkt[19] = sender ? 2 : 1;
    uint64_t remote = op_node_id(mesh.peers[0].node);
    uint64_t drops = mesh.drop_route, received = mesh.rx_packets;
    uint64_t rx = mesh.peers[0].traffic.bytes[FP_ROUTE_SITE].rx;
    site_deliver(lab, remote ^ 1, pkt, sizeof(pkt));
    pkt[15] = 99;
    site_deliver(lab, remote, pkt, sizeof(pkt));
    pkt[15] = sender ? 1 : 2;
    pkt[19] = 99;
    site_deliver(lab, remote, pkt, sizeof(pkt));
    REQUIRE(mesh.drop_route == drops + 3 && mesh.rx_packets == received);
    REQUIRE(mesh.peers[0].traffic.bytes[FP_ROUTE_SITE].rx == rx);
}

#ifndef _WIN32
/* Feed actual sealed tunnel frames between two in-memory endpoints. This
 * isolates the selection gate from NAT, sockets and the external relay. */
static void transfer(int from, int to, uint16_t expected) {
    uint16_t main_type, sub;
    uint8_t *body;
    size_t length;
    REQUIRE(op_frame_take(&lab->tunnels[from].tx, &main_type, &sub, &body, &length) == 1);
    REQUIRE(main_type == 4 && sub == expected);
    tunnel_message(lab, to, sub, body, length);
    free(body);
}

static void check_provider(void) {
    fastp2p_client *c = calloc(1, sizeof(*c));
    REQUIRE(c);
    c->node_serve = 1;
    uint8_t grant[56] = {0};
    op_put64(grant, 7);
    op_put64(grant + 8, 8);
    op_put64(grant + 16, 9);
    grant[24] = 1;
    grant[40] = 2;
    REQUIRE(fp_node_allow(&c->node_permits, grant, sizeof(grant), mono()));
    relay_link *r = &c->relays[0];
    r->session = 7;
    r->used = 1;
    r->ta = 0;
    r->tb = -1;
    json_object *status = json_object_new_object();
    fp_ui_add_network_status(c, status);
    json_object *info = json_object_object_get(status, "nodeProvider");
    REQUIRE(info && op_integer(info, "waiting") == 1 && !op_integer(info, "paired"));
    json_object_put(status);

    r->tb = 1;
    for (int i = 0; i < 2; ++i) {
        c->tunnels[i].state = T_ACTIVE;
        c->tunnels[i].relay_link = 0;
        c->tunnels[i].relay_ready = 1;
        c->tunnels[i].node_pair = 7;
    }
    uint8_t data[FP_SDWAN_MTU + 8 + FP_TAG] = {0};
    tunnel_message(c, 0, TUN_PATH_CHECK, data, sizeof(data));
    tunnel_message(c, 1, TUN_PATH_REPLY, data, sizeof(data));
    REQUIRE(!c->node_forwarded_packets && !c->node_forwarded_bytes);
    tunnel_message(c, 0, TUN_SDWAN_IPV4, data, 20 + 8 + FP_TAG);
    tunnel_message(c, 1, TUN_SDWAN_IPV4, data, sizeof(data));
    c->tunnels[1].node_pair = 99;
    tunnel_message(c, 1, TUN_SDWAN_IPV4, data, sizeof(data));
    status = json_object_new_object();
    fp_ui_add_network_status(c, status);
    info = json_object_object_get(status, "nodeProvider");
    REQUIRE(info && !op_integer(info, "waiting") && op_integer(info, "paired") == 1);
    REQUIRE(op_integer(info, "packets") == 2 && op_integer(info, "probes") == 2);
    REQUIRE(op_integer(info, "bytes") == FP_SDWAN_MTU + 20);
    json_object_put(status);
    op_buffer_clear(&c->tunnels[0].tx);
    op_buffer_clear(&c->tunnels[1].tx);
    free(c);
}

static void check_traffic(const char *preferred, const char *last, uint64_t switches,
                          const char *node) {
    json_object *status = json_object_new_object();
    fp_ui_add_network_status(lab, status);
    json_object *p = json_object_array_get_idx(json_object_object_get(status, "peers"), 0);
    json_object *info = json_object_object_get(p, "traffic");
    REQUIRE(info && !strcmp(op_string(info, "preferred"), preferred));
    REQUIRE(!strcmp(op_string(info, "nodeState"), node));
    REQUIRE(!strcmp(op_string(info, "lastTx"), last));
    REQUIRE(op_integer(info, "switches") == switches);
    if (switches == 5) {
        REQUIRE(json_object_object_get(info, "returnMs"));
        REQUIRE(!json_object_object_get(info, "fallbackMs"));
    }
    if (switches == 3 || switches == 4) {
        REQUIRE(json_object_object_get(info, "fallbackMs"));
        REQUIRE(!json_object_object_get(info, "returnMs"));
    }
    json_object_put(status);
}

/* Send through real queue/crypto branches, expiring only fixture proofs.
 * A ready direct tunnel must not hide an active fallback. */
static void check_egress(tunnel *d, tunnel *r) {
    fp_route_stats *s = &mesh.peers[0].traffic;
    uint8_t pkt[20] = {0x45,0,0,20,0,0,0,0,64,17,0,0,10,239,198,1,10,239,198,2};
    if (!strcmp(lab->node, "client-b")) {
        pkt[15] = 2;
        pkt[19] = 1;
    }
    uint64_t saved = d->site_verified_until, saved_node = r->site_verified_until;
    uint64_t now = mono();
    d->site_verified_until = 0;
    r->site_verified_until = now + NS;
    check_traffic("node", "site", 0, "preferred");
    sdwan_send(lab, 0, NULL, pkt, sizeof(pkt));
    check_traffic("node", "node", 1, "preferred");
    d->site_verified_until = now + NS;
    check_traffic("direct", "node", 1, "standby");
    sdwan_send(lab, 0, NULL, pkt, sizeof(pkt));
    d->site_verified_until = now;
    check_traffic("node", "direct", 2, "preferred");
    sdwan_send(lab, 0, NULL, pkt, sizeof(pkt));
    REQUIRE(s->measuring && !strcmp(s->reason, "direct_expired"));
    r->site_verified_until = now;
    check_traffic("site", "node", 3, "verifying");
    uint64_t before = s->bytes[FP_ROUTE_SITE].tx;
    sdwan_send(lab, 0, NULL, pkt, sizeof(pkt));
    check_traffic("site", "site", 4, "verifying");
    REQUIRE(s->bytes[FP_ROUTE_SITE].tx == before + sizeof(pkt));
    d->site_verified_until = now + NS;
    sdwan_send(lab, 0, NULL, pkt, sizeof(pkt));
    check_traffic("direct", "direct", 5, "verifying");
    REQUIRE(s->returned && !s->measuring && s->bytes[FP_ROUTE_NODE].tx == 40);
    REQUIRE(s->bytes[FP_ROUTE_DIRECT].tx == 40 && !strcmp(s->reason, "direct_verified"));
    /* A validated packet arriving on standby must not select that path.
     * Check delivery through the simulated TUN as well as the counters. */
    uint8_t reply[FP_SDWAN_MTU];
    uint8_t swap = pkt[15];
    pkt[15] = pkt[19];
    pkt[19] = swap;
    /* Exercise the sealed node branch. Calling sdwan_receive directly would
     * bypass the grant and source checks used by a real node tunnel. */
    op_buffer_clear(&d->tx);
    uint64_t site_rx = s->bytes[FP_ROUTE_SITE].rx;
    uint64_t until = r->node_until;
    r->node_until = mono();
    REQUIRE(!tseal(lab, d, TUN_SDWAN_IPV4, pkt, sizeof(pkt)));
    transfer(0, 1, TUN_SDWAN_IPV4);
    REQUIRE(!s->bytes[FP_ROUTE_NODE].rx && s->bytes[FP_ROUTE_SITE].rx == site_rx);
    r->node_until = until;
    REQUIRE(!tseal(lab, d, TUN_SDWAN_IPV4, pkt, sizeof(pkt)));
    transfer(0, 1, TUN_SDWAN_IPV4);
    REQUIRE(s->bytes[FP_ROUTE_SITE].rx == site_rx);
    REQUIRE(get_ip(reply) == (int)sizeof(pkt) && !memcmp(reply, pkt, sizeof(pkt)));
    REQUIRE(s->bytes[FP_ROUTE_NODE].rx == sizeof(pkt));
    copy_string(d->peer, sizeof(d->peer), mesh.peers[0].node);
    sdwan_receive(lab, d, NULL, pkt, sizeof(pkt));
    REQUIRE(get_ip(reply) == (int)sizeof(pkt) && !memcmp(reply, pkt, sizeof(pkt)));
    REQUIRE(s->bytes[FP_ROUTE_DIRECT].rx == sizeof(pkt));
    check_traffic("direct", "direct", 5, "verifying");
    d->site_verified_until = saved;
    r->site_verified_until = saved_node;
}

/* Keep D bound to the app while R independently gains and loses proof.
 * Use the real site grant and a monotonic timeline, without sleeping. */
static void check_parallel_paths(tunnel *direct, tunnel *node, uint64_t expiry) {
    uint64_t now = expiry - 1;
    uint64_t grant = fp_site_mesh_grant(lab->site_mesh, &mesh, 0, now);
    REQUIRE(grant && lab->login_ok && !lab->node_use);
    lab->node_use = true;
    node->node_grant = grant;
    node->node_until = expiry + NS;
    copy_string(node->relay_peer, sizeof(node->relay_peer), mesh.peers[0].node);
    node->relay_wait = node->relay_ready = 1;
    REQUIRE(node_selected(lab, 0, NULL, now) == -1); /* READY alone */
    node->site_verified_until = expiry + 200 * MS;
    REQUIRE(node_selected(lab, 0, direct, now) == -1); /* D still wins */
    REQUIRE(node_selected(lab, 0, direct, expiry) == 1);
    REQUIRE(node_selected(lab, 0, NULL, expiry) == 1);
    REQUIRE(node_selected(lab, 0, direct, node->site_verified_until) == -1);
    REQUIRE(site_preferred(lab, 0, direct, node->site_verified_until));
    check_provider();
    check_egress(direct, node);
    node->node_until = expiry;
    REQUIRE(node_selected(lab, 0, direct, expiry) == -1);
    node->node_until = expiry + NS;
    node->node_grant ^= 1;
    REQUIRE(node_selected(lab, 0, direct, expiry) == -1);
    node->node_grant = node->node_until = node->site_verified_until = 0;
    node->relay_peer[0] = 0;
    node->relay_wait = node->relay_ready = 0;
    lab->node_use = false;
}

static void check_selection(int via_node) {
    app *a = &lab->apps[mesh.peers[0].app_index];
    REQUIRE(a->tunnel_index == -1);
    uint8_t key[FP_SESSION_SECRET], wrong[FP_SDWAN_MTU] = {0};
    fp_random(key, sizeof(key));
    for (int i = 0; i < 2; ++i) {
        tunnel *t = &lab->tunnels[i];
        t->fd = t->relay_link = -1;
        t->state = T_ACTIVE;
        t->keyed = t->key_acked = 1;
        t->relay_wait = t->relay_ready = via_node;
        t->transport = FASTP2P_TRANSPORT_TCP;
        REQUIRE(!fp_crypto_init(&t->crypto, key, 123, 1, 2, !i));
    }
    OPENSSL_cleanse(key, sizeof(key));
    int synced = a->synced;
    uint64_t now = mono();
    REQUIRE(!await_site_start(lab, a, now));
    REQUIRE(a->site_start_deadline && a->site_start_deadline <= now);
    a->synced = 1;
    a->tunnel_index = 0;
    tunnel *t = &lab->tunnels[0], *other = &lab->tunnels[1];
    REQUIRE(site_preferred(lab, 0, t, mono()));
    check_native_paths(lab, mono());
    REQUIRE(t->site_checks[0].sent);
    REQUIRE(!tseal(lab, other, TUN_PATH_REPLY, wrong, sizeof(wrong)));
    transfer(1, 0, TUN_PATH_REPLY);
    REQUIRE(t->site_checks[0].sent && site_preferred(lab, 0, t, mono()));
    transfer(0, 1, TUN_PATH_CHECK);
    transfer(1, 0, TUN_PATH_REPLY);
    REQUIRE(!t->site_checks[0].sent && !site_preferred(lab, 0, t, mono()));
    uint64_t expiry = t->site_verified_until;
    REQUIRE(!tseal(lab, other, TUN_PATH_REPLY, wrong, sizeof(wrong)));
    transfer(1, 0, TUN_PATH_REPLY);
    REQUIRE(t->site_verified_until == expiry);
    REQUIRE(!site_preferred(lab, 0, t, expiry - 1));
    REQUIRE(site_preferred(lab, 0, t, expiry));
    if (!via_node)
        check_parallel_paths(t, other, expiry);
    uint64_t retry = t->site_test_next;
    REQUIRE(retry + SITE_NATIVE_LEASE - SITE_NATIVE_PROBE == expiry);
    REQUIRE(expiry - retry >= 500 * MS && SITE_NATIVE_LEASE <= NS);
    check_native_paths(lab, retry);
    check_native_paths(lab, retry + SITE_NATIVE_PROBE);
    /* An RTT greater than the cadence is legal. The proof is timed from
     * send, so queuing and out-of-order replies never extend a stale lease. */
    uint8_t first[32], second[32];
    memcpy(first, t->site_checks[1].nonce, sizeof(first));
    memcpy(second, t->site_checks[2].nonce, sizeof(second));
    native_proof(lab, 0, first, retry + 280 * MS, true, false);
    REQUIRE(t->site_verified_until == expiry);
    native_proof(lab, 0, first, retry + 280 * MS, false, false);
    REQUIRE(t->site_verified_until == retry + SITE_NATIVE_LEASE);
    uint64_t next = retry + SITE_NATIVE_PROBE + SITE_REPLY_WINDOW;
    native_proof(lab, 0, second, next, false, true);
    REQUIRE(!t->site_datagram && t->site_verified_until == retry + SITE_NATIVE_LEASE);
    check_native_paths(lab, next);
    REQUIRE(t->site_checks[0].sent == next);
    uint8_t fresh[32];
    memcpy(fresh, t->site_checks[0].nonce, sizeof(fresh));
    native_proof(lab, 0, fresh, next + 50 * MS, false, true);
    REQUIRE(t->site_datagram && !t->site_verified_until);
    /* A stream reply cannot authorize a DATAGRAM path. */
    uint64_t sent = next + 51 * MS;
    t->site_checks[0].sent = sent;
    memcpy(t->site_checks[0].nonce, second, sizeof(second));
    native_proof(lab, 0, second, sent + MS, false, false);
    REQUIRE(!t->site_verified_until);
    native_proof(lab, 0, second, sent + MS, true, false);
    REQUIRE(t->site_verified_until == sent + SITE_NATIVE_LEASE);
    REQUIRE(!t->site_checks[0].sent);
    a->synced = synced;
    a->tunnel_index = -1;
    for (int i = 0; i < 2; ++i) {
        tunnel *endpoint = &lab->tunnels[i];
        fp_crypto_clear(&endpoint->crypto);
        op_buffer_clear(&endpoint->tx);
        memset(endpoint, 0, sizeof(*endpoint));
    }
}

static void check_revocation(const char *url) {
    uint8_t req[FP_SITE_REQUEST_SIZE], reply[10 + 512];
    size_t n = strlen(url);
    uint64_t now = mono(), later = now + 15 * NS;
    REQUIRE(n <= 512 && !fp_site_mesh_ready(lab->site_mesh, &mesh, 0, now + 41 * NS));
    REQUIRE(fp_site_mesh_request(lab->site_mesh, &mesh, lab->node_id, later, req) == 24);
    memcpy(reply, req, 8);
    op_put16(reply + 8, (uint16_t)n);
    memcpy(reply + 10, url, n);
    reply[0] ^= 1;
    fp_site_mesh_apply(lab->site_mesh, &mesh, lab->node_id, later, reply, 10 + n);
    REQUIRE(fp_site_mesh_ready(lab->site_mesh, &mesh, 0, now));
    reply[0] ^= 1;
    fp_site_mesh_apply(lab->site_mesh, &mesh, lab->node_id, later, reply, 10 + n);
    REQUIRE(!fp_site_mesh_ready(lab->site_mesh, &mesh, 0, now));
    app *a = &lab->apps[mesh.peers[0].app_index];
    a->site_start_deadline = 0;
    REQUIRE(await_site_start(lab, a, now));
    REQUIRE(!await_site_start(lab, a, now + SITE_START_GRACE));
    a->relay_requested = 1;
    a->attempts = PUBLIC_PUNCH_ROUNDS;
    a->link_deadline = now - 1;
    int old = lab->state;
    lab->state = FASTP2P_CONNECTING;
    tick_apps(lab, now);
    REQUIRE(!a->relay_requested && !a->attempts && a->retry == now);
    lab->state = old;
}
#endif

static void step(void) {
    service_gateway(lab);
    tick_sdwan(lab);
    struct curl_waitfd fds[2];
    int events;
    unsigned n=fp_site_waitfd(lab->site,&fds[0]);
    if (lab->ws_connected)
        fds[n++]=(struct curl_waitfd){.fd=lab->ws_socket,.events=CURL_WAIT_POLLIN};
    REQUIRE(curl_multi_poll(lab->multi,fds,n,3,&events)==CURLM_OK);
}

int main(int argc,char **argv) {
    REQUIRE(argc==7 && !op_platform_init() && !curl_global_init(CURL_GLOBAL_DEFAULT));
    int sender=!strcmp(argv[1],"client-b");
    REQUIRE(sender || !strcmp(argv[1],"client-a"));
    char config[300];
    snprintf(config,sizeof(config),
             "{\"Subnet\":\"10.239.198.0/30\",\"Address\":\"10.239.198.%d\","
             "\"Peers\":[{\"Node\":\"client-%c\",\"Address\":\"10.239.198.%d\"}]}",
             sender?2:1,sender?'a':'b',sender?1:2);
    json_object *cfg=json_tokener_parse(config);
    char why[256];
    REQUIRE(cfg && !fp_sdwan_parse(&mesh,cfg,why,sizeof(why)));
    json_object_put(cfg);
    lab=calloc(1,sizeof(*lab));
    REQUIRE(lab && (lab->multi=curl_multi_init()));
    atexit(cleanup_lab);
    strcpy(lab->node,argv[1]);
    lab->node_id=op_node_id(lab->node);
    lab->sdwan=&mesh;
    lab->sdwan_capable_cache=1;
    lab->gateway_families=FAM_V4;
    lab->running=1;
    lab->port=(uint16_t)atoi(argv[2]);
    strcpy(lab->host,"127.0.0.1");
    REQUIRE(strlen(argv[4])<sizeof(lab->ca));
    strcpy(lab->ca,argv[4]);
    char login[32];
    REQUIRE(fgets(login,sizeof(login),stdin));
    lab->token=strtoull(login,NULL,10);
    OPENSSL_cleanse(login,sizeof(login));
    REQUIRE(lab->token);
    const char *site_ca = getenv("FASTPEER_MESH_SITE_CA");
    fp_site_config site={argv[3],site_ca ? site_ca : argv[4],argv[5],argv[6]};
    lab->site=fp_site_create(lab->multi,&site);
    lab->site_mesh=fp_site_mesh_create(lab->site,site_deliver,lab);
    REQUIRE(lab->site_mesh);
    sdwan_install_apps(lab,&mesh);
#ifdef _WIN32
    REQUIRE(sender);
    const char *err=fp_sdwan_start(&mesh);
    if(err) fprintf(stderr,"isolated adapter: %s\n",err);
    REQUIRE(!err);
    SOCKET sock=socket(AF_INET,SOCK_DGRAM,0);
    struct sockaddr_in addr={.sin_family=AF_INET,.sin_port=0};
    addr.sin_addr.s_addr=htonl(0x0aefc602);
    REQUIRE(sock!=INVALID_SOCKET);
    /* The address can be tentative immediately after adapter creation. */
    for(int i=0;bind(sock,(struct sockaddr*)&addr,sizeof(addr))!=0;++i) {
        int error=WSAGetLastError();
        if(i==0) fprintf(stderr,"waiting for lab address, WSA=%d\n",error);
        REQUIRE(error==WSAEADDRNOTAVAIL && i<100);
        Sleep(50);
    }
    addr.sin_addr.s_addr=htonl(0x0aefc601);
    addr.sin_port=htons(0xab11);
    u_long nb=1;
    REQUIRE(!ioctlsocket(sock,FIONBIO,&nb));
#else
    int pair[2];
    REQUIRE(!socketpair(AF_UNIX,SOCK_DGRAM,0,pair));
    REQUIRE(!fcntl(pair[0],F_SETFL,O_NONBLOCK) && !fcntl(pair[1],F_SETFL,O_NONBLOCK));
    mesh.fd=pair[0];
    tun=pair[1];
#endif
    connect_gateway(lab);
    uint64_t start=mono(),next=0,done=0;
    uint8_t pkt[FP_SDWAN_MTU],seq=1;
    int ready=0, paused=0;
    while (mono()-start<45*NS) {
        step();
        uint64_t now=mono();
        if (!lab->ws && !lab->login_ok) {
            fprintf(stderr,"control disconnected: %.64s\n",
                !strncmp(lab->error, "WSS connection failed:", 22) ? lab->error : "connection failure");
            break;
        }
        if (!fp_site_mesh_ready(lab->site_mesh,&mesh,0,now))
            continue;
        if (!ready) {
            ready=1;
            reject_invalid_sources(sender);
            fprintf(stderr,"%s site path verified\n",lab->node);
        }
        if (sender && seq == 5 && !paused && getenv("FASTPEER_MESH_SOAK")) {
            paused = 1;
            next = now + 14 * NS;
        }
        if (sender && !done && now>=next) {
            next=now+250*MS;
#ifdef _WIN32
            memset(pkt,0,sizeof(pkt));
            pkt[0]=seq;
            REQUIRE(sendto(sock,(const char *)pkt,1252,0,(struct sockaddr*)&addr,sizeof(addr))==1252);
#else
            make_packet(pkt,seq);
            if (seq == 1 && !getenv("FASTPEER_MESH_RUNNER"))
                check_probe(pkt + 32, 0);
            put_ip(pkt,sizeof(pkt));
#endif
        }
#ifdef _WIN32
        int n=recv(sock,(char *)pkt,sizeof(pkt),0);
        if(n==1252 && pkt[0]==seq) {
            for(int i=1;i<n;++i) REQUIRE(!pkt[i]);
            ++seq;
        }
#else
        int n=get_ip(pkt);
        if(n==1280 && pkt[9]==17 && pkt[28]==seq) {
            if(!sender) {
                if (seq == 1 && !getenv("FASTPEER_MESH_RUNNER"))
                    check_probe(pkt + 32, 1);
                for(int j=0;j<4;++j) {
                    uint8_t swap=pkt[12+j]; pkt[12+j]=pkt[16+j]; pkt[16+j]=swap;
                }
                for(int j=0;j<2;++j) {
                    uint8_t swap=pkt[20+j]; pkt[20+j]=pkt[22+j]; pkt[22+j]=swap;
                }
                pkt[26]=pkt[27]=0;
                put_ip(pkt,sizeof(pkt));
            }
            ++seq;
        }
#endif
        if(seq==9 && !done) done=now+500*MS;
        if(done && now>=done) break;
    }
    fprintf(stderr,"%s login=%d site=%d echoes=%u tx=%llu rx=%llu\n",lab->node,lab->login_ok,
            fp_site_status(lab->site),seq-1,(unsigned long long)mesh.tx_packets,
            (unsigned long long)mesh.rx_packets);
    REQUIRE(done && mesh.tx_packets>=8 && mesh.rx_packets>=8);
#ifdef _WIN32
    closesocket(sock);
#else
    REQUIRE(mesh.peers[0].traffic.bytes[FP_ROUTE_SITE].tx >= 8 * FP_SDWAN_MTU);
    REQUIRE(mesh.peers[0].traffic.bytes[FP_ROUTE_SITE].rx >= 8 * FP_SDWAN_MTU);
    check_selection(1);
    check_selection(0);
    check_revocation(argv[3]);
    close(mesh.fd);
    close(tun);
#endif
    return 0;
}
