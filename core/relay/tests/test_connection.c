/* Exercise the actual client multi dispatcher with only loopback site handles.
 * No gateway login, real identity, NAT scan, system TUN or listener is started. */
#include "client.c"
#include "fp_site_window.h"
#include <unistd.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #expr); \
    exit(EXIT_FAILURE); \
} } while (0)

typedef struct {
    fp_peer paths;
    fp_crypto crypto;
    uint64_t remote;
    unsigned received;
} test_peer;

static uint8_t payload[FP_SITE_MAX];

static void deliver(void *ctx, uint64_t remote, const uint8_t *data, size_t len) {
    test_peer *p = ctx;
    CHECK(p->remote == remote && len == sizeof(payload) && !memcmp(payload, data, len));
    ++p->received;
}

static void attach_pair(fastp2p_client *a, fastp2p_client *b, test_peer *ab,
                        test_peer *ba, uint64_t session) {
    uint8_t secret[FP_SESSION_SECRET];
    fp_random(secret, sizeof(secret));
    fp_peer_init(&ab->paths, session, mono() + 120 * NS);
    fp_peer_init(&ba->paths, session + 1, mono() + 120 * NS);
    ab->remote = b->node_id;
    ba->remote = a->node_id;
    CHECK(!fp_crypto_init(&ab->crypto, secret, session, a->node_id, b->node_id, 1));
    CHECK(!fp_crypto_init(&ba->crypto, secret, session, a->node_id, b->node_id, 0));
    CHECK(fp_site_attach(a->site, b->node_id, session, &ab->paths, &ab->crypto, deliver, ab));
    CHECK(fp_site_attach(b->site, a->node_id, session, &ba->paths, &ba->crypto, deliver, ba));
    CHECK(!fp_site_attach(a->site, b->node_id, session, &ab->paths, &ab->crypto, deliver, ab));
    OPENSSL_cleanse(secret, sizeof(secret));
}

static void pump(fastp2p_client **clients, uint64_t until) {
    CHECK(mono() < until);
    for (unsigned i = 0; i < 3; ++i) {
        fastp2p_client *c = clients[i];
        service_gateway(c);
        struct curl_waitfd fd;
        int events;
        unsigned count = fp_site_waitfd(c->site, &fd);
        CHECK(curl_multi_poll(c->multi, &fd, count, 2, &events) == CURLM_OK);
    }
}

static int verified(test_peer *p) {
    return fp_peer_select(&p->paths, mono()).ref.kind == FP_PATH_SITE;
}

static bool send_packet(fastp2p_client *c, test_peer *peer) {
    return fp_site_send(c->site, peer->remote, payload, sizeof(payload), mono());
}

static void interop(char **argv) {
    fastp2p_client *clients[3];
    const char *names[] = {"client-a","client-b","client-c"};
    CHECK(!setenv("FASTPEER_SITE_URL", argv[1], 1));
    CHECK(!setenv("FASTPEER_SITE_CA", argv[2], 1));
    for (int i = 0; i < 3; ++i) {
        fastp2p_client *c = clients[i] = calloc(1, sizeof(*c));
        CHECK(c);
        c->node_id = op_node_id(names[i]);
        c->multi = curl_multi_init();
        CHECK(c->multi);
        CHECK(!setenv("FASTPEER_SITE_CERT", argv[3 + 2*i], 1));
        CHECK(!setenv("FASTPEER_SITE_KEY", argv[4 + 2*i], 1));
        start_site(c);
        CHECK(c->site);
    }
    fastp2p_client *a = clients[0], *b = clients[1], *c = clients[2];
    test_peer ab = {0}, ba = {0}, ac = {0}, ca = {0};
    attach_pair(a, b, &ab, &ba, 100);
    attach_pair(a, c, &ac, &ca, 200);
    fp_random(payload, sizeof(payload));
    CHECK(!send_packet(a, &ab));
    uint64_t deadline = mono() + 12 * NS;
    while (!verified(&ab) || !verified(&ba) || !verified(&ac) || !verified(&ca))
        pump(clients, deadline);
    CHECK(fp_site_epoch(a->site) == 1);
    CHECK(send_packet(a, &ab) && send_packet(a, &ac));
    CHECK(send_packet(b, &ba) && send_packet(c, &ca));
    while (!ab.received || !ba.received || !ac.received || !ca.received)
        pump(clients, deadline);
    if (getenv("FASTPEER_SITE_SOAK")) {
        uint64_t end = mono() + 33 * NS;
        while (mono() < end)
            pump(clients, end + NS);
        CHECK(fp_site_epoch(a->site) == 1 && fp_site_epoch(b->site) == 1 &&
              fp_site_epoch(c->site) == 1 && verified(&ab) && verified(&ac));
        deadline = mono() + 12 * NS;
    }
    /* A higher-priority verified path blocks new site sends to B only. */
    fp_peer_link direct = {{ab.paths.paths.scope, 1, FP_PATH_DIRECT}, 991};
    uint64_t now = mono();
    CHECK(fp_peer_begin(&ab.paths, direct, now, now + NS));
    CHECK(fp_peer_confirm(&ab.paths, direct, direct, now, now + NS));
    CHECK(!send_packet(a, &ab));
    fp_peer_drop(&ab.paths, direct);
    CHECK(verified(&ab));
    /* Detaching C purges its queued traffic without breaking A-B. */
    CHECK(send_packet(a, &ac));
    fp_site_detach(a->site, ac.remote);
    CHECK(!verified(&ac) && !send_packet(a, &ac));
    CHECK(send_packet(a, &ab));
    while (ba.received < 2)
        pump(clients, deadline);
    CHECK(ca.received == 1 && fp_site_epoch(a->site) == 1);
    /* Exercise the high/low watermarks before deliberately losing a queue. */
    for (int i = 0; i < FP_SITE_HIGH; ++i) {
        CHECK(!fp_site_backpressured(a->site));
        CHECK(send_packet(a, &ab));
    }
    CHECK(fp_site_backpressured(a->site));
    while (ba.received < 2 + FP_SITE_HIGH) {
        pump(clients, deadline);
        unsigned depth = fp_site_queue_stats(a->site).depth;
        CHECK(fp_site_backpressured(a->site) == (depth > FP_SITE_LOW));
    }
    CHECK(!fp_site_backpressured(a->site));
    /* Drop A's local test socket with unsent data, then require new proof. */
    struct curl_waitfd fd;
    CHECK(fp_site_waitfd(a->site, &fd));
    uint64_t sequence = ab.crypto.tx_seq;
    for (int i = 0; i < FP_SITE_QUEUE_DATA; ++i)
        CHECK(send_packet(a, &ab));
    CHECK(!send_packet(a, &ab));
    fp_site_stats q = fp_site_queue_stats(a->site);
    CHECK(q.depth == FP_SITE_QUEUE_DATA && q.peak == q.depth && q.full == 1 && q.pauses == 2);
    CHECK(!shutdown(fd.fd, SHUT_RDWR));
    while (fp_site_status(a->site) != FP_SITE_WAIT)
        pump(clients, deadline);
    CHECK(!verified(&ab) && !send_packet(a, &ab));
    CHECK(!fp_site_backpressured(a->site) && !fp_site_queue_stats(a->site).depth);
    /* B's busy-path timeout must clear its old proof before A redials.
     * The first packet after reconnect exercises reverse revalidation. */
    while (verified(&ba))
        pump(clients, deadline);
    CHECK(!verified(&ab));
    while (!verified(&ab))
        pump(clients, deadline);
    CHECK(fp_site_epoch(a->site) == 2 && ab.crypto.tx_seq > sequence + FP_SITE_QUEUE_DATA);
    q = fp_site_queue_stats(a->site);
    CHECK(q.high == FP_SITE_HIGH && q.low == FP_SITE_LOW);
    CHECK(fp_peer_select(&ab.paths, mono()).binding == 2);
    CHECK(send_packet(a, &ab));
    while (ba.received < 3 + FP_SITE_HIGH)
        pump(clients, deadline);
    CHECK(ba.received == 3 + FP_SITE_HIGH && ca.received == 1);
    /* A node rename must not reuse a prior identity or accept its ready frame. */
    c->node_id = op_node_id("different-node");
    service_gateway(c);
    CHECK(!verified(&ca));
    while (fp_site_status(c->site) != FP_SITE_WAIT)
        pump(clients, deadline);
    CHECK(!fp_site_epoch(c->site) && verified(&ab));
    fp_peer_revoke(&ab.paths);
    CHECK(!send_packet(a, &ab));
    for (int i = 0; i < 3; ++i) {
        fp_site_mesh_free(clients[i]->site_mesh);
        fp_site_destroy(clients[i]->site);
        curl_multi_cleanup(clients[i]->multi);
        free(clients[i]);
    }
    fp_crypto_clear(&ab.crypto);
    fp_crypto_clear(&ba.crypto);
    fp_crypto_clear(&ac.crypto);
    fp_crypto_clear(&ca.crypto);
}

static void test_window(void) {
    fp_site_window w;
    fp_site_window_reset(&w);
    uint64_t t = NS;
    fp_site_window_note(&w, t, 0, true);
    fp_site_window_note(&w, t + 19 * MS, 0, true);
    CHECK(w.high == 128);
    fp_site_window_note(&w, t + 20 * MS, 1, true);
    CHECK(w.high == 128);
    fp_site_window_note(&w, t + 40 * MS, 0, true);
    CHECK(w.high == 64);
    fp_site_window_note(&w, t + 60 * MS, 0, true);
    fp_site_window_note(&w, t + 80 * MS, 0, true);
    CHECK(w.high == 32);
    t += NS;
    fp_site_window_note(&w, t, 0, false);
    fp_site_window_note(&w, t, 63, false);
    fp_site_window_note(&w, t + NS, 0, false);
    CHECK(w.high == 32);
    fp_site_window_note(&w, t + NS, 1, false);
    CHECK(w.high == 40);
    fp_site_window_note(&w, t + NS + 249 * MS, 64, false);
    CHECK(w.high == 40);
    for (int i = 1; i <= 16; ++i)
        fp_site_window_note(&w, t + NS + i * 250 * MS, 64, false);
    CHECK(w.high == FP_SITE_HIGH);
    fp_site_window_reset(&w);
    CHECK(w.high == 128 && !w.written && !w.blocked_since && !w.clear_since);
}

int main(int argc, char **argv) {
    test_window();
    CHECK(argc == 1 || argc == 9);
    CHECK(!curl_global_init(CURL_GLOBAL_DEFAULT));
    if (argc == 9) {
        interop(argv);
    } else {
        CURLM *multi = curl_multi_init();
        CHECK(multi);
        fp_site_config cfg = {"ws://127.0.0.1/v1/relay", "ca", "cert", "key"};
        CHECK(!fp_site_create(multi, &cfg));
        cfg.url = "wss://127.0.0.1/v1/relay?x";
        CHECK(!fp_site_create(multi, &cfg));
        cfg.url = "wss://127.0.0.1/v1/relay";
        cfg.key = NULL;
        CHECK(!fp_site_create(multi, &cfg));
        cfg.key = "key";
        fp_site_connection *site = fp_site_create(multi, &cfg);
        CHECK(site && fp_site_status(site) == FP_SITE_WAIT && !fp_site_epoch(site));
        char authority[80];
        CHECK(fp_site_authority(site, authority, sizeof(authority)) && !strcmp(authority, "127.0.0.1"));
        CHECK(!fp_site_authority(site, authority, 5) && !fp_site_authority(NULL, authority, sizeof(authority)));
        const char *urls[] = {"wss://service.example:443/v1/relay", "wss://[::1]:27443/v1/relay"};
        const char *hosts[] = {"service.example", "[::1]:27443"};
        for (unsigned i = 0; i < 2; ++i) {
            cfg.url = urls[i];
            fp_site_connection *other = fp_site_create(multi, &cfg);
            CHECK(fp_site_authority(other, authority, sizeof(authority)) && !strcmp(authority, hosts[i]));
            fp_site_destroy(other);
        }
        fp_site_step(site, 0, 1);
        CHECK(fp_site_status(site) == FP_SITE_WAIT);
        fp_site_step(site, 10, 2);
        CHECK(fp_site_status(site) == FP_SITE_CONNECTING);
        fp_site_step(site, 10, 16 * NS);
        CHECK(fp_site_status(site) == FP_SITE_WAIT);
        fp_site_step(site, 10, 16 * NS + 1);
        CHECK(fp_site_status(site) == FP_SITE_WAIT);
        fp_site_destroy(site);
        curl_multi_cleanup(multi);
    }
    curl_global_cleanup();
    return 0;
}
