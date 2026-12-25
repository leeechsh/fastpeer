/* A connection accepted before its tunnel exists must not keep the main loop
 * awake, whatever its client does meanwhile, and nothing it sent may be lost.
 * Only loopback sockets are used: no gateway, NAT probe or peer listener. */
#include "client.c"
#include <assert.h>
#include <fcntl.h>
#include <unistd.h>

#define TOTAL (3u * 1024u * 1024u)
enum { STEPS = 50, WAIT_MS = 10 };

static uint8_t pattern(size_t at) { return (uint8_t)(at * 31u + (at >> 13)); }
static void nonblocking(op_socket fd) { assert(!fcntl(fd, F_SETFL, O_NONBLOCK)); }

static op_socket listener(uint16_t *port) {
    struct sockaddr_in at = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t length = sizeof(at);
    op_socket fd = socket(AF_INET, SOCK_STREAM, 0);
    assert(fd >= 0 && !bind(fd, (struct sockaddr *)&at, sizeof(at)) && !listen(fd, 4));
    assert(!getsockname(fd, (struct sockaddr *)&at, &length));
    nonblocking(fd);
    *port = ntohs(at.sin_port);
    return fd;
}
static fastp2p_client *client_new(const char *node) {
    fastp2p_config cfg = {.struct_size = sizeof(cfg), .abi_version = FASTP2P_ABI_VERSION,
                          .gateway_host = "127.0.0.1", .node = node, .token = 1};
    fastp2p_client *c;
    assert(!fastp2p_client_create(&cfg, &c));
    /* Past login, with no gateway connection to maintain. */
    assert((c->multi = curl_multi_init()));
    c->running = c->login_ok = c->nat_settled = 1;
    return c;
}
static void tunnel_up(fastp2p_client *c, op_socket fd, int initiator) {
    static const uint8_t secret[FP_SESSION_SECRET] = {7};
    tunnel *t = &c->tunnels[0];
    t->id = 42;
    t->state = T_ACTIVE;
    t->transport = FASTP2P_TRANSPORT_TCP;
    t->fd = fd;
    t->keyed = t->key_acked = 1;
    t->last_rx = t->last_hb = mono();
    assert(!fp_crypto_init(&t->crypto, secret, 1, 100, 200, initiator));
    assert(!tcp_start_tunnel_stream(t));
}
/* A loop with nothing to do sleeps through nearly every wait. */
static void check_idle(fastp2p_client *c, const char *what) {
    for (int i = 0; i < 10; ++i)
        assert(!fastp2p_client_step(c, WAIT_MS));
    uint64_t start = mono();
    for (int i = 0; i < STEPS; ++i)
        assert(!fastp2p_client_step(c, WAIT_MS));
    unsigned took = (unsigned)((mono() - start) / MS);
    printf("%s: %d steps in %u ms\n", what, STEPS, took);
    fflush(stdout);
    assert(took >= STEPS * WAIT_MS / 2);
}
static size_t feed(op_socket fd, size_t sent) {
    uint8_t data[8192];
    for (;;) {
        size_t left = TOTAL - sent < sizeof(data) ? TOTAL - sent : sizeof(data);
        for (size_t i = 0; i < left; ++i)
            data[i] = pattern(sent + i);
        op_ssize n = left ? op_send(fd, data, left, MSG_NOSIGNAL) : 0;
        if (n <= 0)
            return sent;
        sent += (size_t)n;
    }
}
static unsigned overlays(const fastp2p_client *c) {
    unsigned n = 0;
    for (int i = 0; i < NO; ++i)
        n += c->overlays[i].used != 0;
    return n;
}
/* Connect through the SOCKS5 rule, which accepts before the tunnel is up. */
static op_socket proxied(fastp2p_client *c, uint16_t proxy, uint16_t target) {
    struct sockaddr_in at = {.sin_family = AF_INET, .sin_port = htons(proxy),
                             .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    uint8_t hello[] = {5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1, (uint8_t)(target >> 8), (uint8_t)target};
    uint8_t reply[2];
    op_socket fd = socket(AF_INET, SOCK_STREAM, 0);
    assert(fd >= 0 && !connect(fd, (struct sockaddr *)&at, sizeof(at)));
    assert(op_send(fd, hello, sizeof(hello), MSG_NOSIGNAL) == (op_ssize)sizeof(hello));
    unsigned before = overlays(c);
    for (int i = 0; i < 100 && overlays(c) == before; ++i)
        assert(!fastp2p_client_step(c, 1));
    nonblocking(fd);
    op_ssize n = -1;
    for (int i = 0; i < 100 && n < 0; ++i) {
        assert(!fastp2p_client_step(c, 1));
        n = op_recv(fd, reply, sizeof(reply), 0);
    }
    assert(n == 2 && reply[0] == 5 && !reply[1]);
    return fd;
}
static void pump(fastp2p_client *a, fastp2p_client *b) {
    assert(!fastp2p_client_step(a, 1) && !fastp2p_client_step(b, 1));
    assert(a->tunnels[0].state == T_ACTIVE && b->tunnels[0].state == T_ACTIVE);
}
static op_socket accepted(fastp2p_client *a, fastp2p_client *b, op_socket server) {
    op_socket fd = -1;
    for (int i = 0; i < 2000 && fd < 0; ++i) {
        pump(a, b);
        fd = accept(server, NULL, NULL);
    }
    assert(fd >= 0);
    nonblocking(fd);
    return fd;
}
/* Read until EOF, checking the pattern; keeps feeding `from` if it is open. */
static size_t drain(fastp2p_client *a, fastp2p_client *b, op_socket to, op_socket from, size_t *sent) {
    size_t got = 0;
    int shut = from < 0;
    for (int quiet = 0; quiet < 5000; ++quiet) {
        uint8_t data[8192];
        op_ssize n;
        if (!shut && (*sent = feed(from, *sent)) == TOTAL) {
            assert(!shutdown(from, SHUT_WR));
            shut = 1;
        }
        while ((n = op_recv(to, data, sizeof(data), 0)) > 0) {
            for (op_ssize i = 0; i < n; ++i)
                assert(data[i] == pattern(got + (size_t)i));
            got += (size_t)n;
            quiet = 0;
        }
        if (!n)
            return got;
        pump(a, b);
    }
    assert(!"stream did not finish");
    return got;
}

int main(void) {
    /* Services run with stdin on /dev/null, which polls as an error on macOS.
     * No descriptor the client does not own may enter its poll set. */
    int null = open("/dev/null", O_RDONLY);
    assert(null >= 0 && dup2(null, 0) == 0);
    if (null)
        close(null);
    alarm(60);

    uint16_t proxy, target;
    op_socket server = listener(&target);
    fastp2p_client *a = client_new("test-entry"), *b = client_new("test-exit-1");
    check_idle(a, "no connection");

    app *rule = &a->apps[0];
    rule->used = rule->local = rule->socks = 1;
    rule->fd = listener(&proxy);

    /* Clients that keep sending, finish sending, or leave while waiting. */
    op_socket busy = proxied(a, proxy, target);
    size_t sent = feed(busy, 0);
    assert(sent && sent < TOTAL);
    check_idle(a, "unread data");
    op_socket brief = proxied(a, proxy, target);
    uint8_t request[5];
    for (size_t i = 0; i < sizeof(request); ++i)
        request[i] = pattern(i);
    assert(op_send(brief, request, sizeof(request), MSG_NOSIGNAL) == (op_ssize)sizeof(request));
    assert(!shutdown(brief, SHUT_WR));
    check_idle(a, "half-closed client");
    op_socket gone = proxied(a, proxy, target);
    op_close(gone);
    check_idle(a, "closed client");
    assert(overlays(a) == 3);

    /* The tunnel arrives, but the peer has not answered the open request. */
    int link[2];
    assert(!socketpair(AF_UNIX, SOCK_STREAM, 0, link));
    nonblocking(link[0]);
    nonblocking(link[1]);
    tunnel_up(a, link[0], 1);
    tunnel_up(b, link[1], 0);
    rule->tunnel_index = 0;
    rule->synced = 1;
    check_idle(a, "peer has not answered");
    assert(overlays(a) == 3 && a->overlays[0].waiting);

    /* Everything sent while waiting arrives in order, followed by EOF. */
    op_socket far_busy = accepted(a, b, server), far_brief = accepted(a, b, server);
    op_socket far_gone = accepted(a, b, server);
    assert(drain(a, b, far_brief, -1, NULL) == sizeof(request));
    assert(drain(a, b, far_busy, busy, &sent) == TOTAL && sent == TOTAL);
    assert(!drain(a, b, far_gone, -1, NULL));

    /* The half-closed direction does not stop the answer, then EOF returns. */
    uint8_t reply[64];
    size_t have = 0;
    op_ssize n = -1;
    assert(op_send(far_brief, "answer", 6, MSG_NOSIGNAL) == 6);
    op_close(far_brief);
    for (int i = 0; i < 2000 && n; ++i) {
        pump(a, b);
        n = op_recv(brief, reply + have, sizeof(reply) - have, 0);
        have += n > 0 ? (size_t)n : 0;
    }
    assert(!n && have == 16 && !reply[1] && !memcmp(reply + 10, "answer", 6));

    /* A remote that disconnects releases both ends. */
    op_close(far_busy);
    op_close(far_gone);
    for (int i = 0; i < 2000 && (overlays(a) || overlays(b)); ++i)
        pump(a, b);
    assert(!overlays(a) && !overlays(b));
    check_idle(a, "after transfer");

    op_close(busy);
    op_close(brief);
    op_close(server);
    fastp2p_client_destroy(a);
    fastp2p_client_destroy(b);
    puts("pending forward: ok");
    return 0;
}
