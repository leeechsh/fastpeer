/* Two in-memory clients share one real encrypted TCP tunnel. A forwarded
 * connection whose reader stalls must pause its writer, not be dropped. */
#include "client.c"
#include <assert.h>
#include <fcntl.h>
#include <unistd.h>

#define TOTAL (16u * 1024u * 1024u)

static void nonblocking(op_socket fd) { assert(!fcntl(fd, F_SETFL, O_NONBLOCK)); }
static uint8_t pattern(size_t at) { return (uint8_t)(at * 31u + (at >> 13)); }

static fastp2p_client *client_new(op_socket fd, int initiator) {
    static const uint8_t secret[FP_SESSION_SECRET] = {7};
    fastp2p_client *c = calloc(1, sizeof(*c));
    assert(c);
    tunnel *t = &c->tunnels[0];
    t->id = 42;
    t->state = T_ACTIVE;
    t->transport = FASTP2P_TRANSPORT_TCP;
    t->relay_link = -1;
    t->fd = fd;
    t->keyed = 1;
    assert(!fp_crypto_init(&t->crypto, secret, 1, 100, 200, initiator));
    assert(!tcp_start_tunnel_stream(t));
    return c;
}
static void client_free(fastp2p_client *c) {
    for (int i = 0; i < NO; ++i)
        if (c->overlays[i].used)
            close_overlay_now(c, i, 0);
    op_close(c->tunnels[0].fd);
    op_buffer_clear(&c->tunnels[0].tx);
    op_buffer_clear(&c->tunnels[0].rx);
    free(c);
}
static void step(fastp2p_client *c) {
    tunnel *t = &c->tunnels[0];
    tick_overlays(c, mono());
    assert(!flush(t->fd, &t->tx));
    assert(!read_socket(t->fd, &t->rx, OP_QUEUE_LIMIT));
    read_tunnel_frames(c, 0);
    assert(t->state == T_ACTIVE);
}
/* Push until the writer is held back; returns the number of bytes accepted. */
static size_t stall(fastp2p_client *a, fastp2p_client *b, op_socket from, size_t sent) {
    uint8_t data[8192];
    for (int quiet = 0; quiet < 200 && sent < TOTAL;) {
        for (size_t i = 0; i < sizeof(data); ++i)
            data[i] = pattern(sent + i);
        size_t left = TOTAL - sent;
        op_ssize n = op_send(from, data, left < sizeof(data) ? left : sizeof(data), MSG_NOSIGNAL);
        quiet = n > 0 ? 0 : quiet + 1;
        sent += n > 0 ? (size_t)n : 0;
        step(a);
        step(b);
    }
    return sent;
}
static void transfer(fastp2p_client *a, fastp2p_client *b, op_socket from, op_socket to,
                     const overlay *reader) {
    size_t sent = stall(a, b, from, 0), got = 0;
    assert(a->overlays[0].used && b->overlays[0].used);
    assert(sent < TOTAL); /* held back ... */
    assert(op_buffer_size(&reader->tx) <= OVERLAY_WINDOW + 4096u); /* ... with bounded memory */
    for (int quiet = 0; got < TOTAL; ++quiet) {
        uint8_t data[8192];
        op_ssize n = op_recv(to, data, sizeof(data), 0);
        for (op_ssize i = 0; i < n; ++i)
            assert(data[i] == pattern(got + (size_t)i));
        if (n > 0) {
            got += (size_t)n;
            quiet = 0;
        }
        assert(n && quiet < 10000);
        for (size_t i = 0; i < sizeof(data); ++i)
            data[i] = pattern(sent + i);
        size_t left = TOTAL - sent;
        if (left && (n = op_send(from, data, left < sizeof(data) ? left : sizeof(data),
                                 MSG_NOSIGNAL)) > 0)
            sent += (size_t)n;
        step(a);
        step(b);
    }
}

static void test_mesh_edges(void) {
    fastp2p_client *c = calloc(1, sizeof(*c));
    assert(c);
    uint8_t edges[8 * FP_SDWAN_MAX_PEERS];
    tunnel *t = &c->tunnels[0];
    t->state = T_ACTIVE;
    t->transport = FASTP2P_TRANSPORT_QUIC;
    t->quic = (void *)c; /* opaque marker, never dereferenced */
    t->peer_id = 123;
    t->keyed = t->key_acked = t->cert_checked = 1;
    t->relay_link = -1;
    t->site_verified_until = 10;
    assert(mesh_edges(c, 9, edges) == 8 && op_u64(edges) == 123);
    assert(!mesh_edges(c, 10, edges));
    t->mux.carrier = 1;
    assert(!mesh_edges(c, 9, edges));
    t->mux.carrier = 0;
    t->transport = FASTP2P_TRANSPORT_TCP;
    assert(!mesh_edges(c, 9, edges));
    free(c);
}

int main(void) {
    test_mesh_edges();
    int link[2], local[2];
    assert(!socketpair(AF_UNIX, SOCK_STREAM, 0, link));
    assert(!socketpair(AF_UNIX, SOCK_STREAM, 0, local));
    op_socket server = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in at = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t length = sizeof(at);
    assert(server >= 0 && !bind(server, (struct sockaddr *)&at, sizeof(at)) && !listen(server, 1));
    assert(!getsockname(server, (struct sockaddr *)&at, &length));
    for (int i = 0; i < 2; ++i) {
        nonblocking(link[i]);
        nonblocking(local[i]);
    }
    fastp2p_client *a = client_new(link[0], 1), *b = client_new(link[1], 0);

    /* Open a forwarded connection the way tick_apps does. */
    app *rule = &a->apps[0];
    rule->used = rule->local = 1;
    rule->dst_port = ntohs(at.sin_port);
    snprintf(rule->destination, sizeof(rule->destination), "127.0.0.1");
    assert(overlay_slot(a) == 0);
    overlay *near = &a->overlays[0], *far = &b->overlays[0];
    near->fd = local[0];
    near->connected = 1;
    near->id = 99;
    near->app_index = near->tunnel_index = 0;
    request_overlay(a, 0);
    for (int i = 0; i < 1000 && (near->waiting || !far->connected); ++i) {
        step(a);
        step(b);
        usleep(1000);
    }
    assert(!near->waiting && far->connected);
    assert(near->peer_window == OVERLAY_WINDOW && far->peer_window == OVERLAY_WINDOW);
    op_socket remote = accept(server, NULL, NULL);
    assert(remote >= 0);
    nonblocking(remote);

    transfer(a, b, local[1], remote, far);
    transfer(a, b, remote, local[1], near);

    /* A credit for bytes that were never sent must not widen the window. */
    uint64_t before = near->peer_consumed;
    json_object *j = json_object_new_object();
    op_ju(j, "id", near->id);
    op_ju(j, "consumed", near->sent + 1);
    assert(!tjson_sealed(b, &b->tunnels[0], TUN_OPEN_ACK, j));
    json_object_put(j);
    step(b);
    step(a);
    assert(near->used && near->peer_consumed == before);

    /* Half-close still reaches the other end after a stalled transfer. */
    assert(!shutdown(local[1], SHUT_WR));
    uint8_t byte;
    op_ssize n = -1;
    for (int i = 0; i < 1000 && n; ++i) {
        step(a);
        step(b);
        n = op_recv(remote, &byte, 1, 0);
        if (n)
            usleep(1000);
    }
    assert(!n && near->used && far->used);

    client_free(a);
    client_free(b);
    op_close(local[1]);
    op_close(remote);
    op_close(server);
    puts("flow control: ok");
    return 0;
}
