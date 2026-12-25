/* Sessions over two real QUIC endpoints and a simulated path between them.
 * Each end has its own engine thread, as an embedding application would. */
#include "session.h"
#include "session_key.h"
#include <arpa/inet.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "FAILED %s:%d: %s\n", __FILE__, __LINE__, #x); exit(1); } } while (0)
#define EQ(a, b) do { long a_ = (long)(a), b_ = (long)(b); if (a_ != b_) { \
    fprintf(stderr, "FAILED %s:%d: %s = %ld, expected %ld\n", __FILE__, __LINE__, #a, a_, b_); exit(1); } } while (0)

static uint64_t us(void) { return op_monotonic_ns() / 1000; }
static int udp(struct sockaddr_in *a) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0), size = 4 << 20;
    socklen_t len = sizeof(*a);
    memset(a, 0, sizeof(*a));
    a->sin_family = AF_INET;
    a->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(fd >= 0 && !bind(fd, (struct sockaddr *)a, len));
    getsockname(fd, (struct sockaddr *)a, &len);
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, sizeof(size));
    setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &size, sizeof(size));
    fcntl(fd, F_SETFL, O_NONBLOCK);
    return fd;
}

/* ---- path ---- */
typedef struct { uint64_t at; int to, size; uint8_t data[1500]; } packet;
enum { SLOTS = 32768 };
static struct {
    int fd[2];
    struct sockaddr_in at[2], peer[2]; /* own side sockets, endpoints */
    _Atomic unsigned delay_us, loss_permille, largest, cut, mbps; /* mbps 0 = no limit */
    _Atomic int stop;
    packet *queue;
    pthread_t thread;
} path;
static void *path_run(void *arg) {
    unsigned head = 0, tail = 0, seed = 7;
    uint64_t busy[2] = {0};
    (void)arg;
    while (!path.stop) {
        struct pollfd p[2] = {{path.fd[0], POLLIN, 0}, {path.fd[1], POLLIN, 0}};
        poll(p, 2, head != tail ? 0 : 1);
        for (int from = 0; from < 2; ++from)
            for (int n = 0; n < 256 && tail - head < SLOTS; ++n) {
                packet *q = &path.queue[tail % SLOTS];
                ssize_t size = recv(path.fd[from], q->data, sizeof(q->data), 0);
                if (size <= 0)
                    break;
                seed = seed * 1103515245u + 12345u;
                if (path.cut || size > (ssize_t)path.largest || (seed >> 16) % 1000 < path.loss_permille)
                    continue;
                uint64_t now = us();
                if (path.mbps) { /* a bottleneck with a 50 ms buffer */
                    busy[from] = busy[from] > now * 1000 ? busy[from] : now * 1000;
                    if (busy[from] > (now + 50000) * 1000)
                        continue;
                    busy[from] += (uint64_t)size * 8000 / path.mbps;
                    now = busy[from] / 1000;
                }
                q->at = now + path.delay_us;
                q->to = !from;
                q->size = (int)size;
                ++tail;
            }
        for (; head != tail && path.queue[head % SLOTS].at <= us(); ++head) {
            packet *q = &path.queue[head % SLOTS];
            sendto(path.fd[q->to], q->data, (size_t)q->size, 0, (struct sockaddr *)&path.peer[q->to],
                   sizeof(path.peer[0]));
        }
    }
    return NULL;
}

/* ---- one end ---- */
typedef struct {
    fp_session_hub *hub;
    const char *peer;
    int server, fd, wake[2];
    opq *q;
    fp_session_link *link;
    bool old; /* behaves like a client without sessions */
    _Atomic int stop, lost, ready;
    uint8_t exported[32];
    unsigned overlay;
    pthread_t thread;
} end;
struct fastp2p_client { end e; };
fp_session_hub *fp_client_hub(fastp2p_client *c) { return c->e.hub; }
static void end_wake(void *user) {
    if (write(((end *)user)->wake[1], "x", 1) < 0) {}
}
static void *end_run(void *arg) {
    end *e = arg;
    uint8_t small[2048];
    while (!e->stop) {
        struct pollfd p[2] = {{e->fd, POLLIN, 0}, {e->wake[0], POLLIN, 0}};
        poll(p, 2, e->q && opq_has_more_tx(e->q) ? 0 : 2);
        while (read(e->wake[0], small, sizeof(small)) > 0) {}
        uint64_t now = op_monotonic_ns();
        fp_hub_service(e->hub, now);
        if (e->q) {
            if (e->link)
                fp_link_service(e->link, FASTP2P_PATH_LAN, now);
            if (opq_step(e->q) || e->lost) {
                fp_link_free(e->link, "path lost");
                e->link = NULL;
                opq_free(e->q);
                e->q = NULL;
            } else if (opq_ready(e->q)) {
                if (!e->link && !e->old) {
                    CHECK(!opq_export(e->q, "EXPORTER-FastPeer-session", e->exported, 32));
                    CHECK(e->link = fp_link_new(e->hub, e->q, e->server ? "node-bbbb" : "node-aaaa", e->peer, e->server));
                }
                e->ready = 1;
                if (e->link)
                    fp_link_service(e->link, FASTP2P_PATH_LAN, now);
                CHECK(opq_flush_tx(e->q) >= 0);
                /* The overlay's own datagrams must keep passing beside sessions. */
                while (opq_read_datagram(e->q, small, sizeof(small)))
                    ++e->overlay;
            }
        }
        fp_hub_dispatch(e->hub);
    }
    fp_link_free(e->link, "stopped");
    fp_hub_online(e->hub, false);
    opq_free(e->q);
    e->link = NULL;
    e->q = NULL;
    return NULL;
}
static fastp2p_client A, B; /* A dials (QUIC client), B answers */
static const char *seed_a, *seed_b; /* 32 bytes, NULL: no device key */
static void end_up(end *e, int server, const struct sockaddr_in *peer) {
    const char *seed = server ? seed_b : seed_a;
    e->server = server;
    e->peer = server ? "node-aaaa" : "node-bbbb";
    CHECK(e->q = opq_new(e->fd, (const struct sockaddr *)peer, sizeof(*peer), server, NULL));
    CHECK(!pipe(e->wake));
    fcntl(e->wake[0], F_SETFL, O_NONBLOCK);
    fcntl(e->wake[1], F_SETFL, O_NONBLOCK);
    CHECK(e->hub = fp_hub_new(end_wake, e));
    if (seed) {
        EVP_PKEY *key = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, (const uint8_t *)seed, 32);
        EQ(fp_hub_set_key(e->hub, key), 0);
        EVP_PKEY_free(key);
    }
    fp_hub_online(e->hub, true);
    pthread_create(&e->thread, NULL, end_run, e);
}
static void ends_up(const struct sockaddr_in *peer_a, const struct sockaddr_in *peer_b) {
    end_up(&B.e, 1, peer_b);
    end_up(&A.e, 0, peer_a);
    uint64_t until = us() + 5000000;
    while (!(A.e.ready && B.e.ready) && us() < until)
        usleep(1000);
    CHECK(A.e.ready && B.e.ready);
}
static void up(unsigned delay_us, unsigned loss, unsigned largest, bool old) {
    struct sockaddr_in a, b;
    memset(&A, 0, sizeof(A));
    memset(&B, 0, sizeof(B));
    path.queue = path.queue ? path.queue : malloc(SLOTS * sizeof(packet));
    path.fd[0] = udp(&path.at[0]);
    path.fd[1] = udp(&path.at[1]);
    A.e.fd = udp(&a);
    B.e.fd = udp(&b);
    path.peer[0] = a;
    path.peer[1] = b;
    path.delay_us = delay_us;
    path.loss_permille = loss;
    path.largest = largest;
    path.cut = 0;
    path.mbps = 0;
    path.stop = 0;
    B.e.old = old;
    pthread_create(&path.thread, NULL, path_run, NULL);
    ends_up(&path.at[0], &path.at[1]);
}
static void stop_end(end *e) {
    e->stop = 1;
    pthread_join(e->thread, NULL);
    fp_hub_free(e->hub);
    close(e->fd);
    close(e->wake[0]);
    close(e->wake[1]);
}
static void path_down(void) {
    path.stop = 1;
    pthread_join(path.thread, NULL);
    close(path.fd[0]);
    close(path.fd[1]);
}
static void down(void) {
    stop_end(&A.e);
    stop_end(&B.e);
    path_down();
}

/* ---- helpers ---- */
static fastp2p_listener *serve(const char *service, unsigned backlog) {
    fastp2p_listen_options o = {.struct_size = sizeof(o), .service = service, .backlog = backlog};
    fastp2p_listener *w = NULL;
    EQ(fastp2p_listen(&B, &o, &w), 0);
    return w;
}
static fastp2p_session *dial(const char *service, const char *hello) {
    fastp2p_connect_options o = {.struct_size = sizeof(o), .peer_node = "node-bbbb", .service = service,
                                 .hello = hello, .hello_size = hello ? strlen(hello) : 0};
    fastp2p_session *s = NULL;
    EQ(fastp2p_session_connect(&A, &o, &s), 0);
    return s;
}
static fastp2p_session_info info(fastp2p_session *s) {
    fastp2p_session_info i = {.struct_size = sizeof(i)};
    EQ(fastp2p_session_get_info(s, &i), 0);
    return i;
}
static fastp2p_channel_stats stats(fastp2p_session *s, uint8_t id) {
    fastp2p_channel_stats x = {.struct_size = sizeof(x)};
    EQ(fastp2p_channel_get_stats(s, id, &x), 0);
    return x;
}
static int channel(fastp2p_session *s, uint8_t id, int kind, int priority, uint32_t send, uint32_t recv, uint32_t age) {
    fastp2p_channel_options o = {.struct_size = sizeof(o), .id = id, .kind = (fastp2p_channel_kind)kind,
                                 .priority = (fastp2p_priority)priority, .send_queue_bytes = send,
                                 .recv_queue_bytes = recv, .max_age_ms = age};
    return fastp2p_channel_open(s, &o);
}
static void pair(fastp2p_listener *w, const char *service, fastp2p_session **a, fastp2p_session **b) {
    *a = dial(service, NULL);
    EQ(fastp2p_listener_next(w, 5000, b), 0);
    EQ(fastp2p_session_accept(*b), 0);
    CHECK(fastp2p_session_wait(*a, FASTP2P_ON_OPEN, 5000) & FASTP2P_ON_OPEN);
    EQ(info(*a).state, FASTP2P_SESSION_OPEN);
}
static int send1(fastp2p_session *s, uint8_t id, const void *p, size_t size) {
    fastp2p_slice x = {.body = p, .body_size = size};
    return fastp2p_datagram_send(s, id, &x, 1, NULL);
}
enum { ST = FASTP2P_CHANNEL_STREAM, DG = FASTP2P_CHANNEL_DATAGRAM };
static uint8_t pattern(uint64_t i) { return (uint8_t)(i * 2654435761u >> 13); }

typedef struct { fastp2p_session *s; uint8_t id; uint64_t size; int result; uint64_t took; } job;
static void *writer(void *arg) {
    job *j = arg;
    uint8_t *data = malloc(200000);
    uint64_t start = us();
    for (uint64_t at = 0; at < j->size;) {
        size_t n = 1 + (size_t)(at * 7919 % 199999), done;
        if (n > j->size - at)
            n = (size_t)(j->size - at);
        for (size_t i = 0; i < n; ++i)
            data[i] = pattern(at + i);
        j->result = fastp2p_stream_write(j->s, j->id, data, n, &done, 60000);
        at += done;
        if (j->result)
            break;
    }
    if (!j->result)
        j->result = fastp2p_channel_finish(j->s, j->id);
    j->took = us() - start;
    free(data);
    return NULL;
}
static void *reader(void *arg) {
    job *j = arg;
    uint8_t *data = malloc(70000);
    uint64_t at = 0, start = us();
    for (;;) {
        size_t n;
        j->result = fastp2p_stream_read(j->s, j->id, data, 1 + (size_t)(at * 104729 % 69999), &n, 60000);
        for (size_t i = 0; i < n; ++i)
            CHECK(data[i] == pattern(at + i));
        at += n;
        if (j->result)
            break;
    }
    j->size = at;
    j->took = us() - start;
    free(data);
    return NULL;
}

/* ---- cases ---- */
static void handshake(void) {
    up(1000, 0, 1500, false);
    fastp2p_listener *w = serve("test.main", 0), *again = NULL;
    fastp2p_listen_options lo = {.struct_size = sizeof(lo), .service = "test.main"};
    EQ(fastp2p_listen(&B, &lo, &again), FASTP2P_ESTATE);
    lo.service = "Bad Name";
    EQ(fastp2p_listen(&B, &lo, &again), FASTP2P_EINVAL);
    fastp2p_connect_options o = {.struct_size = sizeof(o), .peer_node = "node-bbbb", .service = "test.main",
                                 .hello = "x", .hello_size = 513};
    fastp2p_session *a = NULL, *b = NULL;
    EQ(fastp2p_session_connect(&A, &o, &a), FASTP2P_EMSGSIZE);
    o.hello_size = 1;
    o.flags = FASTP2P_CONNECT_REQUIRE_KEY;
    EQ(fastp2p_session_connect(&A, &o, &a), FASTP2P_ESTATE); /* no key of its own */

    a = dial("test.absent", NULL);
    EQ(fastp2p_session_wait(a, FASTP2P_ON_OPEN, 5000), FASTP2P_ON_CLOSED);
    EQ(info(a).close_code, FASTP2P_EDENIED);
    fastp2p_session_release(a);

    a = dial("test.main", "who is it");
    EQ(fastp2p_listener_next(w, 5000, &b), 0);
    char hello[8], more[64];
    size_t size = sizeof(hello);
    EQ(fastp2p_session_hello(b, hello, &size), FASTP2P_EMSGSIZE);
    EQ(size, 9);
    size = sizeof(more);
    EQ(fastp2p_session_hello(b, more, &size), 0);
    CHECK(size == 9 && !memcmp(more, "who is it", 9));
    CHECK(info(b).incoming && !strcmp(info(b).peer_node, "node-aaaa") && !strcmp(info(b).service, "test.main"));
    CHECK(fastp2p_session_wait(a, FASTP2P_ON_PENDING, 5000) & FASTP2P_ON_PENDING);
    EQ(fastp2p_session_wait(a, FASTP2P_ON_OPEN, 50), FASTP2P_ETIMEDOUT);
    EQ(channel(a, 1, ST, 0, 0, 0, 0), 0);
    EQ(fastp2p_stream_write(a, 1, "x", 1, NULL, 0), FASTP2P_ESTATE);
    EQ(fastp2p_session_close(b, 42, "not now", 0), 0);
    CHECK(fastp2p_session_wait(a, FASTP2P_ON_CLOSED, 5000) & FASTP2P_ON_CLOSED);
    CHECK(info(a).close_code == 42 && !strcmp(info(a).close_reason, "not now"));
    fastp2p_session_release(a);
    fastp2p_session_release(b);

    /* The queue takes one waiting session, the next is refused at once. */
    fastp2p_listener *one = serve("test.one", 1);
    fastp2p_session *first = dial("test.one", NULL);
    CHECK(fastp2p_session_wait(first, FASTP2P_ON_PENDING, 5000) & FASTP2P_ON_PENDING);
    a = dial("test.one", NULL);
    EQ(fastp2p_session_wait(a, FASTP2P_ON_OPEN, 5000), FASTP2P_ON_CLOSED);
    EQ(info(a).close_code, FASTP2P_ELIMIT);
    fastp2p_session_release(a);
    fastp2p_listener_release(one);
    EQ(fastp2p_session_wait(first, FASTP2P_ON_OPEN, 5000) & ~FASTP2P_ON_PENDING, FASTP2P_ON_CLOSED);
    fastp2p_session_release(first);
    CHECK(!memcmp(A.e.exported, B.e.exported, 32));
    uint8_t before[32];
    memcpy(before, A.e.exported, 32);
    fastp2p_listener_release(w);
    down();
    up(1000, 0, 1500, false);
    CHECK(!memcmp(A.e.exported, B.e.exported, 32) && memcmp(A.e.exported, before, 32));
    down();
    puts("handshake: ok (exporter equal on both ends, different per connection)");
}
static void streams(unsigned delay, unsigned loss, uint64_t size) {
    up(delay, loss, 1500, false);
    fastp2p_listener *w = serve("test.main", 0);
    fastp2p_session *a, *b;
    pair(w, "test.main", &a, &b);
    for (uint8_t id = 1; id <= 3; ++id) {
        EQ(channel(a, id, ST, id - 1, 0, 0, 0), 0);
        EQ(channel(b, id, ST, id - 1, 0, 0, 0), 0);
    }
    /* Both directions of two channels, and pings on a third beside them. */
    job j[8] = {{a, 2, size, 0, 0}, {b, 2, 0, 0, 0}, {b, 2, size, 0, 0}, {a, 2, 0, 0, 0},
                {a, 3, size, 0, 0}, {b, 3, 0, 0, 0}, {b, 3, size, 0, 0}, {a, 3, 0, 0, 0}};
    pthread_t t[8];
    for (int i = 0; i < 8; ++i)
        pthread_create(&t[i], NULL, i & 1 ? reader : writer, &j[i]);
    uint64_t worst = 0, sum = 0;
    for (int i = 0; i < 100; ++i) {
        char c;
        size_t n;
        uint64_t start = us();
        EQ(fastp2p_stream_write(a, 1, "p", 1, NULL, 5000), 0);
        EQ(fastp2p_stream_read(b, 1, &c, 1, &n, 10000), 0);
        EQ(fastp2p_stream_write(b, 1, "q", 1, NULL, 5000), 0);
        EQ(fastp2p_stream_read(a, 1, &c, 1, &n, 10000), 0);
        start = us() - start;
        sum += start;
        worst = start > worst ? start : worst;
    }
    for (int i = 0; i < 8; ++i)
        pthread_join(t[i], NULL);
    for (int i = 0; i < 8; ++i) {
        EQ(j[i].result, i & 1 ? FASTP2P_ECLOSED : 0);
        EQ(j[i].size, size);
    }
    printf("streams: ok, 4 x %llu MiB intact at %u us each way, %.1f%% loss: %.0f Mbit/s in total; "
           "ping beside them %.1f ms mean, %.1f worst\n", (unsigned long long)(size >> 20), delay, loss / 10.0,
           (double)size * 32 / (double)j[1].took, (double)sum / 1e5, (double)worst / 1e3);
    fastp2p_session_release(a);
    fastp2p_session_release(b);
    fastp2p_listener_release(w);
    down();
}
typedef struct { fastp2p_session *s; unsigned count, late, wrong; uint64_t bytes, delay, worst; } sink;
static void *receive(void *arg) {
    sink *k = arg;
    static uint8_t room[64][FASTP2P_DATAGRAM_MAX];
    fastp2p_datagram d[64];
    uint32_t last = 0;
    for (int i = 0; i < 64; ++i)
        d[i] = (fastp2p_datagram){room[i], FASTP2P_DATAGRAM_MAX, 0, 0};
    int n;
    while ((n = fastp2p_datagram_recv(k->s, 9, d, 64, 1000)) > 0)
        for (int i = 0; i < n; ++i) {
            uint32_t seq;
            uint64_t at;
            memcpy(&seq, room[i], 4);
            memcpy(&at, room[i] + 4, 8);
            ++k->count;
            k->late += seq < last;
            last = seq > last ? seq : last;
            for (size_t x = 12; x < d[i].size; ++x)
                if (room[i][x] != (uint8_t)(seq + x)) {
                    ++k->wrong;
                    break;
                }
            uint64_t took = d[i].received_us - at;
            k->delay += took;
            k->worst = took > k->worst ? took : k->worst;
            k->bytes += d[i].size;
        }
    return NULL;
}
static void datagrams(unsigned delay, unsigned largest, double mbps, unsigned size, unsigned ms) {
    up(delay, 0, largest, false);
    fastp2p_listener *w = serve("test.main", 0);
    fastp2p_session *a, *b;
    pair(w, "test.main", &a, &b);
    EQ(channel(a, 9, DG, 1, 0, 0, 0), 0);
    EQ(channel(b, 9, DG, 1, 0, 0, 0), 0);
    uint8_t data[FASTP2P_DATAGRAM_MAX + 1] = {0};
    EQ(send1(a, 9, data, sizeof(data)), FASTP2P_EMSGSIZE);
    EQ(send1(a, 9, data, 0), FASTP2P_EMSGSIZE);
    usleep(50000 + 20 * delay);
    sink k = {.s = b};
    pthread_t t;
    pthread_create(&t, NULL, receive, &k);
    unsigned sent = 0, refused = 0;
    uint64_t start = us();
    for (uint64_t now; (now = us() - start) < ms * 1000ull; usleep(500))
        while (sent < mbps * (double)now / 8 / size) {
            uint32_t seq = sent + 1;
            uint64_t at = us();
            memcpy(data, &seq, 4);
            memcpy(data + 4, &at, 8);
            for (size_t x = 12; x < size; ++x)
                data[x] = (uint8_t)(seq + x);
            int rc = send1(a, 9, data, size);
            CHECK(!rc || rc == FASTP2P_EAGAIN);
            refused += rc != 0;
            ++sent;
        }
    pthread_join(t, NULL);
    fastp2p_channel_stats x = stats(a, 9);
    EQ(k.wrong, 0);
    printf("datagrams: %u bytes at %.0f Mbit/s, path takes %u: %u sent, %u refused, %.2f%% lost, %u out of order, "
           "%llu split, one way %.2f ms mean %.2f worst (path %.1f)\n", size, mbps, largest, sent, refused,
           100.0 * (sent - refused - k.count) / sent, k.late, (unsigned long long)x.split,
           k.count ? (double)k.delay / k.count / 1e3 : 0, (double)k.worst / 1e3, delay / 1e3);
    CHECK(k.count > sent * 9 / 10);
    if (largest >= 1400)
        CHECK(!x.split && !k.late);
    fastp2p_session_release(a);
    fastp2p_session_release(b);
    fastp2p_listener_release(w);
    down();
}
/* A short outage must not leave the connection on small packets, and a path
 * that turns narrow must be noticed while only large datagrams are sent. */
static uint32_t efficient(fastp2p_session *s) {
    fastp2p_session_stats x = {.struct_size = sizeof(x)};
    EQ(fastp2p_session_get_stats(s, &x), 0);
    return x.datagram_efficient;
}
static void sizes(void) {
    up(2000, 0, 1500, false);
    fastp2p_listener *w = serve("test.main", 0);
    fastp2p_session *a, *b;
    pair(w, "test.main", &a, &b);
    EQ(channel(a, 1, DG, 1, 0, 0, 0), 0);
    EQ(channel(b, 1, DG, 1, 0, 0, 0), 0);
    uint8_t data[FASTP2P_DATAGRAM_MAX] = {0};
    unsigned low = 0;
    uint64_t down_at = 0, up_at = 0, start = us();
    EQ(efficient(a), 1280);
    for (uint64_t t; (t = us() - start) < 6000000; usleep(1000)) {
        path.cut = t > 500000 && t < 1000000;       /* outage */
        path.largest = t > 3000000 && t < 4500000 ? 1250 : 1500; /* narrow */
        send1(a, 1, data, sizeof(data));
        bool small = efficient(a) < 1280;
        low += t > 2000000 && t < 3000000 && small;
        if (t > 3000000 && small && !down_at)
            down_at = t;
        if (t > 4500000 && !small && !up_at)
            up_at = t;
    }
    EQ(low, 0);
    CHECK(down_at && down_at < 4000000 && up_at);
    CHECK(fastp2p_session_wait(a, FASTP2P_ON_PATH, 0) == FASTP2P_ON_PATH);
    printf("sizes: ok, full size again after a 500 ms outage; narrow path noticed in %.0f ms, wide again in %.0f ms\n",
           (double)(down_at - 3000000) / 1e3, (double)(up_at - 4500000) / 1e3);
    fastp2p_session_release(a);
    fastp2p_session_release(b);
    fastp2p_listener_release(w);
    down();
}
static void limits(void) {
    up(1000, 0, 1500, false);
    fastp2p_listener *w = serve("test.main", 0);
    fastp2p_session *a, *b;
    pair(w, "test.main", &a, &b);
    uint8_t data[1000] = {1};
    /* A full queue refuses, and reports once there is room again. */
    EQ(channel(a, 1, DG, 1, 10000, 0, 0), 0);
    EQ(channel(b, 1, DG, 1, 0, 5000, 0), 0);
    path.cut = 1; /* nothing is acknowledged, so sending stops soon */
    int rc = 0;
    for (int i = 0; i < 100000 && !rc; ++i)
        rc = send1(a, 1, data, sizeof(data));
    EQ(rc, FASTP2P_EAGAIN);
    path.cut = 0;
    CHECK(fastp2p_session_wait(a, FASTP2P_ON_WRITABLE, 5000) & FASTP2P_ON_WRITABLE);
    /* The receiver keeps the newest 5000 bytes. */
    usleep(300000);
    for (int i = 0; i < 20; ++i) {
        data[0] = (uint8_t)i;
        while (send1(a, 1, data, sizeof(data)) == FASTP2P_EAGAIN)
            usleep(1000);
    }
    usleep(200000);
    uint8_t in[10][FASTP2P_DATAGRAM_MAX];
    fastp2p_datagram d[10];
    for (int i = 0; i < 10; ++i)
        d[i] = (fastp2p_datagram){in[i], FASTP2P_DATAGRAM_MAX, 0, 0};
    EQ(fastp2p_datagram_recv(b, 1, d, 10, 1000), 5);
    EQ(in[0][0], 15);
    CHECK(stats(b, 1).recv_dropped >= 15);
    EQ(fastp2p_datagram_recv(b, 1, d, 10, 0), FASTP2P_EAGAIN);
    /* Old datagrams expire, discard empties the queue. */
    EQ(channel(a, 2, DG, 1, 0, 0, 20), 0);
    EQ(channel(a, 3, DG, 1, 0, 0, 0), 0);
    path.cut = 1;
    for (int i = 0; i < 400; ++i) {
        send1(a, 2, data, sizeof(data));
        send1(a, 3, data, sizeof(data));
    }
    usleep(300000);
    CHECK(fastp2p_datagram_discard(a, 3) > 0);
    EQ(stats(a, 3).send_queued_bytes, 0);
    path.cut = 0;
    usleep(800000);
    CHECK(stats(a, 2).expired > 0);
    /* Different kinds under one number. */
    EQ(channel(a, 4, ST, 0, 0, 0, 0), 0);
    EQ(channel(b, 4, DG, 0, 0, 0, 0), 0);
    size_t n;
    EQ(fastp2p_stream_read(a, 4, data, 1, &n, 3000), FASTP2P_EINVAL);
    EQ(fastp2p_datagram_recv(b, 4, d, 1, 3000), FASTP2P_EINVAL);
    EQ(fastp2p_stream_read(a, 77, data, 1, &n, 0), FASTP2P_EINVAL);
    /* A slow reader stops the writer, not the session. */
    EQ(channel(a, 5, ST, 2, 0, 0, 0), 0);
    EQ(channel(a, 6, ST, 0, 0, 0, 0), 0);
    EQ(channel(b, 6, ST, 0, 0, 0, 0), 0);
    uint8_t *big = calloc(1, 8 << 20);
    EQ(fastp2p_stream_write(a, 5, big, 8 << 20, &n, 500), FASTP2P_ETIMEDOUT);
    CHECK(n >= OPQ_UNI_WINDOW && n <= 2 * OPQ_UNI_WINDOW);
    EQ(fastp2p_stream_write(a, 6, "ok", 2, NULL, 1000), 0);
    EQ(fastp2p_stream_read(b, 6, data, 2, NULL, 2000), 0);
    free(big);
    fastp2p_session_release(a);
    fastp2p_session_release(b);
    fastp2p_listener_release(w);
    down();
    puts("limits: ok");
}
typedef struct { fastp2p_session *s; int rc; } waiter;
/* The reported rate must be what arrived, and say whether the path or the
 * application set it. */
static void rate(void) {
    static const struct { unsigned cap, offered; } step[] = {{0, 10}, {0, 80}, {40, 10}, {40, 100}, {0, 0}};
    up(2000, 0, 1500, false);
    fastp2p_listener *w = serve("test.main", 0);
    fastp2p_session *a, *b;
    pair(w, "test.main", &a, &b);
    EQ(channel(a, 1, DG, 1, 0, 0, 0), 0);
    EQ(channel(b, 1, DG, 1, 0, 0, 0), 0);
    uint8_t data[1280] = {0};
    for (unsigned i = 0; i < sizeof(step) / sizeof(*step); ++i) {
        path.mbps = step[i].cap;
        uint64_t start = us(), sent = 0;
        for (uint64_t t; (t = us() - start) < 3000000; usleep(500))
            for (; sent < step[i].offered * t / 8; sent += sizeof(data))
                send1(a, 1, data, sizeof(data));
        fastp2p_session_stats x = {.struct_size = sizeof(x)};
        EQ(fastp2p_session_get_stats(a, &x), 0);
        double got = (double)x.delivery_rate_bps / 1e6;
        printf("rate: path %u, offered %u, delivered %.1f Mbit/s, waiting %u%%, rtt %.1f ms\n", step[i].cap,
               step[i].offered, got, x.send_waiting_percent, x.rtt_us / 1e3);
        bool full = step[i].cap && step[i].offered > step[i].cap;
        double want = full ? step[i].cap : step[i].offered;
        CHECK(got >= want * (full ? 0.75 : 0.95) && got <= want * 1.1 + 0.1);
        CHECK(full ? x.send_waiting_percent > 50 : x.send_waiting_percent < 10);
    }
    fastp2p_session_release(a);
    fastp2p_session_release(b);
    fastp2p_listener_release(w);
    down();
}
static void *blocked_read(void *arg) {
    waiter *x = arg;
    char c;
    x->rc = fastp2p_stream_read(x->s, 1, &c, 1, NULL, FASTP2P_INFINITE);
    return NULL;
}
static _Atomic unsigned noted;
static void note(fastp2p_session *s, unsigned events, void *user) {
    (void)s;
    (void)user;
    noted |= events;
}
static void closing(void) {
    up(5000, 10, 1500, false);
    fastp2p_listener *w = serve("test.main", 0);
    fastp2p_session *a, *b;
    /* With linger everything written still arrives. */
    pair(w, "test.main", &a, &b);
    EQ(channel(a, 1, ST, 1, 4 << 20, 0, 0), 0);
    EQ(channel(b, 1, ST, 1, 0, 0, 0), 0);
    job in = {b, 1, 0, 0, 0}, out = {a, 1, 3 << 20, 0, 0};
    pthread_t t;
    pthread_create(&t, NULL, reader, &in);
    writer(&out);
    EQ(out.result, 0);
    EQ(fastp2p_session_close(a, 7, "done", 10000), 0);
    pthread_join(t, NULL);
    EQ(in.size, 3 << 20);
    CHECK(fastp2p_session_wait(b, FASTP2P_ON_CLOSED, 5000) & FASTP2P_ON_CLOSED);
    EQ(info(b).close_code, 7);
    fastp2p_session_release(a);
    fastp2p_session_release(b);
    /* Both ends close at once, many times: identifiers and streams recycle. */
    for (int i = 0; i < 400; ++i) {
        pair(w, "test.main", &a, &b);
        EQ(channel(a, 1, ST, 1, 0, 0, 0), 0);
        EQ(channel(b, 1, ST, 1, 0, 0, 0), 0);
        fastp2p_stream_write(a, 1, "abc", 3, NULL, 0);
        fastp2p_stream_write(b, 1, "abc", 3, NULL, 0);
        if (i & 1)
            fastp2p_session_close(a, 1, "a", 0);
        if (i & 2)
            fastp2p_session_close(b, 2, "b", 0);
        fastp2p_session_release(a);
        fastp2p_session_release(b);
    }
    /* Losing the connection, and stopping an engine, wake every waiter. */
    pair(w, "test.main", &a, &b);
    EQ(channel(a, 1, ST, 1, 0, 0, 0), 0);
    EQ(fastp2p_session_set_notify(a, note, NULL), 0);
    waiter x = {a, 0};
    pthread_create(&t, NULL, blocked_read, &x);
    usleep(50000);
    A.e.lost = 1;
    pthread_join(t, NULL);
    EQ(x.rc, FASTP2P_ECLOSED);
    EQ(info(a).close_code, FASTP2P_EUNREACH);
    usleep(20000);
    CHECK(noted & FASTP2P_ON_CLOSED);
    EQ(fastp2p_session_set_notify(a, NULL, NULL), 0);
    EQ(channel(b, 1, ST, 1, 0, 0, 0), 0);
    x.s = b;
    pthread_create(&t, NULL, blocked_read, &x);
    usleep(50000);
    down();
    pthread_join(t, NULL);
    EQ(x.rc, FASTP2P_ECLOSED);
    /* Handles stay valid after both engines are gone. */
    EQ(info(a).state, FASTP2P_SESSION_CLOSED);
    fastp2p_session *none = NULL;
    EQ(fastp2p_listener_next(w, 0, &none), FASTP2P_ECLOSED);
    fastp2p_session_release(a);
    fastp2p_session_release(b);
    fastp2p_listener_release(w);
    puts("closing: ok");
}
static void *churn(void *arg) {
    unsigned seed = (unsigned)(uintptr_t)arg;
    for (int i = 0; i < 60; ++i) {
        fastp2p_session *s = dial("test.main", "churn");
        int rc = fastp2p_session_wait(s, FASTP2P_ON_OPEN, 10000);
        if (rc > 0 && rc & FASTP2P_ON_OPEN) {
            uint8_t data[1280] = {0}, in[1280];
            channel(s, 1, ST, 0, 0, 0, 0);
            channel(s, 2, DG, 1, 0, 0, 0);
            for (int k = 0; k < 20; ++k) {
                fastp2p_stream_write(s, 1, data, sizeof(data), NULL, 100);
                send1(s, 2, data, 1 + (seed = seed * 69069 + 1) % 1280);
            }
            fastp2p_stream_read(s, 1, in, sizeof(in), NULL, 200);
        }
        if (i % 3)
            fastp2p_session_close(s, i, "enough", i % 2 ? 100 : 0);
        fastp2p_session_release(s);
    }
    return NULL;
}
static _Atomic int serving;
static void *answer(void *arg) {
    fastp2p_session *s;
    while (serving) {
        if (fastp2p_listener_next(arg, 100, &s))
            continue;
        uint8_t in[1280];
        fastp2p_datagram d = {in, sizeof(in), 0, 0};
        channel(s, 1, ST, 0, 0, 0, 0);
        channel(s, 2, DG, 1, 0, 0, 0);
        fastp2p_session_accept(s);
        for (int k = 0; k < 10; ++k) {
            fastp2p_datagram_recv(s, 2, &d, 1, 10);
            if (fastp2p_stream_read(s, 1, in, sizeof(in), NULL, 10) == 0)
                fastp2p_stream_write(s, 1, in, 100, NULL, 0);
        }
        fastp2p_session_release(s);
    }
    return NULL;
}
static void parallel(void) {
    up(500, 5, 1500, false);
    fastp2p_listener *w = serve("test.main", 32);
    pthread_t t[6], r[6];
    serving = 1;
    for (int i = 0; i < 6; ++i) {
        pthread_create(&r[i], NULL, answer, w);
        pthread_create(&t[i], NULL, churn, (void *)(uintptr_t)(i + 1));
    }
    for (int i = 0; i < 6; ++i)
        pthread_join(t[i], NULL);
    serving = 0;
    for (int i = 0; i < 6; ++i)
        pthread_join(r[i], NULL);
    fastp2p_session *a, *b;
    pair(w, "test.main", &a, &b);
    fastp2p_session_release(a);
    fastp2p_session_release(b);
    fastp2p_listener_release(w);
    down();
    puts("parallel: ok, 360 sessions from 6 threads");
}
/* ---- device keys ---- */
#define SEED_A "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
#define SEED_B "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
#define SEED_M "mmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmm"
static fastp2p_session *call(const uint8_t *expected, unsigned flags, unsigned timeout) {
    fastp2p_connect_options o = {.struct_size = sizeof(o), .peer_node = "node-bbbb", .service = "test.main",
                                 .expected_key = expected, .flags = flags, .timeout_ms = timeout,
                                 .hello = "secret", .hello_size = 6};
    fastp2p_session *s = NULL;
    EQ(fastp2p_session_connect(&A, &o, &s), 0);
    return s;
}
static fastp2p_listener *serve_keyed(void) {
    fastp2p_listen_options o = {.struct_size = sizeof(o), .service = "test.main", .flags = FASTP2P_LISTEN_REQUIRE_KEY};
    fastp2p_listener *w = NULL;
    EQ(fastp2p_listen(&B, &o, &w), 0);
    return w;
}
/* The attempt must fail with this code, and the host must hear nothing. */
static void refused(fastp2p_listener *w, fastp2p_session *a, int code, const char *what) {
    CHECK(fastp2p_session_wait(a, FASTP2P_ON_CLOSED, 8000) & FASTP2P_ON_CLOSED);
    fastp2p_session *b = NULL;
    if (w)
        EQ(fastp2p_listener_next(w, 200, &b), FASTP2P_ETIMEDOUT);
    fastp2p_session_info i = info(a);
    if (i.close_code != code || i.key_status || i.pairing_code[0]) {
        fprintf(stderr, "FAILED %s: code %d (%s), key status %d\n", what, i.close_code, i.close_reason, i.key_status);
        exit(1);
    }
    printf("keys: %s: refused, %s\n", what, i.close_reason);
    fastp2p_session_release(a);
}
/* Every field of the exchange must be covered by both signatures. */
static void key_fields(void) {
    uint8_t v[5][32], pub[2][32], base[32], done[32], sig[2][64], d[32];
    char other[] = "node-cccc";
    for (int i = 0; i < 5; ++i)
        memset(v[i], i + 1, 32);
    EVP_PKEY *key = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, (const uint8_t *)SEED_A, 32);
    EQ(fastp2p_identity_public((const uint8_t *)SEED_A, pub[0]), 0);
    EQ(fastp2p_identity_public((const uint8_t *)SEED_B, pub[1]), 0);
    fp_key_offer o = {v[0], 7, "node-aaaa", "node-bbbb", "test.main", v[1], v[2], v[3]};
    fp_key_offered(&o, base);
    fp_key_answered(base, pub[0], v[4], done);
    CHECK(fp_key_sign(key, false, base, sig[0]) && fp_key_sign(key, true, done, sig[1]));
    CHECK(fp_key_verify(pub[0], false, base, sig[0]) && fp_key_verify(pub[0], true, done, sig[1]));
    CHECK(!fp_key_verify(pub[0], true, base, sig[0]) && !fp_key_verify(pub[0], false, done, sig[1])); /* role */
    CHECK(!fp_key_verify(pub[1], false, base, sig[0])); /* key */
    for (int i = 0; i < 8; ++i) {
        fp_key_offer x = o;
        switch (i) {
        case 0: x.binding = v[4]; break;
        case 1: x.session = 8; break;
        case 2: x.caller = other; break;
        case 3: x.answerer = other; break;
        case 4: x.service = "test.mail"; break;
        case 5: x.commit = v[4]; break;
        case 6: x.key = v[4]; break;
        case 7: x.nonce = v[4]; break;
        }
        fp_key_offered(&x, d);
        CHECK(!fp_key_verify(pub[0], false, d, sig[0]));
        fp_key_answered(d, pub[0], v[4], d);
        CHECK(!fp_key_verify(pub[0], true, d, sig[1]));
    }
    /* Moving a byte between neighbours must change the digest. */
    fp_key_offer x = o;
    x.caller = "node-aaaan";
    x.answerer = "ode-bbbb";
    fp_key_offered(&x, d);
    CHECK(memcmp(d, base, 32));
    fp_key_answered(base, pub[0], v[3], d);
    CHECK(!fp_key_verify(pub[0], true, d, sig[1]));
    sig[0][3] ^= 1;
    CHECK(!fp_key_verify(pub[0], false, base, sig[0]));
    EVP_PKEY_free(key);
}
static void keys(void) {
    uint8_t pub_a[32], pub_b[32], pub_m[32], seed[2][32];
    EQ(fastp2p_identity_generate(seed[0]), 0);
    EQ(fastp2p_identity_generate(seed[1]), 0);
    CHECK(memcmp(seed[0], seed[1], 32));
    EQ(fastp2p_identity_public((const uint8_t *)SEED_A, pub_a), 0);
    EQ(fastp2p_identity_public((const uint8_t *)SEED_B, pub_b), 0);
    EQ(fastp2p_identity_public((const uint8_t *)SEED_M, pub_m), 0);
    key_fields();

    seed_a = SEED_A;
    seed_b = SEED_B;
    up(1000, 0, 1500, false);
    fastp2p_listener *w = serve_keyed();
    char last[8] = "";
    for (int pinned = 0; pinned < 2; ++pinned) {
        uint64_t start = us();
        fastp2p_session *a = call(pinned ? pub_b : NULL, 0, 0), *b;
        EQ(fastp2p_listener_next(w, 5000, &b), 0);
        CHECK(fastp2p_session_wait(a, FASTP2P_ON_PENDING, 5000) & FASTP2P_ON_PENDING);
        uint64_t took = us() - start;
        fastp2p_session_info x = info(a), y = info(b);
        EQ(x.key_status, pinned ? FASTP2P_KEY_PINNED : FASTP2P_KEY_PROVEN);
        EQ(y.key_status, FASTP2P_KEY_PROVEN);
        CHECK(!memcmp(x.peer_key, pub_b, 32) && !memcmp(y.peer_key, pub_a, 32));
        CHECK(strlen(x.pairing_code) == 6 && !strcmp(x.pairing_code, y.pairing_code));
        CHECK(strcmp(x.pairing_code, last)); /* fresh for every session */
        strcpy(last, x.pairing_code);
        char hello[8];
        size_t size = sizeof(hello);
        EQ(fastp2p_session_hello(b, hello, &size), 0);
        CHECK(size == 6 && !memcmp(hello, "secret", 6));
        EQ(fastp2p_session_accept(b), 0);
        CHECK(fastp2p_session_wait(a, FASTP2P_ON_OPEN, 5000) & FASTP2P_ON_OPEN);
        printf("keys: %s: proven both ways, same code, %.1f ms at 2 ms round trip\n", pinned ? "pinned" : "first time",
               (double)took / 1e3);
        fastp2p_session_release(a);
        fastp2p_session_release(b);
    }
    refused(w, call(pub_m, 0, 0), FASTP2P_EKEY, "another key expected");
    fastp2p_session *many[12], *got[12];
    for (int i = 0; i < 12; ++i)
        many[i] = call(pub_b, 0, 0);
    for (int i = 0; i < 8; ++i) /* the backlog holds eight */
        EQ(fastp2p_listener_next(w, 5000, &got[i]), 0);
    for (int i = 0; i < 12; ++i)
        fastp2p_session_release(many[i]);
    for (int i = 0; i < 8; ++i)
        fastp2p_session_release(got[i]);
    fastp2p_listener_release(w);
    down();

    seed_b = NULL;
    up(1000, 0, 1500, false);
    fastp2p_listen_options lo = {.struct_size = sizeof(lo), .service = "test.main", .flags = FASTP2P_LISTEN_REQUIRE_KEY};
    EQ(fastp2p_listen(&B, &lo, &w), FASTP2P_ESTATE);
    w = serve("test.main", 0);
    refused(w, call(NULL, FASTP2P_CONNECT_REQUIRE_KEY, 0), FASTP2P_EUNSUPPORTED, "host without a key");
    refused(w, call(pub_b, 0, 0), FASTP2P_EUNSUPPORTED, "pinned host without a key");
    fastp2p_session *a, *b;
    pair(w, "test.main", &a, &b);
    CHECK(!info(a).key_status && !info(b).key_status && !info(a).pairing_code[0]);
    fastp2p_session_release(a);
    fastp2p_session_release(b);
    fastp2p_listener_release(w);
    down();

    seed_a = NULL;
    seed_b = SEED_B;
    up(1000, 0, 1500, false);
    w = serve_keyed();
    refused(w, call(NULL, 0, 0), FASTP2P_EDENIED, "caller without a key");
    fastp2p_listener_release(w);
    down();
    seed_b = NULL;
}

/* ---- someone in the middle ----
 * Two complete TLS connections, one to each end, as a dishonest gateway could
 * arrange. Control messages pass through and can be changed on the way. */
enum { HONEST, CHANGE_KEY, REPLAY, NO_KEY, SKIP_KEY, CHANGE_COMMIT,
       ROGUE_HONEST, ROGUE_SIGNER, ROGUE_NONCE, ROGUE_REPLAY, ROGUE_SKIP, ROGUE_SERVICE };
typedef struct {
    int from;
    int64_t sid;
    bool open, fin, fin_sent;
    uint8_t out[8192], in[8192];
    size_t have, sent, pending, headed;
} pipe_stream;
static struct {
    int fd[2], mode;
    opq *q[2]; /* 0 faces A, 1 faces B */
    bool attached[2];
    pipe_stream s[16];
    int used;
    uint8_t offer[128]; /* seen in an earlier run */
    bool recorded, saw_hello, saw_caller;
    uint8_t caller[32], commit[32], nonce[32], answer[128];
    _Atomic int stop, closed;
    pthread_t thread;
} mid;
static int side[2] = {0, 1};
static void mid_put(pipe_stream *p, uint8_t type, const uint8_t *body, size_t size) {
    CHECK(p->have + 3 + size <= sizeof(p->out));
    uint8_t *o = p->out + p->have;
    o[0] = type;
    o[1] = (uint8_t)(size >> 8);
    o[2] = (uint8_t)size;
    if (size)
        memcpy(o + 3, body, size);
    p->have += 3 + size;
}
static void rogue_message(uint8_t type, const uint8_t *body, size_t size) {
    if (type == 5 && size >= 4)
        mid.closed = (int)((uint32_t)body[0] << 24 | (uint32_t)body[1] << 16 | (uint32_t)body[2] << 8 | body[3]);
    if (type != 7)
        return;
    EQ(size, 128);
    uint8_t binding[32], offered[32], done[32], answer[128];
    CHECK(!opq_export(mid.q[1], "EXPORTER-FastPeer-session", binding, 32));
    fp_key_offered(&(fp_key_offer){binding, 1, "node-aaaa", "node-bbbb", "test.main", mid.commit, body, body + 32}, offered);
    CHECK(fp_key_verify(body, false, offered, body + 64));
    EVP_PKEY *key = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL,
        (const uint8_t *)(mid.mode == ROGUE_SIGNER ? SEED_M : SEED_A), 32);
    memcpy(answer, mid.caller, 32);
    memcpy(answer + 32, mid.nonce, 32);
    answer[32] ^= mid.mode == ROGUE_NONCE; /* chosen after seeing the host's */
    fp_key_answered(offered, answer, answer + 32, done);
    CHECK(fp_key_sign(key, true, done, answer + 64));
    EVP_PKEY_free(key);
    if (mid.mode == ROGUE_HONEST)
        memcpy(mid.answer, answer, 128);
    if (mid.mode == ROGUE_REPLAY)
        memcpy(answer, mid.answer, 128);
    if (mid.mode != ROGUE_SKIP)
        mid_put(&mid.s[0], 8, answer, 128);
    mid_put(&mid.s[0], 1, (const uint8_t *)(mid.mode == ROGUE_SERVICE ? "\0\11test.else" : "\0\11test.main"), 11);
}
static void mid_message(pipe_stream *p, uint8_t type, uint8_t *body, size_t size) {
    if (mid.mode >= ROGUE_HONEST) {
        rogue_message(type, body, size);
        return;
    }
    for (size_t i = 0; i + 6 <= size; ++i)
        mid.saw_hello |= !memcmp(body + i, "secret", 6);
    for (size_t i = 0; i + 32 <= size; ++i)
        mid.saw_caller |= !memcmp(body + i, mid.caller, 32);
    if (type == 7 && size == 128) { /* the host's key, nonce and signature */
        if (mid.mode == REPLAY) {
            CHECK(mid.recorded);
            memcpy(body, mid.offer, 128);
        } else if (mid.mode == CHANGE_KEY) {
            EQ(fastp2p_identity_public((const uint8_t *)SEED_M, body), 0);
        } else if (mid.mode == NO_KEY) {
            size = 0;
        } else if (mid.mode == SKIP_KEY) {
            mid_put(p, 2, NULL, 0); /* pending */
            mid_put(p, 3, NULL, 0); /* accepted */
            return;
        } else {
            memcpy(mid.offer, body, 128);
            mid.recorded = true;
        }
    }
    if (type == 6 && mid.mode == CHANGE_COMMIT)
        body[size - 1] ^= 1;
    mid_put(p, type, body, size);
}
static int mid_opened(void *user, int64_t sid, void **out) {
    (void)sid;
    CHECK(mid.used < 16);
    pipe_stream *p = &mid.s[mid.used++];
    memset(p, 0, sizeof(*p));
    p->from = *(int *)user;
    *out = p;
    return 0;
}
static int mid_data(void *user, void *ctx, const uint8_t *data, size_t size, int fin) {
    (void)user;
    pipe_stream *p = ctx;
    CHECK(p->pending + size <= sizeof(p->in));
    memcpy(p->in + p->pending, data, size);
    p->pending += size;
    size_t at = 0;
    if (!p->headed && p->pending >= 8) {
        memcpy(p->out, p->in, 8);
        p->have = at = p->headed = 8;
    }
    while (p->headed && p->pending - at >= 3) {
        size_t n = (size_t)p->in[at + 1] << 8 | p->in[at + 2];
        if (p->pending - at < 3 + n)
            break;
        mid_message(p, p->in[at], p->in + at + 3, n);
        at += 3 + n;
    }
    memmove(p->in, p->in + at, p->pending -= at);
    p->fin |= fin != 0;
    return 0;
}
static void mid_acked(void *user, void *ctx, uint64_t n) { (void)user; (void)ctx; (void)n; }
static void mid_none(void *user, void *ctx) { (void)user; (void)ctx; }
static void mid_datagram(void *user, const uint8_t *p, size_t n) { (void)user; (void)p; (void)n; }
static int mid_pick(void *user, opq_item *item, size_t max) {
    (void)max;
    for (int i = 0; i < mid.used; ++i) {
        pipe_stream *p = &mid.s[i];
        if (p->from == *(int *)user || !p->open || (p->sent == p->have && (!p->fin || p->fin_sent)))
            continue;
        item->sid = p->sid;
        item->count = 1;
        item->vec[0].data = p->out + p->sent;
        item->vec[0].size = p->have - p->sent;
        item->fin = p->fin;
        item->context = p;
        return 1;
    }
    return 0;
}
static void mid_sent(void *user, const opq_item *item, op_ssize taken, int blocked) {
    (void)user;
    (void)blocked;
    pipe_stream *p = item->context;
    if (taken >= 0) {
        p->sent += (size_t)taken;
        p->fin_sent = item->fin && p->sent == p->have;
    }
}
static const opq_session_ops mid_ops = {mid_opened, mid_data, mid_acked, mid_none, mid_none,
                                        mid_datagram, mid_pick, mid_sent};
static void *mid_run(void *arg) {
    (void)arg;
    while (!mid.stop) {
        struct pollfd p[2] = {{mid.fd[0], POLLIN, 0}, {mid.fd[1], POLLIN, 0}};
        poll(p, 2, 1);
        for (int k = 0; k < 2; ++k) {
            if (!mid.q[k] || opq_step(mid.q[k]))
                continue;
            if (opq_ready(mid.q[k]) && !mid.attached[k])
                mid.attached[k] = !opq_session_attach(mid.q[k], &mid_ops, &side[k]);
        }
        for (int i = 0; i < mid.used; ++i) {
            pipe_stream *s = &mid.s[i];
            if (!s->open && s->have)
                s->open = !opq_open_stream(mid.q[!s->from], s, &s->sid);
        }
    }
    return NULL;
}
static void between(int mode, const uint8_t *expected, unsigned flags, int code, const char *what) {
    struct sockaddr_in at[2], a, b;
    memset(&A, 0, sizeof(A));
    memset(&B, 0, sizeof(B));
    mid.mode = mode;
    mid.used = 0;
    mid.stop = 0;
    mid.saw_hello = mid.saw_caller = false;
    EQ(fastp2p_identity_public((const uint8_t *)SEED_A, mid.caller), 0);
    A.e.fd = udp(&a);
    B.e.fd = udp(&b);
    for (int k = 0; k < 2; ++k) {
        mid.fd[k] = udp(&at[k]);
        mid.attached[k] = false;
        mid.q[k] = opq_new(mid.fd[k], (struct sockaddr *)(k ? &b : &a), sizeof(a), !k, NULL);
        CHECK(mid.q[k]);
    }
    pthread_create(&mid.thread, NULL, mid_run, NULL);
    ends_up(&at[0], &at[1]);
    CHECK(memcmp(A.e.exported, B.e.exported, 32)); /* really two connections */
    fastp2p_listener *w = serve("test.main", 0);
    refused(w, call(expected, flags, mode == SKIP_KEY ? 1000 : 0), code, what);
    fastp2p_listener_release(w);
    stop_end(&A.e);
    stop_end(&B.e);
    mid.stop = 1;
    pthread_join(mid.thread, NULL);
    /* Nor does the one in the middle learn the greeting, or who is calling. */
    if (flags || expected || mode != NO_KEY)
        CHECK(!mid.saw_hello);
    CHECK(!mid.saw_caller);
    for (int k = 0; k < 2; ++k) {
        opq_free(mid.q[k]);
        close(mid.fd[k]);
    }
}
/* A caller written by hand, which breaks the rules a real one keeps. */
static void rogue(int mode, const char *what) {
    struct sockaddr_in at, b;
    memset(&B, 0, sizeof(B));
    mid.mode = mode;
    mid.used = 1;
    mid.stop = 0;
    mid.closed = 0;
    B.e.fd = udp(&b);
    mid.fd[1] = udp(&at);
    mid.fd[0] = -1;
    mid.q[0] = NULL;
    mid.attached[1] = false;
    CHECK(mid.q[1] = opq_new(mid.fd[1], (struct sockaddr *)&b, sizeof(b), 0, NULL));
    pipe_stream *p = &mid.s[0]; /* from 0, so it goes to B */
    memset(p, 0, sizeof(*p));
    memcpy(p->out, "FS\1\1\0\0\0", 8);
    p->have = 8;
    uint8_t call[43] = "\1\11test.main";
    EQ(fastp2p_identity_public((const uint8_t *)SEED_A, mid.caller), 0);
    memset(mid.nonce, 'n', 32);
    fp_key_commit(mid.caller, mid.nonce, mid.commit);
    memcpy(call + 11, mid.commit, 32);
    mid_put(p, 6, call, sizeof(call));
    pthread_create(&mid.thread, NULL, mid_run, NULL);
    end_up(&B.e, 1, &at);
    fastp2p_listener *w = serve_keyed(), *other = serve("test.else", 0);
    fastp2p_session *s = NULL;
    if (mode == ROGUE_HONEST) {
        EQ(fastp2p_listener_next(w, 5000, &s), 0);
        EQ(info(s).key_status, FASTP2P_KEY_PROVEN);
        CHECK(!memcmp(info(s).peer_key, mid.caller, 32));
        fastp2p_session_release(s);
        printf("keys: %s: proven\n", what);
    } else {
        for (int i = 0; i < 500 && !mid.closed; ++i)
            usleep(10000);
        EQ(mid.closed, FASTP2P_EKEY);
        EQ(fastp2p_listener_next(w, 50, &s), FASTP2P_ETIMEDOUT);
        EQ(fastp2p_listener_next(other, 50, &s), FASTP2P_ETIMEDOUT);
        printf("keys: %s: refused by the host\n", what);
    }
    fastp2p_listener_release(w);
    fastp2p_listener_release(other);
    stop_end(&B.e);
    mid.stop = 1;
    pthread_join(mid.thread, NULL);
    opq_free(mid.q[1]);
    close(mid.fd[1]);
}
static void middle(void) {
    uint8_t pub_b[32];
    EQ(fastp2p_identity_public((const uint8_t *)SEED_B, pub_b), 0);
    seed_a = SEED_A;
    seed_b = SEED_B;
    between(HONEST, pub_b, 0, FASTP2P_EKEY, "certificate replaced, messages relayed");
    between(HONEST, NULL, 0, FASTP2P_EKEY, "the same on first contact");
    between(CHANGE_KEY, NULL, 0, FASTP2P_EKEY, "public key replaced");
    between(REPLAY, pub_b, 0, FASTP2P_EKEY, "old proof replayed");
    between(CHANGE_COMMIT, pub_b, 0, FASTP2P_EKEY, "commitment changed");
    between(NO_KEY, pub_b, 0, FASTP2P_EUNSUPPORTED, "key said to be missing");
    between(NO_KEY, NULL, FASTP2P_CONNECT_REQUIRE_KEY, FASTP2P_EUNSUPPORTED, "the same on first contact");
    between(NO_KEY, NULL, 0, FASTP2P_EKEY, "the same without REQUIRE_KEY, host notices");
    between(SKIP_KEY, pub_b, 0, FASTP2P_EUNREACH, "acceptance without a proof ignored");
    rogue(ROGUE_HONEST, "handwritten caller, by the rules");
    rogue(ROGUE_SIGNER, "caller claims a key it does not hold");
    rogue(ROGUE_NONCE, "caller changes its nonce after the commitment");
    rogue(ROGUE_REPLAY, "caller replays an old proof");
    rogue(ROGUE_SKIP, "caller stops proving halfway");
    rogue(ROGUE_SERVICE, "caller proves for one service, asks for another");
    seed_a = seed_b = NULL;
}

int main(int argc, char **argv) {
    const char *only = argc > 1 ? argv[1] : "";
    setvbuf(stdout, NULL, _IONBF, 0);
#define CASE(name, call) if (!*only || !strcmp(only, name)) call
    CASE("handshake", handshake());
    CASE("streams", streams(1000, 0, 32 << 20));
    CASE("lossy", streams(5000, 10, 2 << 20));
    CASE("datagrams", datagrams(1000, 1500, 200, 1280, 3000));
    CASE("tiny", datagrams(1000, 1500, 5, 52, 2000));
    CASE("narrow", datagrams(1000, 1250, 50, 1280, 3000));
    CASE("sizes", sizes());
    CASE("rate", rate());
    CASE("limits", limits());
    CASE("closing", closing());
    CASE("parallel", parallel());
    CASE("keys", keys());
    CASE("middle", middle());
    return 0;
}
