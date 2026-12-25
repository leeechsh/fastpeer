/* Sessions over two real QUIC endpoints and a simulated path between them.
 * Each end has its own engine thread, as an embedding application would. */
#include "session.h"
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
                    CHECK(e->link = fp_link_new(e->hub, e->q, e->peer, e->server));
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
    B.e.server = 1;
    A.e.peer = "node-bbbb";
    B.e.peer = "node-aaaa";
    pthread_create(&path.thread, NULL, path_run, NULL);
    end *both[2] = {&A.e, &B.e};
    B.e.q = opq_new(B.e.fd, (struct sockaddr *)&path.at[1], sizeof(a), 1, NULL);
    A.e.q = opq_new(A.e.fd, (struct sockaddr *)&path.at[0], sizeof(a), 0, NULL);
    CHECK(A.e.q && B.e.q);
    for (int i = 0; i < 2; ++i) {
        CHECK(!pipe(both[i]->wake));
        fcntl(both[i]->wake[0], F_SETFL, O_NONBLOCK);
        fcntl(both[i]->wake[1], F_SETFL, O_NONBLOCK);
        CHECK(both[i]->hub = fp_hub_new(end_wake, both[i]));
        fp_hub_online(both[i]->hub, true);
    }
    for (int i = 0; i < 2; ++i)
        pthread_create(&both[i]->thread, NULL, end_run, both[i]);
    uint64_t until = us() + 5000000;
    while (!(A.e.ready && B.e.ready) && us() < until)
        usleep(1000);
    CHECK(A.e.ready && B.e.ready);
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
    EQ(fastp2p_session_connect(&A, &o, &a), FASTP2P_EUNSUPPORTED);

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
    return 0;
}
