/* Foreground CLI packet endpoint. Active opens and explicitly allowed mesh TCP.
 * Neither a path change nor a tunnel index owns a local connection. */
#include "app_access.h"
#include "app_packet.h"
#include "secure.h"
#include "socks.h"
#include <curl/curl.h>
#include <stdlib.h>
#include <string.h>

#define SECOND UINT64_C(1000000000)
#define RETRY (SECOND / 2)
#define WINDOW 32768u
/* Only allocate for a stream with a hole. Index by sequence number modulo
 * WINDOW so gaps spanning UINT32_MAX need no special case. The right edge
 * stays fixed when contiguous bytes move from this cache into down. */
_Static_assert((WINDOW & (WINDOW - 1)) == 0, "receive ring size");
typedef struct {
    uint8_t bytes[WINDOW], present[WINDOW / 8];
    unsigned count;
    uint32_t fin_seq;
    bool fin;
} reorder;

enum phase { UNUSED, GREETING, OPENING, STREAM, DRAIN, ASSOC, DATAGRAM,
             SYN_RECEIVED, LOCAL_CONNECT, SEND_RESET, UDP_SERVICE };
typedef struct {
    enum phase phase;
    op_socket fd, udp_fd, forward_fd;
    op_addr origin;
    op_socks socks;
    fp_access_target target;
    uint16_t local_port, port;
    uint64_t deadline, retry, rto;
    uint64_t sample_at, srtt, variance;
    uint32_t sample_end;
    unsigned dupacks;
    bool resend;
    op_buffer up, down;
    reorder *pending;
    uint32_t base, next_rx;
    /* flight is the ACK high-water mark relative to base. During recovery
     * cursor can move back without invalidating a delayed cumulative ACK. */
    unsigned flight, cursor, mss, cwnd, window, advertised;
    bool inbound, syn_sent, ack, eof, fin_sent, fin_acked, peer_fin, shutdown_sent;
} flow;

enum { ECHO_SLOTS = 8 };
typedef struct {
    fp_access_target target;
    size_t length;
    uint8_t data[FP_SDWAN_MTU];
} echo_reply;

struct fp_access {
    echo_reply replies[ECHO_SLOTS];
    unsigned head, queued;
    uint64_t echo_reset;
    unsigned echo_budget;
    fastp2p_client *client;
    fp_access_config config;
    op_socket sockets[FP_ACCESS_LISTENERS];
    flow flows[FP_ACCESS_FLOWS];
    unsigned cursor;
    uint16_t port;
};

static int port_number(const char *p, uint16_t *port) {
    unsigned v = 0;
    if (!p || !*p)
        return -1;
    for (; *p; ++p) {
        if (*p < '0' || *p > '9' || (v = v * 10 + (unsigned)(*p - '0')) > 65535)
            return -1;
    }
    *port = (uint16_t)v;
    return v ? 0 : -1;
}

static bool inbound_port(const fp_access_config *cfg, bool udp, uint16_t port) {
    for (unsigned i = 0; i < cfg->inbound_count; ++i)
        if (cfg->inbound[i].udp == udp && cfg->inbound[i].port == port)
            return true;
    return false;
}

int fp_access_allow(fp_access_config *cfg, bool udp, const char *spec) {
    const char *sep = spec ? strchr(spec, ':') : NULL;
    uint16_t port;
    if (!cfg || !sep || sep - spec < 8 || sep - spec > 31 ||
        cfg->inbound_count >= FP_ACCESS_LISTENERS || port_number(sep + 1, &port))
        return -1;
    size_t n = (size_t)(sep - spec);
    if (strspn(spec, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-") != n)
        return -1;
    for (unsigned i = 0; i < cfg->count; ++i)
        if ((cfg->rules[i].kind == FP_ACCESS_UDP) == udp && cfg->rules[i].port == port)
            return -1;
    for (unsigned i = 0; i < cfg->inbound_count; ++i)
        if (cfg->inbound[i].udp == udp && cfg->inbound[i].port == port && strlen(cfg->inbound[i].peer) == n &&
            !memcmp(cfg->inbound[i].peer, spec, n))
            return -1;
    unsigned i = cfg->inbound_count++;
    memcpy(cfg->inbound[i].peer, spec, n);
    cfg->inbound[i].peer[n] = 0;
    cfg->inbound[i].port = port;
    cfg->inbound[i].udp = udp;
    return 0;
}

int fp_access_add(fp_access_config *cfg, fp_access_kind kind, const char *spec) {
    char text[64];
    if (!spec || strlen(spec) >= sizeof(text) || cfg->count >= FP_ACCESS_LISTENERS)
        return -1;
    strcpy(text, spec);
    fp_access_rule r = {.kind = kind};
    if (kind != FP_ACCESS_SOCKS) {
        char *host = strchr(text, ':');
        if (!host)
            return -1;
        *host++ = 0;
        char *port = strchr(host, ':');
        if (!port)
            return -1;
        *port++ = 0;
        if (!*host || strlen(host) >= sizeof(r.host) || port_number(port, &r.target))
            return -1;
        strcpy(r.host, host);
    }
    if (port_number(text, &r.port) || r.port < 1024 ||
        inbound_port(cfg, kind == FP_ACCESS_UDP, r.port))
        return -1;
    for (unsigned i = 0; i < cfg->count; ++i)
        if (cfg->rules[i].port == r.port && (cfg->rules[i].kind == FP_ACCESS_UDP) == (kind == FP_ACCESS_UDP))
            return -1;
    cfg->rules[cfg->count++] = r;
    return 0;
}

static void release(fp_access *a, flow *f) {
    if (!f->phase)
        return;
    if (f->phase == ASSOC) {
        for (unsigned i = 0; i < FP_ACCESS_FLOWS; ++i)
            if (a->flows[i].phase == DATAGRAM && a->flows[i].udp_fd == f->udp_fd)
                release(a, &a->flows[i]);
        op_close(f->udp_fd);
    }
    if (f->fd >= 0)
        op_close(f->fd);
    free(f->pending);
    op_buffer_clear(&f->up);
    op_buffer_clear(&f->down);
    *f = (flow){0};
}

static flow *allocate_flow(fp_access *a, enum phase phase, op_socket fd, uint64_t now) {
    for (unsigned i = 0; i < FP_ACCESS_FLOWS; ++i) {
        flow *f = &a->flows[i];
        if (f->phase)
            continue;
        *f = (flow){.phase = phase, .fd = fd, .udp_fd = -1, .forward_fd = -1, .deadline = now + 15 * SECOND,
                    .rto = RETRY, .mss = FP_APP_MSS, .cwnd = 4 * FP_APP_MSS};
        if (phase == SYN_RECEIVED || phase == UDP_SERVICE)
            return f;
        for (;;) {
            uint16_t port = 49152u + (++a->port & 16383u);
            if (inbound_port(&a->config, phase == DATAGRAM, port))
                continue;
            unsigned j = 0;
            for (; j < FP_ACCESS_FLOWS; ++j)
                if (a->flows[j].local_port == port)
                    break;
            if (j == FP_ACCESS_FLOWS) {
                f->local_port = port;
                return f;
            }
        }
    }
    return NULL;
}

/* An explicit local allow list replaces managed grants. Never expose our
 * own SOCKS and forward listeners via a wildcard grant. */
static bool permitted(fp_access *a, uint32_t src, uint32_t dst, bool udp, uint16_t port,
                      fp_access_target *target) {
    bool granted;
    if (fp_access_source(a->client, src, dst, target, udp, port, &granted))
        return false;
    if (!port) /* Mesh ICMP Echo has no service socket. */
        return true;
    const fp_access_config *cfg = &a->config;
    for (unsigned i = 0; i < cfg->count; ++i)
        if (cfg->rules[i].port == port && (cfg->rules[i].kind == FP_ACCESS_UDP) == udp)
            return false;
    if (!cfg->inbound_count)
        return granted;
    for (unsigned i = 0; i < cfg->inbound_count; ++i)
        if (cfg->inbound[i].udp == udp && cfg->inbound[i].port == port &&
            !strcmp(cfg->inbound[i].peer, target->peer))
            return true;
    return false;
}

static bool current(fp_access *a, flow *f) {
    fp_access_target t;
    if (f->inbound)
        return permitted(a, f->target.remote, f->target.local, f->phase == UDP_SERVICE,
                         f->local_port, &t) && !strcmp(t.peer, f->target.peer);
    return !fp_access_lookup(a->client, f->target.peer, &t) &&
           t.local == f->target.local && t.remote == f->target.remote &&
           !strcmp(t.peer, f->target.peer);
}

static int reply(flow *f, unsigned status, const op_addr *addr) {
    uint8_t buf[OP_SOCKS_MAX_REPLY];
    size_t n = op_socks_reply(buf, status, addr);
    return op_buffer_add(&f->down, buf, n, WINDOW);
}

static void fail(fp_access *a, flow *f, unsigned status, uint64_t now) {
    if (f->socks.state == SOCKS_TARGET && (f->phase == GREETING || f->phase == OPENING) &&
        !reply(f, status, NULL)) {
        f->phase = DRAIN;
        f->deadline = now + SECOND;
    } else {
        release(a, f);
    }
}

static void connect_peer(fp_access *a, flow *f, const char *host, uint16_t port, uint64_t now) {
    if (fp_access_lookup(a->client, host, &f->target)) {
        fail(a, f, 2, now);
        return;
    }
    f->port = port;
    f->phase = OPENING;
    f->deadline = now + 20 * SECOND;
    fp_random(&f->base, sizeof(f->base));
}

static void handshake(fp_access *a, flow *f, uint64_t now) {
    while (f->phase == GREETING && op_buffer_size(&f->up)) {
        uint8_t out[OP_SOCKS_MAX_REPLY];
        size_t used, n;
        int rc = op_socks_step(&f->socks, f->up.data + f->up.offset, op_buffer_size(&f->up),
                               &used, NULL, NULL, out, &n);
        if (n && op_buffer_add(&f->down, out, n, WINDOW)) {
            release(a, f);
            return;
        }
        op_buffer_consume(&f->up, used);
        if (rc < 0) {
            f->phase = DRAIN;
            return;
        }
        if (!rc)
            return;
        if (rc != 2)
            continue;
        if (f->socks.command == 1) {
            connect_peer(a, f, f->socks.host, f->socks.port, now);
            return;
        }
        op_addr bound;
        if ((strcmp(f->socks.host, "0.0.0.0") && strcmp(f->socks.host, "127.0.0.1")) ||
            op_buffer_size(&f->up)) {
            fail(a, f, 2, now);
            return;
        }
        op_socket fd = fp_access_listener(1, 0);
        if (fd < 0 || op_addr_socketname(fd, &bound) || reply(f, 0, &bound)) {
            if (fd >= 0)
                op_close(fd);
            fail(a, f, 1, now);
            return;
        }
        f->phase = ASSOC;
        f->udp_fd = fd;
        f->deadline = UINT64_MAX;
    }
}

/* The local service is contacted only after the remote TCP handshake. Never
 * open a socket to a destination IP supplied by an incoming packet. */
static void reset_or_release(fp_access *a, flow *f, uint64_t now) {
    if (!f->inbound || f->phase == UDP_SERVICE || f->phase == SYN_RECEIVED || f->phase == SEND_RESET ||
        (f->fin_acked && f->peer_fin)) {
        release(a, f);
        return;
    }
    if (f->fd >= 0) {
        op_close(f->fd);
        f->fd = -1;
    }
    f->phase = SEND_RESET;
    f->deadline = now + SECOND;
}

static void pump_flow(fp_access *a, flow *f, uint64_t now) {
    if (!f->phase)
        return;
    if (now >= f->deadline) {
        if (f->inbound)
            reset_or_release(a, f, now);
        else
            fail(a, f, 4, now);
        return;
    }
    if ((f->inbound || f->phase == OPENING || f->phase == STREAM || f->phase == DATAGRAM) && !current(a, f)) {
        fail(a, f, 2, now);
        return;
    }
    if (f->phase == DATAGRAM || f->phase == UDP_SERVICE || f->phase == SYN_RECEIVED || f->phase == SEND_RESET)
        return;
    if (f->phase == LOCAL_CONNECT) {
        int ready = fp_access_connected(f->fd);
        if (ready < 0)
            reset_or_release(a, f, now);
        if (ready <= 0)
            return;
        f->phase = STREAM;
        f->deadline = now + 600 * SECOND;
    }
    if (fp_forward_flush(f->fd, &f->down)) {
        reset_or_release(a, f, now);
        return;
    }
    if (f->phase == DRAIN) {
        if (!op_buffer_size(&f->down))
            release(a, f);
        return;
    }
    if (f->phase == STREAM) {
        size_t space = WINDOW - op_buffer_size(&f->down);
        if (space >= f->advertised + FP_APP_MSS || (!f->advertised && space))
            f->ack = true;
        if (space == WINDOW && f->peer_fin && !f->shutdown_sent) {
            op_shutdown_write(f->fd);
            f->shutdown_sent = true;
        }
        if (f->shutdown_sent && f->fin_acked && !f->ack) {
            if (f->deadline > now + 4 * SECOND)
                f->deadline = now + 4 * SECOND;
            return;
        }
    }
    size_t space = WINDOW - op_buffer_size(&f->up);
    if (!space || f->eof)
        return;
    uint8_t buf[WINDOW];
    op_ssize n = op_recv(f->fd, buf, space < sizeof(buf) ? space : sizeof(buf), MSG_DONTWAIT);
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))
        return;
    if (n < 0 || f->phase == ASSOC || (!n && f->phase == GREETING) ||
        (n > 0 && op_buffer_add(&f->up, buf, (size_t)n, WINDOW))) {
        reset_or_release(a, f, now);
        return;
    }
    if (!n)
        f->eof = true;
    if (f->phase == GREETING)
        handshake(a, f, now);
}

uint16_t fp_access_port(const fp_access *a, unsigned index) {
    op_addr addr;
    return index < a->config.count && !op_addr_socketname(a->sockets[index], &addr) ?
           op_addr_port(&addr) : 0;
}

static int forward_index(const fp_access *a, const fp_access_rule *rule) {
    if (!a || !rule || rule->kind == FP_ACCESS_SOCKS)
        return -1;
    for (unsigned i = 0; i < a->config.count; ++i) {
        const fp_access_rule *r = &a->config.rules[i];
        if (r->kind == rule->kind && r->port == rule->port &&
            r->target == rule->target && !strcmp(r->host, rule->host))
            return (int)i;
    }
    return -1;
}

int fp_access_listening(const fp_access *a, const fp_access_rule *rule) {
    return forward_index(a, rule) >= 0;
}

/* The control channel runs on the pump thread. An unavailable saved rule can
 * be repaired or removed even if its listener could not open at startup. */
int fp_access_change_forward(fp_access *a, const fp_access_rule *before, const fp_access_rule *after,
                             int (*persist)(void *), void *context) {
    int old = forward_index(a, before);
    op_socket fd = -1;
    bool reuse = false;
    if (after) {
        if (!a || (after->kind != FP_ACCESS_TCP && after->kind != FP_ACCESS_UDP) ||
            !after->host[0] || !after->target || after->port < 1024 ||
            (old < 0 && a->config.count >= FP_ACCESS_LISTENERS) ||
            inbound_port(&a->config, after->kind == FP_ACCESS_UDP, after->port))
            return -1;
        for (unsigned i = 0; i < a->config.count; ++i) {
            const fp_access_rule *r = &a->config.rules[i];
            if (r->port == after->port && (r->kind == FP_ACCESS_UDP) == (after->kind == FP_ACCESS_UDP)) {
                if ((int)i != old)
                    return -1;
                reuse = true;
            }
        }
        fd = reuse ? a->sockets[old] : fp_access_listener(after->kind == FP_ACCESS_UDP, after->port);
        if (fd < 0)
            return -1;
    }
    if (persist && persist(context)) {
        if (fd >= 0 && !reuse)
            op_close(fd);
        return -2;
    }
    if (old >= 0) {
        if (reuse && forward_index(a, after) == old)
            return 0;
        for (unsigned i = 0; i < FP_ACCESS_FLOWS; ++i)
            if (a->flows[i].phase && a->flows[i].forward_fd == a->sockets[old])
                release(a, &a->flows[i]);
        if (!reuse)
            op_close(a->sockets[old]);
        if (!after) {
            unsigned last = --a->config.count;
            a->config.rules[old] = a->config.rules[last];
            a->sockets[old] = a->sockets[last];
            a->cursor = 0; /* read_packet rotates over flows + current listeners. */
        }
    }
    if (after) {
        unsigned at = old < 0 ? a->config.count++ : (unsigned)old;
        a->config.rules[at] = *after;
        a->sockets[at] = fd;
    }
    return 0;
}

void fp_access_pump(fp_access *a) {
    if (!a)
        return;
    uint64_t now = op_monotonic_ns();
    for (unsigned i = 0; i < a->config.count; ++i) {
        const fp_access_rule *r = &a->config.rules[i];
        if (r->kind == FP_ACCESS_UDP)
            continue;
        for (int j = 0; j < 8; ++j) {
            op_socket fd = op_accept(a->sockets[i], NULL, NULL);
            if (fd < 0)
                break;
            flow *f = allocate_flow(a, GREETING, fd, now);
            if (!f) {
                op_close(fd);
                break;
            }
            if (r->kind == FP_ACCESS_SOCKS)
                f->socks.state = SOCKS_GREETING;
            else {
                f->forward_fd = a->sockets[i];
                connect_peer(a, f, r->host, r->target, now);
            }
        }
    }
    for (unsigned i = 0; i < FP_ACCESS_FLOWS; ++i)
        pump_flow(a, &a->flows[i], now);
}

/* Take at most one unambiguous RTT sample per flight. Retransmissions
 * invalidate the sample. Keep conservative bounds for a sudden path change. */
static uint64_t retry_delay(const flow *f) {
    if (!f->srtt)
        return RETRY;
    uint64_t delay = f->srtt + 4 * f->variance;
    if (delay < SECOND / 5)
        return SECOND / 5;
    return delay > 4 * SECOND ? 4 * SECOND : delay;
}

static void sample_ack(flow *f, uint32_t ack, uint64_t now) {
    if (!f->sample_at || (int32_t)(ack - f->sample_end) < 0)
        return;
    uint64_t rtt = now - f->sample_at;
    f->sample_at = 0;
    if (!f->srtt) {
        f->srtt = rtt;
        f->variance = rtt / 2;
    } else {
        uint64_t error = f->srtt > rtt ? f->srtt - rtt : rtt - f->srtt;
        f->variance = (3 * f->variance + error) / 4;
        f->srtt = (7 * f->srtt + rtt) / 8;
    }
}

/* Keep unacknowledged bytes across route changes.
 * Go back to the first unacknowledged segment on timeout. No SACK or scaling. */
static int tcp_out(flow *f, uint8_t *packet, size_t cap, uint64_t now) {
    fp_segment s = {.src = f->target.local, .dst = f->target.remote,
                    .sport = f->local_port, .dport = f->port,
                    .window = (uint16_t)(WINDOW - op_buffer_size(&f->down)), .seq = f->base};
    bool timeout = f->retry && now >= f->retry;
    if (f->phase == SEND_RESET) {
        s.flags = FP_RST | FP_ACK;
        s.ack = f->next_rx;
        s.seq += f->flight + (f->fin_sent && !f->fin_acked);
        s.window = 0;
    } else if (f->phase == OPENING || f->phase == SYN_RECEIVED) {
        if (f->syn_sent && !timeout)
            return 0;
        s.flags = FP_SYN;
        if (f->phase == SYN_RECEIVED) {
            s.flags |= FP_ACK;
            s.ack = f->next_rx;
        }
        f->syn_sent = true;
    } else {
        size_t size = op_buffer_size(&f->up);
        unsigned limit = f->window < f->cwnd ? f->window : f->cwnd;
        s.flags = FP_ACK;
        s.ack = f->next_rx;
        if (timeout) {
            f->resend = false;
            f->cursor = 0;
            f->cwnd = f->mss;
            limit = f->window < f->cwnd ? f->window : f->cwnd;
        }
        bool fast = f->resend && limit && f->flight;
        unsigned offset = fast ? 0 : f->cursor;
        s.seq += offset;
        if (offset < size && (offset < limit || (timeout && !limit))) {
            size_t room = limit ? limit - offset : 1;
            s.length = size - offset;
            if (s.length > room)
                s.length = room;
            if (s.length > f->mss)
                s.length = f->mss;
            s.data = f->up.data + f->up.offset + offset;
            if (fast) {
                /* Repair only the hole. Do not rewind the send cursor. */
                if (s.length > f->flight)
                    s.length = f->flight;
                f->resend = false;
                f->retry = now + f->rto;
            } else {
                f->cursor += (unsigned)s.length;
            }
            if (offset < f->flight || timeout) {
                f->sample_at = 0;
            } else if (!f->sample_at) {
                f->sample_at = now;
                f->sample_end = s.seq + (uint32_t)s.length;
            }
            if (f->cursor > f->flight)
                f->flight = f->cursor;
            s.flags |= FP_PSH;
        } else if (f->eof && !size && !f->fin_acked && (!f->fin_sent || timeout)) {
            s.flags |= FP_FIN;
            f->fin_sent = true;
        } else {
            if (size && !limit && !f->retry)
                f->retry = now + f->rto;
            if (!f->ack)
                return 0;
            s.seq = f->base + f->flight + (f->fin_sent && !f->fin_acked);
        }
    }
    if (s.length || (s.flags & (FP_SYN | FP_FIN))) {
        if (timeout)
            f->rto = f->rto < 2 * SECOND ? 2 * f->rto : 4 * SECOND;
        if (!f->retry || timeout)
            f->retry = now + f->rto;
    }
    f->advertised = s.window;
    f->ack = false;
    return fp_segment_encode(&s, packet, cap);
}

static int receive_data(flow *f, const fp_segment *s) {
    f->ack = true;
    if (f->peer_fin)
        return -1;
    unsigned skip = 0;
    if ((int32_t)(s->seq - f->next_rx) < 0)
        skip = f->next_rx - s->seq;
    if (skip > s->length || (skip == s->length && !(s->flags & FP_FIN)))
        return -1;
    size_t space = WINDOW - op_buffer_size(&f->down);
    unsigned offset = s->seq + skip - f->next_rx;
    if (offset >= space)
        return -1;
    size_t n = s->length - skip;
    bool fin = (s->flags & FP_FIN) && offset + n < space;
    if (n > space - offset)
        n = space - offset;
    if (!offset && !f->pending) {
        if (n && op_buffer_add(&f->down, s->data + skip, n, WINDOW))
            return -1;
        f->next_rx += (uint32_t)n + fin;
        f->peer_fin = fin;
        return 0;
    }
    if (!f->pending && !(f->pending = calloc(1, sizeof(reorder))))
        return -1;
    reorder *q = f->pending;
    if (fin && !q->fin) {
        q->fin = true;
        q->fin_seq = s->seq + (uint32_t)s->length;
    }
    for (size_t i = 0; i < n; ++i) {
        unsigned pos = (f->next_rx + offset + i) & (WINDOW - 1);
        uint8_t bit = (uint8_t)(1u << (pos & 7));
        if (!(q->present[pos / 8] & bit)) {
            q->present[pos / 8] |= bit;
            q->bytes[pos] = s->data[skip + i];
            ++q->count;
        }
    }
    while (q->count && (!q->fin || f->next_rx != q->fin_seq)) {
        unsigned pos = f->next_rx & (WINDOW - 1);
        unsigned end = pos;
        while (end < WINDOW && (q->present[end / 8] & (1u << (end & 7))) &&
               (!q->fin || f->next_rx + (end - pos) != q->fin_seq))
            ++end;
        if (end == pos)
            break;
        if (op_buffer_add(&f->down, q->bytes + pos, end - pos, WINDOW))
            return -1;
        q->count -= end - pos;
        f->next_rx += end - pos;
        for (unsigned j = pos; j < end; ++j)
            q->present[j / 8] &= (uint8_t)~(1u << (j & 7));
    }
    if (q->fin && f->next_rx == q->fin_seq) {
        ++f->next_rx;
        f->peer_fin = true;
    }
    if (f->peer_fin || (!q->count && !q->fin)) {
        free(q);
        f->pending = NULL;
    }
    return 0;
}

static bool initial_syn(const fp_segment *s) {
    /* ECN negotiation is optional. Reply without ECN or TCP Fast Open. */
    return !s->udp && (s->flags & 0x3f) == FP_SYN && !s->length;
}

static void accept_syn(flow *f, const fp_segment *s) {
    f->next_rx = s->seq + 1;
    f->mss = s->mss ? (s->mss > FP_APP_MSS ? FP_APP_MSS : s->mss) : 536;
    f->cwnd = 4 * f->mss;
}

static int udp_deliver(fp_access *a, flow *f, const fp_segment *s, uint64_t now) {
    if (op_send(f->fd, s->data, s->length, MSG_DONTWAIT) != (op_ssize)s->length) {
        release(a, f);
        return -1;
    }
    f->deadline = now + 60 * SECOND;
    return 0;
}

/* Each remote tuple gets a distinct connected datagram socket. Kernel filtering
 * limits replies to the chosen local service, including for zero-length UDP. */
static int udp_response(fp_access *a, flow *f, uint8_t *packet, size_t cap, uint64_t now) {
    uint8_t buf[FP_APP_UDP + 1];
    op_ssize n = op_recv(f->fd, buf, sizeof(buf), MSG_DONTWAIT);
    if (n < 0) {
        if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)
            release(a, f);
        return 0;
    }
    if (n > FP_APP_UDP)
        return 0;
    f->deadline = now + 60 * SECOND;
    fp_segment out = {.udp = true, .src = f->target.local, .dst = f->target.remote,
                      .sport = f->local_port, .dport = f->port, .data = buf, .length = (size_t)n};
    return fp_segment_encode(&out, packet, cap);
}

static int passive_open(fp_access *a, const fp_segment *s, uint64_t now) {
    fp_access_target t;
    if ((!s->udp && !initial_syn(s)) || !permitted(a, s->src, s->dst, s->udp, s->dport, &t))
        return -1;
    unsigned pending = 0, inbound = 0;
    for (unsigned j = 0; j < FP_ACCESS_FLOWS; ++j) {
        flow *other = &a->flows[j];
        inbound += other->inbound;
        pending += other->phase == SYN_RECEIVED;
        if (s->udp && (other->phase == ASSOC || other->phase == UDP_SERVICE)) {
            op_addr bound;
            op_socket fd = other->phase == ASSOC ? other->udp_fd : other->fd;
            if (op_addr_socketname(fd, &bound) || op_addr_port(&bound) == s->dport)
                return -1;
        }
    }
    if ((!s->udp && pending >= 16) || inbound >= FP_ACCESS_FLOWS / 2)
        return -1;
    flow *f = allocate_flow(a, s->udp ? UDP_SERVICE : SYN_RECEIVED, -1, now);
    if (!f)
        return -1;
    f->target = t;
    f->inbound = true;
    f->local_port = s->dport;
    f->port = s->sport;
    if (s->udp) {
        op_addr addr, bound;
        if (op_addr_from_text(&addr, "127.0.0.1", f->local_port) ||
            (f->fd = op_socket_open(AF_INET, SOCK_DGRAM, 0)) < 0 ||
            op_connect(f->fd, &addr.u.sa, addr.len) ||
            op_addr_socketname(f->fd, &bound) || op_addr_port(&bound) == f->local_port) {
            release(a, f);
            return -1;
        }
        return udp_deliver(a, f, s, now);
    }
    accept_syn(f, s);
    fp_random(&f->base, sizeof(f->base));
    return 0;
}

static int finish_passive_open(fp_access *a, flow *f, const fp_segment *s, uint64_t now) {
    if (initial_syn(s) && s->seq + 1 == f->next_rx) {
        /* The ACK for the previous SYN-ACK is still valid. */
        if (f->syn_sent)
            f->retry = now;
        return 0;
    }
    if (s->seq != f->next_rx)
        return -1;
    if (s->flags & FP_RST) {
        release(a, f);
        return 0;
    }
    if (!f->syn_sent || (s->flags & FP_SYN) || !(s->flags & FP_ACK) || s->ack != f->base + 1)
        return -1;
    f->base = s->ack;
    f->window = s->window;
    f->retry = 0;
    f->rto = RETRY;
    f->phase = LOCAL_CONNECT;
    f->deadline = now + 5 * SECOND;
    op_addr addr;
    if (op_addr_from_text(&addr, "127.0.0.1", f->local_port) ||
        (f->fd = op_socket_open(AF_INET, SOCK_STREAM, 0)) < 0 ||
        (op_connect(f->fd, &addr.u.sa, addr.len) && errno != EINPROGRESS)) {
        reset_or_release(a, f, now);
        return 0;
    }
    /* The final ACK can carry the SSH client identification string. */
    return s->length || (s->flags & FP_FIN) ? receive_data(f, s) : 0;
}

static int tcp_in(fp_access *a, flow *f, const fp_segment *s, uint64_t now) {
    if (f->phase == SYN_RECEIVED)
        return finish_passive_open(a, f, s, now);
    if (f->phase == SEND_RESET)
        return -1;
    if (f->phase == OPENING) {
        if (!f->syn_sent || !(s->flags & FP_ACK) || s->ack != f->base + 1)
            return -1;
        if (s->flags & FP_RST) {
            fail(a, f, 5, now);
            return 0;
        }
        if (!(s->flags & FP_SYN) || (s->flags & FP_FIN))
            return -1;
        if (f->socks.state == SOCKS_TARGET && reply(f, 0, NULL)) {
            release(a, f);
            return -1;
        }
        f->phase = STREAM;
        f->base = s->ack;
        accept_syn(f, s);
        f->window = s->window;
        f->retry = 0;
        f->rto = RETRY;
        f->ack = true;
    } else {
        /* An in-window segment may acknowledge outbound bytes even if it
         * doesn't fill the current receive hole. Never accept an off-seq RST. */
        int32_t delta = (int32_t)(s->seq - f->next_rx);
        size_t space = WINDOW - op_buffer_size(&f->down);
        if ((s->flags & FP_SYN) || (delta && ((s->flags & FP_RST) ||
            (delta > 0 ? (unsigned)delta >= space :
             f->next_rx - s->seq >= s->length + !!(s->flags & FP_FIN))))) {
            f->ack = true;
            return -1;
        }
        if (s->flags & FP_RST) {
            release(a, f);
            return 0;
        }
        unsigned advanced = s->ack - f->base;
        if (!(s->flags & FP_ACK) || (int32_t)advanced > (int32_t)(f->flight + (f->fin_sent && !f->fin_acked)))
            return -1;
        /* Count only pure duplicate ACKs. Ignore window updates, stale ACKs,
         * and extra duplicates for a hole already retransmitted. */
        if (!advanced && !delta && !s->length && s->flags == FP_ACK &&
            f->flight && f->window && s->window == f->window && f->dupacks < 3 &&
            ++f->dupacks == 3) {
            f->resend = true;
            f->cwnd = f->flight / 2;
            if (f->cwnd < 2 * f->mss)
                f->cwnd = 2 * f->mss;
        }
        /* A delayed segment may carry an obsolete ACK and useful data. */
        if ((int32_t)advanced < 0)
            advanced = 0;
        else if (advanced || !delta)
            f->window = s->window;
        if (advanced) {
            sample_ack(f, s->ack, now);
            f->dupacks = 0;
            f->resend = false;
            f->base = s->ack;
            if (f->fin_sent) {
                f->fin_acked = true;
            } else {
                op_buffer_consume(&f->up, advanced);
                f->flight -= advanced;
                f->cursor = advanced >= f->cursor ? 0 : f->cursor - advanced;
                if (f->cwnd < WINDOW)
                    f->cwnd += advanced < f->mss ? advanced : f->mss;
            }
            f->rto = retry_delay(f);
            f->retry = f->flight ? now + f->rto : 0;
        }
    }
    if (f->phase == STREAM)
        f->deadline = now + 600 * SECOND;
    if (s->length || (s->flags & FP_FIN))
        return receive_data(f, s);
    return 0;
}

static bool same_endpoint(const op_addr *a, const op_addr *b) {
    return op_addr_port(a) == op_addr_port(b) && op_addr_equal(a, b);
}

static int udp_out(fp_access *a, op_socket fd, const fp_access_rule *rule, flow *parent,
                   uint8_t *packet, size_t cap, uint64_t now) {
    uint8_t buf[FP_APP_UDP + 263];
    op_addr addr = {0};
    addr.len = sizeof(addr.u);
    op_ssize n = op_recvfrom(fd, buf, sizeof(buf), MSG_DONTWAIT, &addr.u.sa, &addr.len);
    if (n < 0 || op_addr_family(&addr) != AF_INET || ntohl(addr.u.in.sin_addr.s_addr) != 0x7f000001)
        return 0;
    const uint8_t *data = buf;
    char name[256];
    const char *host;
    uint16_t port;
    if (parent) {
        if (n < 4 || buf[0] || buf[1] || buf[2] ||
            (parent->origin.len && !same_endpoint(&addr, &parent->origin)) ||
            (parent->socks.port && op_addr_port(&addr) != parent->socks.port))
            return -1;
        int bytes = op_socks_address(buf + 3, (size_t)n - 3, name, &port);
        if (bytes <= 0 || !port)
            return -1;
        data += bytes + 3;
        n -= bytes + 3;
        host = name;
    } else {
        host = rule->host;
        port = rule->target;
    }
    fp_access_target t;
    if (n > FP_APP_UDP || fp_access_lookup(a->client, host, &t))
        return -1;
    if (parent)
        parent->origin = addr;
    flow *f = NULL;
    for (unsigned i = 0; i < FP_ACCESS_FLOWS; ++i) {
        flow *candidate = &a->flows[i];
        if (candidate->phase == DATAGRAM && candidate->udp_fd == fd && candidate->port == port &&
            same_endpoint(&candidate->origin, &addr) && candidate->target.remote == t.remote &&
            candidate->target.local == t.local && !strcmp(candidate->target.peer, t.peer)) {
            f = candidate;
            break;
        }
    }
    if (!f) {
        f = allocate_flow(a, DATAGRAM, -1, now);
        if (!f)
            return -1;
        f->target = t;
        f->port = port;
        f->origin = addr;
        f->udp_fd = fd;
        if (!parent)
            f->forward_fd = fd;
        f->socks.command = parent ? 3 : 0;
    }
    f->deadline = now + 60 * SECOND;
    fp_segment s = {.udp = true, .src = t.local, .dst = t.remote, .sport = f->local_port,
                    .dport = port, .data = data, .length = (size_t)n};
    return fp_segment_encode(&s, packet, cap);
}

static int read_packet(void *user, uint8_t *packet, size_t cap) {
    fp_access *a = user;
    unsigned slots = FP_ACCESS_FLOWS + a->config.count + 1;
    uint64_t now = op_monotonic_ns();
    for (unsigned k = 0; k < slots; ++k) {
        unsigned i = a->cursor++;
        if (a->cursor == slots)
            a->cursor = 0;
        int n = 0;
        if (i == slots - 1) {
            if (!a->queued)
                continue;
            echo_reply *r = &a->replies[a->head];
            a->head = (a->head + 1) % ECHO_SLOTS;
            --a->queued;
            fp_access_target t;
            if (r->length <= cap && permitted(a, r->target.remote, r->target.local, false, 0, &t)
                && !strcmp(t.peer, r->target.peer)) {
                memcpy(packet, r->data, r->length);
                return (int)r->length;
            }
        } else if (i >= FP_ACCESS_FLOWS) {
            unsigned j = i - FP_ACCESS_FLOWS;
            const fp_access_rule *r = &a->config.rules[j];
            if (r->kind == FP_ACCESS_UDP)
                n = udp_out(a, a->sockets[j], r, NULL, packet, cap, now);
        } else {
            flow *f = &a->flows[i];
            if (f->phase == UDP_SERVICE && current(a, f))
                n = udp_response(a, f, packet, cap, now);
            if (f->phase == ASSOC)
                n = udp_out(a, f->udp_fd, NULL, f, packet, cap, now);
            if ((f->phase == OPENING || f->phase == STREAM || f->phase == SYN_RECEIVED ||
                 f->phase == SEND_RESET) && current(a, f)) {
                n = tcp_out(f, packet, cap, now);
                if (n > 0 && f->phase == SEND_RESET)
                    release(a, f);
            }
        }
        if (n > 0)
            return n;
    }
    return 0;
}

static int write_packet(void *user, const uint8_t *packet, size_t length) {
    fp_access *a = user;
    uint64_t now = op_monotonic_ns();
    if (length >= 20 && packet[9] == 1) {
        if (now >= a->echo_reset) {
            a->echo_reset = now + SECOND;
            a->echo_budget = 32;
        }
        if (a->queued == ECHO_SLOTS || !a->echo_budget)
            return -1;
        echo_reply *r = &a->replies[(a->head + a->queued) % ECHO_SLOTS];
        uint32_t src, dst;
        if (fp_echo_reply(packet, length, r->data, &src, &dst) ||
            !permitted(a, src, dst, false, 0, &r->target))
            return -1;
        r->length = length;
        ++a->queued;
        --a->echo_budget;
        return 0;
    }
    fp_segment s;
    if (fp_segment_decode(&s, packet, length))
        return -1;
    for (unsigned i = 0; i < FP_ACCESS_FLOWS; ++i) {
        flow *f = &a->flows[i];
        bool udp = f->phase == DATAGRAM || f->phase == UDP_SERVICE;
        if (s.udp != udp || (!udp && !f->inbound && f->phase != STREAM && f->phase != OPENING) ||
            f->local_port != s.dport || f->port != s.sport || f->target.local != s.dst ||
            f->target.remote != s.src || !current(a, f))
            continue;
        if (f->phase == UDP_SERVICE)
            return udp_deliver(a, f, &s, now);
        if (!s.udp)
            return tcp_in(a, f, &s, now);
        uint8_t buf[FP_APP_UDP + OP_SOCKS_MAX_REPLY];
        if (f->socks.command == 3) {
            op_addr peer;
            if (op_addr_from_text(&peer, "0.0.0.0", f->port))
                return -1;
            peer.u.in.sin_addr.s_addr = htonl(s.src);
            size_t header = op_socks_reply(buf, 0, &peer);
            buf[0] = 0;
            memcpy(buf + header, s.data, s.length);
            s.data = buf;
            s.length += header;
        }
        f->deadline = now + 60 * SECOND;
        return op_sendto(f->udp_fd, s.data, s.length, MSG_DONTWAIT, &f->origin.u.sa,
                         f->origin.len) == (op_ssize)s.length ? 0 : -1;
    }
    return passive_open(a, &s, now);
}

/* The SDK core borrows this callback only for the CLI IP adapter. Include
 * local readiness in the existing curl poll instead of shortening idle sleeps.
 * A full send buffer or half-closed socket must not spin the main loop. */
static unsigned access_wait(void *user, struct curl_waitfd *out, unsigned cap) {
    fp_access *a = user;
    unsigned n = 0;
    for (unsigned i = 0; i < a->config.count && n < cap; ++i)
        if (a->config.rules[i].kind != FP_ACCESS_UDP)
            out[n++] = (struct curl_waitfd){.fd = (curl_socket_t)a->sockets[i],
                                           .events = CURL_WAIT_POLLIN};
    for (unsigned i = 0; i < FP_ACCESS_FLOWS && n < cap; ++i) {
        const flow *f = &a->flows[i];
        if (!f->phase || f->fd < 0)
            continue;
        short events = (f->phase == LOCAL_CONNECT || op_buffer_size(&f->down)) ? CURL_WAIT_POLLOUT : 0;
        if (f->phase != DRAIN && f->phase != LOCAL_CONNECT && !f->eof && op_buffer_size(&f->up) < WINDOW)
            events |= CURL_WAIT_POLLIN;
        if (events)
            out[n++] = (struct curl_waitfd){.fd = (curl_socket_t)f->fd, .events = events};
    }
    return n;
}

fp_access *fp_access_open(fastp2p_client *client, const fp_access_config *cfg) {
    if (!cfg || (!cfg->count && !cfg->inbound_count) || cfg->count > FP_ACCESS_LISTENERS ||
        cfg->inbound_count > FP_ACCESS_LISTENERS)
        return NULL;
    fp_access *a = calloc(1, sizeof(*a));
    if (!a)
        return NULL;
    fp_random(&a->port, sizeof(a->port));
    a->client = client;
    a->config.inbound_count = cfg->inbound_count;
    memcpy(a->config.inbound, cfg->inbound, sizeof(cfg->inbound));
    for (unsigned i = 0; i < cfg->count; ++i) {
        const fp_access_rule *r = &cfg->rules[i];
        a->sockets[i] = fp_access_listener(r->kind == FP_ACCESS_UDP, r->port);
        if (a->sockets[i] < 0) {
            fp_access_close(a);
            return NULL;
        }
        a->config.rules[a->config.count++] = *r;
    }
    if (fp_access_bind(client, read_packet, write_packet, access_wait, a)) {
        fp_access_close(a);
        return NULL;
    }
    return a;
}

void fp_access_close(fp_access *a) {
    if (!a)
        return;
    for (unsigned i = 0; i < FP_ACCESS_FLOWS; ++i)
        release(a, &a->flows[i]);
    for (unsigned i = 0; i < a->config.count; ++i)
        op_close(a->sockets[i]);
    free(a);
}
