#include "session.h"
#include "session_key.h"
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MS UINT64_C(1000000)
#define NS UINT64_C(1000000000)
#define CONNECT_DEFAULT (20 * NS)
#define ACCEPT_WINDOW (60 * NS)
#define ID_COOLDOWN (3 * NS)
#define SPLIT_WAIT (200 * MS)
#define SPLIT_SLOTS 64
#define CHUNK_MAX 65536u
#define DGRAM_COUNT_MAX 8192u
#define CREDIT_STEP (OPQ_UNI_WINDOW / 8)
#define LINK_SESSIONS 16
#define BACKLOG_MAX 64
/* Out of this many picks, one goes to the lowest waiting priority. */
#define LOW_SHARE 20

/* Datagram: type, flags, session, channel. The first byte is never 0, which
 * is what older peers use to recognize the overlay's own datagrams. */
#define DG_WHOLE 0x10
#define DG_HALF 0x11
#define DG_HEAD 4
#define DG_HALF_HEAD 8
#define STREAM_HEAD 8 /* "FS", version, session, channel, 0, 0, 0 */
#define STREAM_VERSION 1
enum { CTL_REQUEST = 1, CTL_PENDING, CTL_ACCEPT, CTL_CHANNEL, CTL_CLOSE, CTL_KEY_CALL, CTL_KEY_OFFER, CTL_KEY_ANSWER };
#define KEY_VERSION 1
enum { KEY_NONE, KEY_WAITING, KEY_DONE };
#define CTL_MAX 1024

/* ---- locks ---- */
#ifdef _WIN32
typedef SRWLOCK fp_lock;
typedef CONDITION_VARIABLE fp_cond;
static int lock_init(fp_lock *l) { InitializeSRWLock(l); return 0; }
static void lock_free(fp_lock *l) { (void)l; }
static void lock(fp_lock *l) { AcquireSRWLockExclusive(l); }
static void unlock(fp_lock *l) { ReleaseSRWLockExclusive(l); }
static void cond_init(fp_cond *c) { InitializeConditionVariable(c); }
static void cond_free(fp_cond *c) { (void)c; }
static void cond_all(fp_cond *c) { WakeAllConditionVariable(c); }
static void cond_wait(fp_cond *c, fp_lock *l, uint64_t ns) {
    DWORD ms = ns == UINT64_MAX ? INFINITE : ns / MS >= 86400000 ? 86400000 : (DWORD)((ns + MS - 1) / MS);
    (void)SleepConditionVariableSRW(c, l, ms, 0);
}
#else
typedef pthread_mutex_t fp_lock;
typedef pthread_cond_t fp_cond;
static int lock_init(fp_lock *l) { return pthread_mutex_init(l, NULL); }
static void lock_free(fp_lock *l) { pthread_mutex_destroy(l); }
static void lock(fp_lock *l) { pthread_mutex_lock(l); }
static void unlock(fp_lock *l) { pthread_mutex_unlock(l); }
static void cond_init(fp_cond *c) {
#ifdef __APPLE__
    pthread_cond_init(c, NULL);
#else
    pthread_condattr_t a;
    pthread_condattr_init(&a);
    pthread_condattr_setclock(&a, CLOCK_MONOTONIC);
    pthread_cond_init(c, &a);
    pthread_condattr_destroy(&a);
#endif
}
static void cond_free(fp_cond *c) { pthread_cond_destroy(c); }
static void cond_all(fp_cond *c) { pthread_cond_broadcast(c); }
static void cond_wait(fp_cond *c, fp_lock *l, uint64_t ns) {
    if (ns == UINT64_MAX) {
        pthread_cond_wait(c, l);
        return;
    }
    if (ns > 86400 * NS)
        ns = 86400 * NS;
#ifdef __APPLE__
    struct timespec t = {(time_t)(ns / NS), (long)(ns % NS)};
    pthread_cond_timedwait_relative_np(c, l, &t);
#else
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    uint64_t at = (uint64_t)t.tv_nsec + ns;
    t.tv_sec += (time_t)(at / NS);
    t.tv_nsec = (long)(at % NS);
    pthread_cond_timedwait(c, l, &t);
#endif
}
#endif

/* ---- objects ---- */
typedef struct chunk {
    struct chunk *next;
    uint64_t start; /* stream offset, sending side */
    size_t size, taken;
    uint8_t data[];
} chunk;
typedef struct dgram {
    struct dgram *next;
    uint64_t at;
    size_t size;
    uint8_t data[];
} dgram;
typedef struct {
    dgram *head, *tail;
    uint32_t bytes, count;
} dqueue;

typedef struct stream stream;
typedef struct channel channel;
typedef struct fastp2p_session session;

/* One unidirectional QUIC stream. It lives until QUIC is done with it, which
 * can be after its session is gone (owner NULL). */
struct stream {
    stream *next, *prev; /* link->streams, least recently served first */
    session *owner;
    channel *ch; /* NULL: the session's control stream, or no owner */
    int level;   /* priority */
    int64_t sid; /* -1 not opened yet */
    bool sending, blocked, fin, fin_sent, abort, aborted;
    /* sending */
    chunk *head, *tail, *cursor;
    uint64_t end, acked;
    /* receiving */
    uint8_t first[STREAM_HEAD];
    unsigned have;
    uint64_t credit;
};
typedef struct {
    uint64_t at;
    uint16_t id, size;
    uint8_t index, used;
    uint8_t data[FASTP2P_DATAGRAM_MAX];
} half;
struct channel {
    uint8_t id;
    int kind, peer_kind; /* 0 unknown */
    int priority;
    uint32_t send_limit, recv_limit, max_age_ms;
    bool finished, announced, want_room, peer_fin;
    int error;
    fp_cond readable, writable;
    stream *tx, *rx;
    dqueue out, in;
    chunk *rx_head, *rx_tail; /* unread stream bytes, outlives rx */
    uint32_t rx_bytes;
    uint16_t next_message;
    half *halves;
    uint64_t sent, received, expired, discarded, recv_dropped, split;
};
struct fastp2p_session {
    session *next; /* hub->sessions; holds one reference */
    fp_session_hub *hub;
    unsigned refs, users; /* users: application references */
    fp_session_link *link;
    uint8_t id;
    int state;
    bool incoming, queued, direct_only;
    bool send_accept, closing, close_sent, remote_closed;
    char peer[32], service[FASTP2P_SERVICE_MAX];
    uint8_t hello[FASTP2P_HELLO_MAX];
    size_t hello_size;
    bool requested; /* CTL_REQUEST is out, so the peer may answer it */
    bool need_key, pinned;
    int key_step;
    uint8_t expected_key[32], peer_key[32], nonce[32], commit[32], offered[32];
    char pairing_code[8];
    uint64_t deadline, linger_until;
    int close_code;
    char close_reason[FASTP2P_REASON_MAX];
    fp_cond cond;
    unsigned events, notify_events;
    fastp2p_notify_fn notify;
    void *notify_user;
    bool notifying;
    stream *ctl_tx, *ctl_rx;
    uint8_t ctl[CTL_MAX];
    size_t ctl_size;
    channel *channels[256];
    uint8_t last_channel; /* datagram channel served last */
};
struct fastp2p_listener {
    fastp2p_listener *next;
    fp_session_hub *hub;
    unsigned refs;
    char service[FASTP2P_SERVICE_MAX];
    unsigned backlog, count;
    bool need_key;
    session *queue[BACKLOG_MAX];
    bool closed;
    fp_cond cond;
};
struct fp_session_link {
    fp_session_link *next;
    fp_session_hub *hub;
    opq *q;
    bool server;
    char peer[32], self[32];
    bool bound;
    uint8_t binding[32]; /* exported from this connection's TLS secrets */
    uint64_t created, cooling[256];
    uint8_t next_id;
    unsigned picks;
    stream *streams, *last;
    /* Owner thread only: the datagram handed to QUIC, taken off its queue. */
    dgram *current;
    session *current_session;
    channel *current_channel;
    uint8_t frame[DG_HEAD + FASTP2P_DATAGRAM_MAX];
    size_t frame_size;
    bool halved;
    uint8_t part;
    uint16_t message;
    fastp2p_session_stats stats; /* path fields only */
};
struct fp_session_hub {
    fp_lock lock;
    unsigned refs;
    void (*wake)(void *);
    void *user;
    bool online, woken, stop, notify_due;
    session *sessions;
    fastp2p_listener *listeners;
    fp_session_link *links;
    EVP_PKEY *key; /* this device's, or NULL */
};

static uint64_t mono(void) { return op_monotonic_ns(); }

/* ---- helpers, all with the lock held ---- */
static void wake(fp_session_hub *h) {
    if (!h->online || h->woken)
        return;
    h->woken = true;
    h->wake(h->user);
}
static void hub_unref(fp_session_hub *h) { /* unlocks */
    bool last = !--h->refs;
    unlock(&h->lock);
    if (last) {
        EVP_PKEY_free(h->key);
        lock_free(&h->lock);
        free(h);
    }
}
static dgram *dq_pop(dqueue *q) {
    dgram *d = q->head;
    if (d) {
        q->head = d->next;
        if (!q->head)
            q->tail = NULL;
        q->bytes -= (uint32_t)d->size;
        --q->count;
    }
    return d;
}
static void dq_push(dqueue *q, dgram *d) {
    d->next = NULL;
    if (q->tail)
        q->tail->next = d;
    else
        q->head = d;
    q->tail = d;
    q->bytes += (uint32_t)d->size;
    ++q->count;
}
static unsigned dq_clear(dqueue *q) {
    unsigned n = 0;
    for (dgram *d; (d = dq_pop(q)); ++n)
        free(d);
    return n;
}
static void chunks_free(chunk *c) {
    while (c) {
        chunk *next = c->next;
        free(c);
        c = next;
    }
}
static void raise_event(session *s, unsigned event) {
    if ((s->events & event) != event) {
        s->events |= event;
        cond_all(&s->cond);
    }
    if (s->notify && (s->notify_events & event) != event) {
        s->notify_events |= event;
        s->hub->notify_due = true;
        wake(s->hub);
    }
}
static void session_unref(session *s) {
    if (--s->refs)
        return;
    for (unsigned i = 0; i < 256; ++i) {
        channel *ch = s->channels[i];
        if (!ch)
            continue;
        dq_clear(&ch->out);
        dq_clear(&ch->in);
        chunks_free(ch->rx_head);
        free(ch->halves);
        cond_free(&ch->readable);
        cond_free(&ch->writable);
        free(ch);
    }
    cond_free(&s->cond);
    /* The caller holds its own hub reference or is the hub's owner. */
    --s->hub->refs;
    free(s);
}
/* State CLOSED is final. Buffered input stays readable. */
static void mark_closed(session *s, int code, const char *reason) {
    if (s->state == FASTP2P_SESSION_CLOSED)
        return;
    s->state = FASTP2P_SESSION_CLOSED;
    s->close_code = code;
    snprintf(s->close_reason, sizeof(s->close_reason), "%s", reason ? reason : "");
    raise_event(s, FASTP2P_ON_CLOSED);
    cond_all(&s->cond);
    for (unsigned i = 0; i < 256; ++i)
        if (s->channels[i]) {
            cond_all(&s->channels[i]->readable);
            cond_all(&s->channels[i]->writable);
        }
}
static session *session_new(fp_session_hub *h, const char *peer, const char *service) {
    session *s = calloc(1, sizeof(*s));
    if (!s)
        return NULL;
    s->hub = h;
    ++h->refs;
    s->refs = 1; /* hub->sessions */
    cond_init(&s->cond);
    snprintf(s->peer, sizeof(s->peer), "%s", peer);
    snprintf(s->service, sizeof(s->service), "%s", service);
    s->next = h->sessions;
    h->sessions = s;
    return s;
}
static channel *channel_get(session *s, uint8_t id) {
    channel *ch = s->channels[id];
    if (!ch && id && (ch = calloc(1, sizeof(*ch)))) {
        ch->id = id;
        ch->priority = FASTP2P_PRIORITY_MEDIA;
        cond_init(&ch->readable);
        cond_init(&ch->writable);
        s->channels[id] = ch;
    }
    return ch;
}
static void link_append(fp_session_link *l, stream *t) {
    t->next = NULL;
    t->prev = l->last;
    if (l->last)
        l->last->next = t;
    else
        l->streams = t;
    l->last = t;
}
static void link_remove(fp_session_link *l, stream *t) {
    if (t->prev)
        t->prev->next = t->next;
    else
        l->streams = t->next;
    if (t->next)
        t->next->prev = t->prev;
    else
        l->last = t->prev;
}
static stream *stream_new(fp_session_link *l, session *s, channel *ch, bool sending) {
    stream *t = calloc(1, sizeof(*t));
    if (!t)
        return NULL;
    t->owner = s;
    t->ch = ch;
    t->sid = -1;
    t->sending = sending;
    t->level = ch ? ch->priority : FASTP2P_PRIORITY_REALTIME;
    link_append(l, t);
    return t;
}
static void stream_free(fp_session_link *l, stream *t) {
    if (t->owner) {
        if (t->owner->ctl_tx == t)
            t->owner->ctl_tx = NULL;
        if (t->owner->ctl_rx == t)
            t->owner->ctl_rx = NULL;
        if (t->ch && t->ch->tx == t)
            t->ch->tx = NULL;
        if (t->ch && t->ch->rx == t)
            t->ch->rx = NULL;
    }
    link_remove(l, t);
    chunks_free(t->head);
    free(t);
}
static int stream_put(stream *t, const void *data, size_t size) {
    chunk *c = malloc(sizeof(*c) + size);
    if (!c)
        return -1;
    c->next = NULL;
    c->start = t->end;
    c->size = size;
    c->taken = 0;
    memcpy(c->data, data, size);
    if (t->tail)
        t->tail->next = c;
    else
        t->head = c;
    t->tail = c;
    if (!t->cursor)
        t->cursor = c;
    t->end += size;
    return 0;
}
static stream *stream_begin(session *s, channel *ch) {
    stream *t = stream_new(s->link, s, ch, true);
    uint8_t head[STREAM_HEAD] = {'F', 'S', STREAM_VERSION, s->id, ch ? ch->id : 0};
    if (t && stream_put(t, head, sizeof(head))) {
        stream_free(s->link, t);
        t = NULL;
    }
    return t;
}
static int control(session *s, uint8_t type, const void *body, size_t size) {
    uint8_t frame[3 + CTL_MAX];
    if (!s->ctl_tx || size > CTL_MAX - 3)
        return -1;
    frame[0] = type;
    frame[1] = (uint8_t)(size >> 8);
    frame[2] = (uint8_t)size;
    if (size)
        memcpy(frame + 3, body, size);
    return stream_put(s->ctl_tx, frame, 3 + size);
}
static void close_message(session *s) {
    uint8_t body[4 + FASTP2P_REASON_MAX];
    uint32_t code = (uint32_t)s->close_code;
    size_t n = strlen(s->close_reason);
    for (unsigned i = 0; i < 4; ++i)
        body[i] = (uint8_t)(code >> (24 - 8 * i));
    memcpy(body + 4, s->close_reason, n);
    (void)control(s, CTL_CLOSE, body, 4 + n);
}
/* Let go of the link. Its streams finish or reset on their own. */
static void session_detach(session *s, uint64_t now) {
    fp_session_link *l = s->link;
    if (!l)
        return;
    if (l->current_session == s) {
        free(l->current);
        l->current = NULL;
        l->current_session = NULL;
    }
    for (stream *t = l->streams, *next; t; t = next) {
        next = t->next;
        if (t->owner != s)
            continue;
        t->owner = NULL;
        if (t->sending && t == s->ctl_tx)
            t->fin = true;
        else if (t->sending && t->acked == t->end)
            t->fin = true;
        else if (!t->sending && t->ch && t->ch->peer_fin)
            ; /* complete, closes by itself */
        else if (!t->sending && !t->ch)
            ; /* the peer finishes its control stream */
        else
            t->abort = true;
        t->ch = NULL;
        if (t->sid < 0 && t != s->ctl_tx)
            stream_free(l, t);
    }
    s->ctl_tx = s->ctl_rx = NULL;
    for (unsigned i = 0; i < 256; ++i)
        if (s->channels[i]) {
            s->channels[i]->tx = s->channels[i]->rx = NULL;
            dq_clear(&s->channels[i]->out);
        }
    l->cooling[s->id] = now + ID_COOLDOWN;
    s->link = NULL;
}
static bool flushed(const session *s) {
    for (unsigned i = 0; i < 256; ++i)
        if (s->channels[i] && s->channels[i]->tx &&
            s->channels[i]->tx->acked != s->channels[i]->tx->end)
            return false;
    return true;
}
static session *link_session(fp_session_link *l, uint8_t id) {
    for (session *s = l->hub->sessions; s; s = s->next)
        if (s->link == l && s->id == id)
            return s;
    return NULL;
}
static unsigned link_count(const fp_session_link *l) {
    unsigned n = 0;
    for (session *s = l->hub->sessions; s; s = s->next)
        n += s->link == l;
    return n;
}
/* The QUIC client numbers its sessions 1-127, the server 129-255. */
static uint8_t take_id(fp_session_link *l, uint64_t now) {
    for (unsigned i = 0; i < 127; ++i) {
        uint8_t id = (uint8_t)((l->server ? 128 : 0) + 1 + (l->next_id + i) % 127);
        if (l->cooling[id] > now || link_session(l, id))
            continue;
        l->next_id = (uint8_t)((l->next_id + i + 1) % 127);
        return id;
    }
    return 0;
}
static void announce(session *s) {
    if (!s->link || s->state != FASTP2P_SESSION_OPEN)
        return;
    for (unsigned i = 0; i < 256; ++i) {
        channel *ch = s->channels[i];
        if (!ch || !ch->kind || ch->announced)
            continue;
        uint8_t body[2] = {ch->id, (uint8_t)ch->kind};
        ch->announced = !control(s, CTL_CHANNEL, body, sizeof(body));
    }
}
static void check_kind(channel *ch) {
    if (ch->kind && ch->peer_kind && ch->kind != ch->peer_kind && !ch->error) {
        ch->error = FASTP2P_EINVAL;
        cond_all(&ch->readable);
        cond_all(&ch->writable);
    }
}

/* ---- control messages ---- */
static fastp2p_listener *find_listener(session *s) {
    fastp2p_listener *w = s->hub->listeners;
    while (w && (w->closed || strcmp(w->service, s->service)))
        w = w->next;
    if (!w)
        mark_closed(s, FASTP2P_EDENIED, "service not available");
    return w;
}
static void send_request(session *s) {
    uint8_t body[2 + FASTP2P_SERVICE_MAX + FASTP2P_HELLO_MAX] = {0};
    size_t n = strlen(s->service);
    body[1] = (uint8_t)n;
    memcpy(body + 2, s->service, n);
    memcpy(body + 2 + n, s->hello, s->hello_size);
    s->requested = true;
    if (control(s, CTL_REQUEST, body, 2 + n + s->hello_size))
        mark_closed(s, FASTP2P_ENOMEM, "out of memory");
}
/* Session_key.h describes the exchange. Any step out of order ends it. */
static void key_failed(session *s, const char *reason) { mark_closed(s, FASTP2P_EKEY, reason); }
static void offer_digest(session *s, const uint8_t *key, const uint8_t *nonce) {
    const fp_session_link *l = s->link;
    fp_key_offer o = {.binding = l->binding, .session = s->id, .caller = s->incoming ? l->peer : l->self,
                      .answerer = s->incoming ? l->self : l->peer, .service = s->service,
                      .commit = s->commit, .key = key, .nonce = nonce};
    fp_key_offered(&o, s->offered);
}
static void key_call(session *s) {
    uint8_t body[2 + FASTP2P_SERVICE_MAX + 32], own[32];
    size_t n = strlen(s->service);
    if (!fp_key_public(s->hub->key, own) || !fp_key_random(s->nonce)) {
        mark_closed(s, FASTP2P_EIO, "device key unavailable");
        return;
    }
    fp_key_commit(own, s->nonce, s->commit);
    body[0] = KEY_VERSION;
    body[1] = (uint8_t)n;
    memcpy(body + 2, s->service, n);
    memcpy(body + 2 + n, s->commit, 32);
    s->key_step = KEY_WAITING;
    if (control(s, CTL_KEY_CALL, body, 2 + n + 32))
        mark_closed(s, FASTP2P_ENOMEM, "out of memory");
}
static void got_key_call(session *s, const uint8_t *body, size_t size) {
    if (!s->incoming || s->state != FASTP2P_SESSION_CONNECTING || s->key_step != KEY_NONE || s->service[0]) {
        key_failed(s, "unexpected key message");
        return;
    }
    if (!s->hub->key || !s->link->bound || !size || body[0] != KEY_VERSION) {
        (void)control(s, CTL_KEY_OFFER, NULL, 0); /* the caller decides without */
        return;
    }
    if (size < 2 || !body[1] || body[1] >= FASTP2P_SERVICE_MAX || size != 2u + body[1] + 32 ||
        memchr(body + 2, 0, body[1])) {
        key_failed(s, "invalid key message");
        return;
    }
    memcpy(s->service, body + 2, body[1]);
    s->service[body[1]] = 0;
    memcpy(s->commit, body + 2 + body[1], 32);
    if (!find_listener(s))
        return;
    uint8_t reply[128]; /* key, nonce, signature */
    if (!fp_key_public(s->hub->key, reply) || !fp_key_random(reply + 32)) {
        mark_closed(s, FASTP2P_EIO, "device key unavailable");
        return;
    }
    offer_digest(s, reply, reply + 32);
    if (!fp_key_sign(s->hub->key, false, s->offered, reply + 64) ||
        control(s, CTL_KEY_OFFER, reply, sizeof(reply))) {
        mark_closed(s, FASTP2P_EIO, "device key unavailable");
        return;
    }
    s->key_step = KEY_WAITING;
}
static void got_key_offer(session *s, const uint8_t *body, size_t size) {
    if (s->incoming || s->state != FASTP2P_SESSION_CONNECTING || s->key_step != KEY_WAITING) {
        key_failed(s, "unexpected key message");
        return;
    }
    if (!size) {
        s->key_step = KEY_NONE;
        if (s->need_key)
            mark_closed(s, FASTP2P_EUNSUPPORTED, "the peer has no device key");
        else
            send_request(s);
        return;
    }
    if (size == 128)
        offer_digest(s, body, body + 32);
    if (size != 128 || !fp_key_verify(body, false, s->offered, body + 64)) {
        key_failed(s, "the peer could not prove its device key");
        return;
    }
    if (s->pinned && memcmp(body, s->expected_key, 32)) {
        key_failed(s, "the peer has another device key");
        return;
    }
    uint8_t answer[128], digest[32];
    memcpy(answer + 32, s->nonce, 32);
    bool ok = fp_key_public(s->hub->key, answer);
    fp_key_answered(s->offered, answer, answer + 32, digest);
    if (!ok || !fp_key_sign(s->hub->key, true, digest, answer + 64) ||
        control(s, CTL_KEY_ANSWER, answer, sizeof(answer))) {
        mark_closed(s, FASTP2P_EIO, "device key unavailable");
        return;
    }
    memcpy(s->peer_key, body, 32);
    fp_key_code(digest, s->pairing_code);
    s->key_step = KEY_DONE;
    send_request(s);
}
static void got_key_answer(session *s, const uint8_t *body, size_t size) {
    if (!s->incoming || s->state != FASTP2P_SESSION_CONNECTING || s->key_step != KEY_WAITING) {
        key_failed(s, "unexpected key message");
        return;
    }
    uint8_t commit[32], digest[32];
    if (size == 128) {
        fp_key_commit(body, body + 32, commit);
        fp_key_answered(s->offered, body, body + 32, digest);
    }
    if (size != 128 || memcmp(commit, s->commit, 32) || !fp_key_verify(body, true, digest, body + 64)) {
        key_failed(s, "the peer could not prove its device key");
        return;
    }
    memcpy(s->peer_key, body, 32);
    fp_key_code(digest, s->pairing_code);
    s->key_step = KEY_DONE;
}
static void got_request(session *s, const uint8_t *body, size_t size) {
    if (!s->incoming || s->state != FASTP2P_SESSION_CONNECTING || size < 2 ||
        !body[1] || body[1] >= FASTP2P_SERVICE_MAX || size < 2u + body[1] ||
        size - 2u - body[1] > FASTP2P_HELLO_MAX) {
        mark_closed(s, FASTP2P_EINVAL, "invalid session request");
        return;
    }
    /* The proof was for one service. Dropping it halfway is no way around it. */
    if (s->key_step == KEY_WAITING ||
        (s->key_step == KEY_DONE && (strlen(s->service) != body[1] || memcmp(s->service, body + 2, body[1])))) {
        key_failed(s, "the request does not match the device key");
        return;
    }
    memcpy(s->service, body + 2, body[1]);
    s->service[body[1]] = 0;
    s->hello_size = size - 2u - body[1];
    memcpy(s->hello, body + 2 + body[1], s->hello_size);
    fastp2p_listener *w = find_listener(s);
    if (!w)
        return;
    if (w->need_key && s->key_step != KEY_DONE) {
        mark_closed(s, FASTP2P_EDENIED, "a device key is required");
        return;
    }
    if (w->count >= w->backlog) {
        mark_closed(s, FASTP2P_ELIMIT, "too many waiting sessions");
        return;
    }
    s->state = FASTP2P_SESSION_PENDING;
    s->deadline = mono() + ACCEPT_WINDOW;
    raise_event(s, FASTP2P_ON_PENDING);
    s->queued = true;
    ++s->refs;
    w->queue[w->count++] = s;
    cond_all(&w->cond);
    (void)control(s, CTL_PENDING, NULL, 0);
}
static void got_control(session *s, uint8_t type, const uint8_t *body, size_t size) {
    switch (type) {
    case CTL_REQUEST:
        got_request(s, body, size);
        break;
    case CTL_KEY_CALL:
        got_key_call(s, body, size);
        break;
    case CTL_KEY_OFFER:
        got_key_offer(s, body, size);
        break;
    case CTL_KEY_ANSWER:
        got_key_answer(s, body, size);
        break;
    case CTL_PENDING:
        if (s->requested && s->state == FASTP2P_SESSION_CONNECTING) {
            s->state = FASTP2P_SESSION_PENDING;
            s->deadline = mono() + ACCEPT_WINDOW + 5 * NS;
            raise_event(s, FASTP2P_ON_PENDING);
        }
        break;
    case CTL_ACCEPT:
        if (!s->incoming && s->state == FASTP2P_SESSION_PENDING) {
            s->state = FASTP2P_SESSION_OPEN;
            raise_event(s, FASTP2P_ON_OPEN);
            announce(s);
        }
        break;
    case CTL_CHANNEL:
        if (size == 2 && body[0] && (body[1] == 1 || body[1] == 2)) {
            channel *ch = channel_get(s, body[0]);
            if (ch) {
                ch->peer_kind = body[1];
                check_kind(ch);
            }
        }
        break;
    case CTL_CLOSE:
        s->remote_closed = true;
        if (size >= 4) {
            char reason[FASTP2P_REASON_MAX];
            size_t n = size - 4 < sizeof(reason) - 1 ? size - 4 : sizeof(reason) - 1;
            memcpy(reason, body + 4, n);
            reason[n] = 0;
            mark_closed(s, (int)(int32_t)((uint32_t)body[0] << 24 | (uint32_t)body[1] << 16 |
                                          (uint32_t)body[2] << 8 | body[3]), reason);
        } else {
            mark_closed(s, FASTP2P_EIO, "invalid close");
        }
        break;
    default: /* A later version's hint. */
        break;
    }
}
static void control_data(session *s, const uint8_t *data, size_t size) {
    while (size && s->state != FASTP2P_SESSION_CLOSED) {
        size_t need = s->ctl_size < 3 ? 3 : 3 + ((size_t)s->ctl[1] << 8 | s->ctl[2]);
        if (need > CTL_MAX) {
            mark_closed(s, FASTP2P_EIO, "invalid control message");
            return;
        }
        size_t n = need - s->ctl_size < size ? need - s->ctl_size : size;
        memcpy(s->ctl + s->ctl_size, data, n);
        s->ctl_size += n;
        data += n;
        size -= n;
        if (s->ctl_size >= 3 && s->ctl_size == 3 + ((size_t)s->ctl[1] << 8 | s->ctl[2])) {
            size_t body = s->ctl_size - 3;
            s->ctl_size = 0;
            got_control(s, s->ctl[0], s->ctl + 3, body);
        }
    }
}

/* ---- QUIC callbacks ---- */
static int on_opened(void *user, int64_t sid, void **out) {
    fp_session_link *l = user;
    lock(&l->hub->lock);
    stream *t = stream_new(l, NULL, NULL, false);
    if (t)
        t->sid = sid;
    unlock(&l->hub->lock);
    *out = t;
    return t ? 0 : -1;
}
/* The stream names its session and channel in its first bytes. */
static void stream_bind(fp_session_link *l, stream *t) {
    const uint8_t *f = t->first;
    session *s = NULL;
    t->abort = true;
    if (f[0] != 'F' || f[1] != 'S' || f[2] != STREAM_VERSION || !(f[3] & 127))
        return;
    s = link_session(l, f[3]);
    if (!f[4]) {
        bool theirs = (f[3] > 128) != l->server;
        if (!s) {
            if (!theirs || link_count(l) >= LINK_SESSIONS ||
                !(s = session_new(l->hub, l->peer, "")))
                return;
            s->incoming = true;
            s->id = f[3];
            s->link = l;
            s->state = FASTP2P_SESSION_CONNECTING;
            s->deadline = mono() + 10 * NS;
            s->ctl_tx = stream_begin(s, NULL);
        }
        if (s->ctl_rx)
            return;
        s->ctl_rx = t;
    } else {
        /* Nothing but the request is taken before this side accepted. */
        if (!s || s->state == FASTP2P_SESSION_CLOSED || (s->incoming && s->state != FASTP2P_SESSION_OPEN))
            return;
        channel *ch = channel_get(s, f[4]);
        if (!ch || ch->rx || ch->peer_fin)
            return;
        ch->peer_kind = FASTP2P_CHANNEL_STREAM;
        check_kind(ch);
        ch->rx = t;
        t->ch = ch;
    }
    t->owner = s;
    t->abort = false;
}
static int on_data(void *user, void *ctx, const uint8_t *data, size_t size, int fin) {
    fp_session_link *l = user;
    stream *t = ctx;
    lock(&l->hub->lock);
    if (t->have < STREAM_HEAD) {
        size_t n = STREAM_HEAD - t->have < size ? STREAM_HEAD - t->have : size;
        memcpy(t->first + t->have, data, n);
        t->have += (unsigned)n;
        t->credit += n;
        data += n;
        size -= n;
        if (t->have == STREAM_HEAD)
            stream_bind(l, t);
    }
    session *s = t->owner;
    channel *ch = t->ch;
    if (!s) {
        t->credit += size;
    } else if (!ch) {
        t->credit += size;
        control_data(s, data, size);
        if (fin && s->state != FASTP2P_SESSION_CLOSED) {
            s->remote_closed = true;
            mark_closed(s, FASTP2P_ECLOSED, "peer closed the session");
        }
    } else {
        if (size && s->state != FASTP2P_SESSION_CLOSED) {
            chunk *c = ch->rx_tail;
            chunk *add = malloc(sizeof(*add) + size);
            if (!add) {
                unlock(&l->hub->lock);
                return -1;
            }
            add->next = NULL;
            add->start = 0;
            add->taken = 0;
            add->size = size;
            memcpy(add->data, data, size);
            if (c)
                c->next = add;
            else
                ch->rx_head = add;
            ch->rx_tail = add;
            ch->rx_bytes += (uint32_t)size;
            ch->received += size;
        } else {
            t->credit += size;
        }
        if (fin)
            ch->peer_fin = true;
        if (size || fin) {
            cond_all(&ch->readable);
            raise_event(s, FASTP2P_ON_READABLE);
        }
    }
    unlock(&l->hub->lock);
    return 0;
}
static void room(session *s, channel *ch, uint32_t used) {
    if (ch->want_room && used <= ch->send_limit / 2) {
        ch->want_room = false;
        cond_all(&ch->writable);
        raise_event(s, FASTP2P_ON_WRITABLE);
    }
}
static void on_acked(void *user, void *ctx, uint64_t end) {
    fp_session_link *l = user;
    stream *t = ctx;
    lock(&l->hub->lock);
    t->acked = end;
    while (t->head && t->head->start + t->head->size <= end) {
        chunk *c = t->head;
        t->head = c->next;
        if (!t->head)
            t->tail = NULL;
        if (t->cursor == c)
            t->cursor = c->next;
        free(c);
    }
    if (t->owner && t->ch)
        room(t->owner, t->ch, (uint32_t)(t->end - t->acked));
    unlock(&l->hub->lock);
}
static void on_writable(void *user, void *ctx) {
    fp_session_link *l = user;
    lock(&l->hub->lock);
    ((stream *)ctx)->blocked = false;
    unlock(&l->hub->lock);
}
static void on_closed(void *user, void *ctx) {
    fp_session_link *l = user;
    stream *t = ctx;
    lock(&l->hub->lock);
    session *s = t->owner;
    if (s && s->state != FASTP2P_SESSION_CLOSED) {
        if (!t->ch) {
            /* Control streams end only with the session. */
            if (t == s->ctl_rx || !t->fin) {
                s->remote_closed = true;
                mark_closed(s, FASTP2P_ECLOSED, "peer closed the session");
            }
        } else if (!t->sending && !t->ch->peer_fin) {
            t->ch->peer_fin = true;
            cond_all(&t->ch->readable);
        } else if (t->sending && !t->fin && !t->ch->error) {
            t->ch->error = FASTP2P_ECLOSED;
            cond_all(&t->ch->writable);
        }
    }
    stream_free(l, t);
    unlock(&l->hub->lock);
}
static void deliver(session *s, channel *ch, const uint8_t *a, size_t an, const uint8_t *b, size_t bn) {
    dgram *d = malloc(sizeof(*d) + an + bn);
    if (!d) {
        ++ch->recv_dropped;
        return;
    }
    d->at = mono();
    d->size = an + bn;
    if (an)
        memcpy(d->data, a, an);
    if (bn)
        memcpy(d->data + an, b, bn);
    while (ch->in.head && (ch->in.bytes + d->size > ch->recv_limit || ch->in.count >= DGRAM_COUNT_MAX)) {
        free(dq_pop(&ch->in));
        ++ch->recv_dropped;
    }
    dq_push(&ch->in, d);
    ++ch->received;
    cond_all(&ch->readable);
    raise_event(s, FASTP2P_ON_READABLE);
}
static void on_datagram(void *user, const uint8_t *p, size_t size) {
    fp_session_link *l = user;
    if (size < DG_HEAD || (p[0] != DG_WHOLE && p[0] != DG_HALF) || p[1])
        return;
    lock(&l->hub->lock);
    session *s = link_session(l, p[2]);
    channel *ch = s ? s->channels[p[3]] : NULL;
    if (!ch || ch->kind != FASTP2P_CHANNEL_DATAGRAM || ch->finished || ch->error ||
        s->state == FASTP2P_SESSION_CLOSED || (s->incoming && s->state != FASTP2P_SESSION_OPEN))
        goto done;
    if (p[0] == DG_WHOLE) {
        if (size - DG_HEAD <= FASTP2P_DATAGRAM_MAX)
            deliver(s, ch, p + DG_HEAD, size - DG_HEAD, NULL, 0);
        goto done;
    }
    if (size <= DG_HALF_HEAD || p[6] > 1 || p[7] != 2)
        goto done;
    uint16_t id = (uint16_t)(p[4] << 8 | p[5]);
    uint64_t now = mono();
    size -= DG_HALF_HEAD;
    if (!ch->halves && !(ch->halves = calloc(SPLIT_SLOTS, sizeof(*ch->halves))))
        goto done;
    half *w = &ch->halves[id % SPLIT_SLOTS];
    if (w->used && w->id == id && w->index != p[6] && now - w->at < SPLIT_WAIT) {
        if (w->size + size <= FASTP2P_DATAGRAM_MAX) {
            const uint8_t *in = p + DG_HALF_HEAD;
            if (p[6])
                deliver(s, ch, w->data, w->size, in, size);
            else
                deliver(s, ch, in, size, w->data, w->size);
        }
        w->used = 0;
    } else if (size <= sizeof(w->data)) {
        *w = (half){.at = now, .id = id, .size = (uint16_t)size, .index = p[6], .used = 1};
        memcpy(w->data, p + DG_HALF_HEAD, size);
    }
done:
    unlock(&l->hub->lock);
}
static bool stream_waiting(const stream *t) {
    return t->sending && t->sid >= 0 && !t->blocked && !t->abort && !t->aborted &&
           (t->cursor || (t->fin && !t->fin_sent));
}
static void frame_build(fp_session_link *l, size_t max) {
    const dgram *d = l->current;
    uint8_t *f = l->frame;
    if (!l->halved && d->size + DG_HEAD > max) {
        l->halved = true;
        l->part = 0;
        l->message = l->current_channel->next_message++;
        ++l->current_channel->split;
    }
    f[1] = 0;
    f[2] = l->current_session->id;
    f[3] = l->current_channel->id;
    if (!l->halved) {
        f[0] = DG_WHOLE;
        memcpy(f + DG_HEAD, d->data, d->size);
        l->frame_size = DG_HEAD + d->size;
        return;
    }
    size_t first = (d->size + 1) / 2;
    f[0] = DG_HALF;
    f[4] = (uint8_t)(l->message >> 8);
    f[5] = (uint8_t)l->message;
    f[6] = l->part;
    f[7] = 2;
    l->frame_size = DG_HALF_HEAD + (l->part ? d->size - first : first);
    memcpy(f + DG_HALF_HEAD, d->data + (l->part ? first : 0), l->frame_size - DG_HALF_HEAD);
}
static channel *channel_waiting(session *s, int level, uint64_t now) {
    for (unsigned k = 1; k <= 256; ++k) {
        channel *ch = s->channels[(s->last_channel + k) & 255];
        if (!ch || ch->kind != FASTP2P_CHANNEL_DATAGRAM || ch->priority != level)
            continue;
        while (ch->max_age_ms && ch->out.head && now - ch->out.head->at > ch->max_age_ms * MS) {
            free(dq_pop(&ch->out));
            ++ch->expired;
        }
        room(s, ch, ch->out.bytes);
        if (ch->out.head)
            return ch;
    }
    return NULL;
}
static bool pick_level(fp_session_link *l, int level, uint64_t now, opq_item *item, size_t max) {
    /* Streams and datagrams of one level take turns. */
    for (int turn = 0; turn < 2; ++turn) {
        if (((l->picks + (unsigned)turn) & 1) == 0) {
            for (stream *t = l->streams; t; t = t->next) {
                if (t->level != level || !stream_waiting(t))
                    continue;
                size_t total = 0;
                chunk *c = t->cursor;
                for (; c && item->count < OPQ_ITEM_VECS && total < 1400; c = c->next) {
                    item->vec[item->count].data = c->data + c->taken;
                    item->vec[item->count++].size = c->size - c->taken;
                    total += c->size - c->taken;
                }
                item->fin = !c && t->fin;
                item->sid = t->sid;
                item->context = t;
                link_remove(l, t);
                link_append(l, t);
                return true;
            }
        } else {
            unsigned start = l->picks / 2;
            channel *ch = NULL;
            session *s = l->hub->sessions;
            unsigned n = 0;
            for (session *x = s; x; x = x->next)
                ++n;
            for (unsigned k = 0; s && k < n && !ch; ++k) {
                session *x = l->hub->sessions;
                for (unsigned skip = (start + k) % n; skip; --skip)
                    x = x->next;
                if (x->link == l && x->state == FASTP2P_SESSION_OPEN && (ch = channel_waiting(x, level, now)))
                    s = x;
            }
            if (!ch)
                continue;
            s->last_channel = ch->id;
            l->current = dq_pop(&ch->out);
            l->current_session = s;
            l->current_channel = ch;
            l->halved = false;
            room(s, ch, ch->out.bytes);
            frame_build(l, max);
            item->datagram = 1;
            item->count = 1;
            item->vec[0].data = l->frame;
            item->vec[0].size = l->frame_size;
            return true;
        }
    }
    return false;
}
static int on_pick(void *user, opq_item *item, size_t max) {
    fp_session_link *l = user;
    bool found = false;
    lock(&l->hub->lock);
    if (max < DG_HALF_HEAD + FASTP2P_DATAGRAM_MAX / 2) {
        unlock(&l->hub->lock);
        return 0;
    }
    if (l->current) {
        frame_build(l, max);
        item->datagram = 1;
        item->count = 1;
        item->vec[0].data = l->frame;
        item->vec[0].size = l->frame_size;
        found = true;
    } else {
        uint64_t now = mono();
        bool low = ++l->picks % LOW_SHARE == 0;
        for (int i = 0; i < 3 && !found; ++i)
            found = pick_level(l, low ? 2 - i : i, now, item, max);
    }
    unlock(&l->hub->lock);
    return found;
}
static void on_sent(void *user, const opq_item *item, op_ssize taken, int blocked) {
    fp_session_link *l = user;
    lock(&l->hub->lock);
    if (item->datagram) {
        if (taken > 0 && l->current) {
            if (l->halved && !l->part) {
                l->part = 1;
            } else {
                ++l->current_channel->sent;
                free(l->current);
                l->current = NULL;
                l->current_session = NULL;
            }
        }
    } else {
        stream *t = item->context;
        if (blocked)
            t->blocked = true;
        size_t total = 0;
        for (unsigned i = 0; i < item->count; ++i)
            total += item->vec[i].size;
        if (taken >= 0 && item->fin && (size_t)taken == total)
            t->fin_sent = true;
        for (size_t left = taken > 0 ? (size_t)taken : 0; left && t->cursor;) {
            size_t n = t->cursor->size - t->cursor->taken;
            if (n > left)
                n = left;
            t->cursor->taken += n;
            left -= n;
            if (t->cursor->taken == t->cursor->size)
                t->cursor = t->cursor->next;
        }
    }
    unlock(&l->hub->lock);
}
static const opq_session_ops session_ops = {
    on_opened, on_data, on_acked, on_writable, on_closed, on_datagram, on_pick, on_sent,
};

/* ---- owner thread ---- */
fp_session_hub *fp_hub_new(void (*wake_owner)(void *), void *user) {
    fp_session_hub *h = calloc(1, sizeof(*h));
    if (h && lock_init(&h->lock)) {
        free(h);
        h = NULL;
    }
    if (h) {
        h->refs = 1;
        h->wake = wake_owner;
        h->user = user;
    }
    return h;
}
int fp_hub_set_key(fp_session_hub *h, EVP_PKEY *key) {
    if (!key || EVP_PKEY_up_ref(key) != 1)
        return -1;
    lock(&h->lock);
    EVP_PKEY *old = h->key;
    h->key = key;
    unlock(&h->lock);
    EVP_PKEY_free(old);
    return 0;
}
void fp_hub_free(fp_session_hub *h) {
    if (!h)
        return;
    fp_hub_online(h, false);
    lock(&h->lock);
    h->wake = NULL;
    h->user = NULL;
    hub_unref(h);
}
/* Drop closed sessions the link no longer needs. */
static void hub_reap(fp_session_hub *h, bool all) {
    for (session **p = &h->sessions; *p;) {
        session *s = *p;
        if (s->state == FASTP2P_SESSION_CLOSED && !s->link && (all || !s->notify_events)) {
            *p = s->next;
            session_unref(s);
        } else {
            p = &s->next;
        }
    }
}
void fp_hub_online(fp_session_hub *h, bool online) {
    if (!h)
        return;
    lock(&h->lock);
    h->online = online;
    h->woken = false;
    if (online) {
        h->stop = false;
        unlock(&h->lock);
        return;
    }
    for (session *s = h->sessions; s; s = s->next) {
        session_detach(s, 0);
        mark_closed(s, FASTP2P_ECLOSED, "engine stopped");
    }
    for (fastp2p_listener *w = h->listeners; w; w = w->next) {
        w->closed = true;
        cond_all(&w->cond);
    }
    unlock(&h->lock);
    fp_hub_dispatch(h);
    lock(&h->lock);
    hub_reap(h, true);
    unlock(&h->lock);
}
bool fp_hub_stop_requested(fp_session_hub *h) {
    lock(&h->lock);
    bool stop = h->stop;
    unlock(&h->lock);
    return stop;
}
void fp_hub_request_stop(fp_session_hub *h) {
    lock(&h->lock);
    h->stop = true;
    wake(h);
    unlock(&h->lock);
}
void fp_hub_wake(fp_session_hub *h) {
    lock(&h->lock);
    wake(h);
    unlock(&h->lock);
}
static void begin(session *s, fp_session_link *l, uint64_t now) {
    if (link_count(l) >= LINK_SESSIONS) {
        mark_closed(s, FASTP2P_ELIMIT, "too many sessions with this peer");
        return;
    }
    uint8_t id = take_id(l, now);
    if (!id) /* All rest after use. Try again in the next step. */
        return;
    s->id = id;
    s->link = l;
    s->ctl_tx = stream_begin(s, NULL);
    if (s->hub->key && l->bound)
        key_call(s);
    else if (s->need_key)
        mark_closed(s, FASTP2P_EUNSUPPORTED, "this connection cannot carry a device key");
    else
        send_request(s);
}
void fp_hub_service(fp_session_hub *h, uint64_t now) {
    lock(&h->lock);
    h->woken = false;
    hub_reap(h, false);
    for (session *s = h->sessions; s; s = s->next) {
        if (s->state == FASTP2P_SESSION_CONNECTING && !s->link && !s->incoming) {
            fp_session_link *best = NULL;
            bool old = false;
            for (fp_session_link *l = h->links; l; l = l->next) {
                if (strcmp(l->peer, s->peer))
                    continue;
                int support = opq_session_support(l->q);
                if (support > 0 && (!best || l->created > best->created))
                    best = l;
                old |= support < 0;
            }
            if (best)
                begin(s, best, now);
            else if (old)
                mark_closed(s, FASTP2P_EUNSUPPORTED, "the peer has no session support");
        }
        if ((s->state == FASTP2P_SESSION_CONNECTING || s->state == FASTP2P_SESSION_PENDING) &&
            now >= s->deadline) {
            if (s->state == FASTP2P_SESSION_PENDING)
                mark_closed(s, FASTP2P_ETIMEDOUT, "not accepted in time");
            else
                mark_closed(s, FASTP2P_EUNREACH, "could not reach the peer directly");
        }
    }
    unlock(&h->lock);
}
void fp_hub_dispatch(fp_session_hub *h) {
    lock(&h->lock);
    while (h->notify_due) {
        session *s = h->sessions;
        while (s && !s->notify_events)
            s = s->next;
        if (!s) {
            h->notify_due = false;
            break;
        }
        unsigned events = s->notify_events;
        fastp2p_notify_fn call = s->notify;
        void *user = s->notify_user;
        s->notify_events = 0;
        if (!call)
            continue;
        s->notifying = true;
        ++s->refs;
        unlock(&h->lock);
        call(s, events, user);
        lock(&h->lock);
        s->notifying = false;
        cond_all(&s->cond);
        session_unref(s);
    }
    unlock(&h->lock);
}
bool fp_hub_wanted(fp_session_hub *h, unsigned *cursor, char peer[32]) {
    unsigned i = 0;
    bool found = false;
    lock(&h->lock);
    for (session *s = h->sessions; s; s = s->next) {
        if (s->link || s->incoming || s->state != FASTP2P_SESSION_CONNECTING || i++ < *cursor)
            continue;
        memcpy(peer, s->peer, 32);
        *cursor = i;
        found = true;
        break;
    }
    unlock(&h->lock);
    return found;
}
bool fp_hub_uses(fp_session_hub *h, const char *peer) {
    bool uses = false;
    lock(&h->lock);
    for (session *s = h->sessions; s && !uses; s = s->next)
        uses = (s->link || s->state != FASTP2P_SESSION_CLOSED) && !strcmp(s->peer, peer);
    unlock(&h->lock);
    return uses;
}
void fp_hub_fail(fp_session_hub *h, const char *peer, int code, const char *reason) {
    lock(&h->lock);
    for (session *s = h->sessions; s; s = s->next)
        if (!s->link && !s->incoming && s->state == FASTP2P_SESSION_CONNECTING && !strcmp(s->peer, peer))
            mark_closed(s, code, reason);
    unlock(&h->lock);
}
static void link_stats(fp_session_link *l, fastp2p_path_kind path) {
    opq_stats q;
    if (opq_get_stats(l->q, &q))
        return;
    fastp2p_session_stats *s = &l->stats;
    size_t max = opq_max_datagram(l->q);
    uint32_t efficient = max > DG_HEAD ? (uint32_t)(max - DG_HEAD) : 0;
    if (efficient > FASTP2P_DATAGRAM_MAX)
        efficient = FASTP2P_DATAGRAM_MAX;
    bool changed = s->path != path || s->datagram_efficient != efficient;
    if (s->path != path)
        ++s->path_epoch;
    s->path = path;
    s->transport = FASTP2P_TRANSPORT_QUIC;
    s->datagrams_native = 1;
    s->datagram_efficient = efficient;
    s->rtt_us = (uint32_t)(q.rtt_ns / 1000);
    s->rtt_min_us = (uint32_t)(q.rtt_min_ns / 1000);
    s->rtt_var_us = (uint32_t)(q.rtt_var_ns / 1000);
    s->delivery_rate_bps = q.delivery_bps;
    s->send_waiting_percent = q.waiting_percent;
    s->packets_sent = q.sent;
    s->packets_lost = q.lost;
    s->bytes_sent = q.bytes_sent;
    s->bytes_received = q.bytes_received;
    if (changed)
        for (session *x = l->hub->sessions; x; x = x->next)
            if (x->link == l)
                raise_event(x, FASTP2P_ON_PATH);
}
fp_session_link *fp_link_new(fp_session_hub *h, opq *q, const char *self, const char *peer, bool server) {
    fp_session_link *l = calloc(1, sizeof(*l));
    if (!l)
        return NULL;
    l->hub = h;
    l->q = q;
    l->server = server;
    l->created = mono();
    snprintf(l->peer, sizeof(l->peer), "%s", peer);
    snprintf(l->self, sizeof(l->self), "%s", self);
    l->bound = !opq_export(q, "EXPORTER-FastPeer-session", l->binding, sizeof(l->binding));
    if (opq_session_attach(q, &session_ops, l)) {
        free(l);
        return NULL;
    }
    lock(&h->lock);
    l->next = h->links;
    h->links = l;
    unlock(&h->lock);
    return l;
}
void fp_link_free(fp_session_link *l, const char *reason) {
    if (!l)
        return;
    fp_session_hub *h = l->hub;
    opq_session_detach(l->q);
    lock(&h->lock);
    for (session *s = h->sessions; s; s = s->next)
        if (s->link == l) {
            session_detach(s, 0);
            mark_closed(s, FASTP2P_EUNREACH, reason ? reason : "connection closed");
        }
    for (fp_session_link **p = &h->links; *p; p = &(*p)->next)
        if (*p == l) {
            *p = l->next;
            break;
        }
    while (l->streams)
        stream_free(l, l->streams);
    unlock(&h->lock);
    free(l->current);
    free(l);
}
bool fp_link_busy(fp_session_link *l) {
    if (!l)
        return false;
    lock(&l->hub->lock);
    bool busy = link_count(l) > 0;
    unlock(&l->hub->lock);
    return busy;
}
static void session_service(session *s, uint64_t now) {
    if (s->send_accept) {
        s->send_accept = false;
        (void)control(s, CTL_ACCEPT, NULL, 0);
    }
    announce(s);
    if (s->state != FASTP2P_SESSION_CLOSED)
        return;
    if (!s->remote_closed && now < s->linger_until && !flushed(s))
        return;
    if (!s->remote_closed && !s->close_sent) {
        close_message(s);
        s->close_sent = true;
    }
    session_detach(s, now);
}
void fp_link_service(fp_session_link *l, fastp2p_path_kind path, uint64_t now) {
    fp_session_hub *h = l->hub;
    lock(&h->lock);
    link_stats(l, path);
    for (session *s = h->sessions; s; s = s->next)
        if (s->link == l)
            session_service(s, now);
    /* The calls below may close a stream, but never from inside. */
    for (stream *t = l->streams, *next; t; t = next) {
        next = t->next;
        if (t->sending && t->sid < 0) {
            int64_t sid;
            if (!opq_open_stream(l->q, t, &sid))
                t->sid = sid;
        }
        if (t->abort && !t->aborted && t->sid >= 0) {
            t->aborted = true;
            opq_stream_abort(l->q, t->sid);
        }
        if (!t->sending && (t->credit >= CREDIT_STEP || (t->credit && !t->ch))) {
            opq_stream_credit(l->q, t->sid, t->credit);
            t->credit = 0;
        }
    }
    unlock(&h->lock);
}

/* ---- public ---- */
static bool service_valid(const char *s) {
    size_t n = s ? strlen(s) : 0;
    if (!n || n >= FASTP2P_SERVICE_MAX)
        return false;
    for (; *s; ++s)
        if (!((*s >= 'a' && *s <= 'z') || (*s >= '0' && *s <= '9') || *s == '.' || *s == '-'))
            return false;
    return true;
}
static uint64_t until(int timeout_ms) {
    return timeout_ms < 0 ? UINT64_MAX : mono() + (uint64_t)timeout_ms * MS;
}
/* False once the time is over. */
static bool wait_on(fp_session_hub *h, fp_cond *c, uint64_t end) {
    uint64_t now = end == UINT64_MAX ? 0 : mono();
    if (end != UINT64_MAX && now >= end)
        return false;
    cond_wait(c, &h->lock, end == UINT64_MAX ? UINT64_MAX : end - now);
    return true;
}
fp_session_hub *fp_client_hub(fastp2p_client *);

int fastp2p_session_connect(fastp2p_client *c, const fastp2p_connect_options *o, fastp2p_session **out) {
    if (out)
        *out = NULL;
    fp_session_hub *h = c ? fp_client_hub(c) : NULL;
    if (!h || !out || !o || o->struct_size < sizeof(*o) || !o->peer_node || !*o->peer_node ||
        strlen(o->peer_node) >= 32 || !service_valid(o->service) || (o->hello_size && !o->hello) ||
        (o->flags & ~(FASTP2P_CONNECT_NO_RELAY | FASTP2P_CONNECT_REQUIRE_KEY)))
        return FASTP2P_EINVAL;
    if (o->hello_size > FASTP2P_HELLO_MAX)
        return FASTP2P_EMSGSIZE;
    bool need = o->expected_key || (o->flags & FASTP2P_CONNECT_REQUIRE_KEY);
    lock(&h->lock);
    int rc = h->online && (h->key || !need) ? FASTP2P_OK : FASTP2P_ESTATE;
    session *s = rc ? NULL : session_new(h, o->peer_node, o->service);
    if (!rc && !s)
        rc = FASTP2P_ENOMEM;
    if (s) {
        if (o->hello_size)
            memcpy(s->hello, o->hello, o->hello_size);
        s->hello_size = o->hello_size;
        s->need_key = need;
        s->pinned = o->expected_key != NULL;
        if (s->pinned)
            memcpy(s->expected_key, o->expected_key, 32);
        s->deadline = mono() + (o->timeout_ms ? o->timeout_ms * MS : CONNECT_DEFAULT);
        ++s->refs;
        s->users = 1;
        *out = s;
        wake(h);
    }
    unlock(&h->lock);
    return rc;
}
int fastp2p_listen(fastp2p_client *c, const fastp2p_listen_options *o, fastp2p_listener **out) {
    if (out)
        *out = NULL;
    fp_session_hub *h = c ? fp_client_hub(c) : NULL;
    if (!h || !out || !o || o->struct_size < sizeof(*o) || !service_valid(o->service) ||
        o->backlog > BACKLOG_MAX || (o->flags & ~FASTP2P_LISTEN_REQUIRE_KEY))
        return FASTP2P_EINVAL;
    fastp2p_listener *w = calloc(1, sizeof(*w));
    if (!w)
        return FASTP2P_ENOMEM;
    lock(&h->lock);
    w->need_key = (o->flags & FASTP2P_LISTEN_REQUIRE_KEY) != 0;
    int rc = h->online && (h->key || !w->need_key) ? FASTP2P_OK : FASTP2P_ESTATE;
    for (fastp2p_listener *x = h->listeners; x && !rc; x = x->next)
        if (!x->closed && !strcmp(x->service, o->service))
            rc = FASTP2P_ESTATE;
    if (!rc) {
        w->hub = h;
        ++h->refs;
        w->refs = 1;
        w->backlog = o->backlog ? o->backlog : 8;
        strcpy(w->service, o->service);
        cond_init(&w->cond);
        w->next = h->listeners;
        h->listeners = w;
        *out = w;
    }
    unlock(&h->lock);
    if (rc)
        free(w);
    return rc;
}
static void listener_unref(fastp2p_listener *w) { /* unlocks */
    fp_session_hub *h = w->hub;
    if (--w->refs) {
        unlock(&h->lock);
        return;
    }
    cond_free(&w->cond);
    free(w);
    hub_unref(h);
}
int fastp2p_listener_next(fastp2p_listener *w, int timeout_ms, fastp2p_session **out) {
    if (out)
        *out = NULL;
    if (!w || !out)
        return FASTP2P_EINVAL;
    uint64_t end = until(timeout_ms);
    fp_session_hub *h = w->hub;
    int rc = FASTP2P_OK;
    lock(&h->lock);
    ++w->refs;
    for (;;) {
        while (w->count && !*out) {
            session *s = w->queue[0];
            memmove(w->queue, w->queue + 1, --w->count * sizeof(*w->queue));
            s->queued = false;
            if (s->state == FASTP2P_SESSION_PENDING) {
                s->users = 1; /* takes over the queue's reference */
                *out = s;
            } else {
                session_unref(s);
            }
        }
        if (*out)
            break;
        if (w->closed) {
            rc = FASTP2P_ECLOSED;
            break;
        }
        if (!wait_on(h, &w->cond, end)) {
            rc = FASTP2P_ETIMEDOUT;
            break;
        }
    }
    listener_unref(w);
    return rc;
}
void fastp2p_listener_release(fastp2p_listener *w) {
    if (!w)
        return;
    fp_session_hub *h = w->hub;
    lock(&h->lock);
    w->closed = true;
    cond_all(&w->cond);
    while (w->count) {
        session *s = w->queue[--w->count];
        s->queued = false;
        mark_closed(s, FASTP2P_EDENIED, "service not available");
        session_unref(s);
    }
    for (fastp2p_listener **p = &h->listeners; *p; p = &(*p)->next)
        if (*p == w) {
            *p = w->next;
            break;
        }
    wake(h);
    listener_unref(w);
}
int fastp2p_session_hello(fastp2p_session *s, void *buffer, size_t *size) {
    if (!s || !size || (!buffer && *size))
        return FASTP2P_EINVAL;
    lock(&s->hub->lock);
    size_t have = s->incoming ? s->hello_size : 0;
    int rc = have > *size ? FASTP2P_EMSGSIZE : FASTP2P_OK;
    if (!rc && have)
        memcpy(buffer, s->hello, have);
    *size = have;
    unlock(&s->hub->lock);
    return rc;
}
int fastp2p_session_accept(fastp2p_session *s) {
    if (!s)
        return FASTP2P_EINVAL;
    lock(&s->hub->lock);
    int rc = s->state == FASTP2P_SESSION_CLOSED ? FASTP2P_ECLOSED
           : !s->incoming || s->state != FASTP2P_SESSION_PENDING ? FASTP2P_ESTATE : FASTP2P_OK;
    if (!rc) {
        s->state = FASTP2P_SESSION_OPEN;
        s->send_accept = true;
        raise_event(s, FASTP2P_ON_OPEN);
        wake(s->hub);
    }
    unlock(&s->hub->lock);
    return rc;
}
int fastp2p_session_wait(fastp2p_session *s, unsigned mask, int timeout_ms) {
    const unsigned lasting = FASTP2P_ON_PENDING | FASTP2P_ON_OPEN | FASTP2P_ON_CLOSED;
    if (!s || !mask || mask > 63)
        return FASTP2P_EINVAL;
    uint64_t end = until(timeout_ms);
    int rc;
    mask |= FASTP2P_ON_CLOSED;
    lock(&s->hub->lock);
    while (!(rc = (int)(s->events & mask)))
        if (!wait_on(s->hub, &s->cond, end)) {
            rc = FASTP2P_ETIMEDOUT;
            break;
        }
    if (rc > 0)
        s->events &= ~((unsigned)rc & ~lasting);
    unlock(&s->hub->lock);
    return rc;
}
int fastp2p_session_set_notify(fastp2p_session *s, fastp2p_notify_fn fn, void *user) {
    if (!s)
        return FASTP2P_EINVAL;
    lock(&s->hub->lock);
    s->notify = fn;
    s->notify_user = user;
    s->notify_events = 0;
    if (fn && s->events) {
        s->notify_events = s->events;
        s->hub->notify_due = true;
        wake(s->hub);
    }
    while (!fn && s->notifying)
        cond_wait(&s->cond, &s->hub->lock, UINT64_MAX);
    unlock(&s->hub->lock);
    return FASTP2P_OK;
}
int fastp2p_session_get_info(fastp2p_session *s, fastp2p_session_info *out) {
    if (!s || !out || out->struct_size < sizeof(*out))
        return FASTP2P_EINVAL;
    size_t size = out->struct_size;
    lock(&s->hub->lock);
    memset(out, 0, sizeof(*out));
    out->struct_size = size;
    out->state = (fastp2p_session_state)s->state;
    out->incoming = s->incoming;
    strcpy(out->peer_node, s->peer);
    if (s->key_step == KEY_DONE) {
        out->key_status = s->pinned ? FASTP2P_KEY_PINNED : FASTP2P_KEY_PROVEN;
        memcpy(out->peer_key, s->peer_key, 32);
        strcpy(out->pairing_code, s->pairing_code);
    }
    strcpy(out->service, s->service);
    out->close_code = s->close_code;
    strcpy(out->close_reason, s->close_reason);
    unlock(&s->hub->lock);
    return FASTP2P_OK;
}
int fastp2p_session_get_stats(fastp2p_session *s, fastp2p_session_stats *out) {
    if (!s || !out || out->struct_size < sizeof(*out))
        return FASTP2P_EINVAL;
    size_t size = out->struct_size;
    lock(&s->hub->lock);
    if (s->link)
        *out = s->link->stats;
    else
        memset(out, 0, sizeof(*out));
    out->struct_size = size;
    unlock(&s->hub->lock);
    return FASTP2P_OK;
}
static void close_locked(session *s, int code, const char *reason, unsigned linger_ms) {
    if (s->state == FASTP2P_SESSION_CLOSED)
        return;
    s->linger_until = linger_ms ? mono() + linger_ms * MS : 0;
    for (unsigned i = 0; i < 256; ++i)
        if (s->channels[i])
            dq_clear(&s->channels[i]->out);
    mark_closed(s, code, reason);
    wake(s->hub);
}
int fastp2p_session_close(fastp2p_session *s, int code, const char *reason, unsigned linger_ms) {
    if (!s)
        return FASTP2P_EINVAL;
    lock(&s->hub->lock);
    close_locked(s, code, reason, linger_ms);
    unlock(&s->hub->lock);
    return FASTP2P_OK;
}
void fastp2p_session_retain(fastp2p_session *s) {
    if (!s)
        return;
    lock(&s->hub->lock);
    ++s->refs;
    ++s->users;
    unlock(&s->hub->lock);
}
void fastp2p_session_release(fastp2p_session *s) {
    if (!s)
        return;
    fp_session_hub *h = s->hub;
    lock(&h->lock);
    ++h->refs;
    if (!--s->users)
        close_locked(s, 0, "released", 0);
    session_unref(s);
    hub_unref(h);
}
int fastp2p_channel_open(fastp2p_session *s, const fastp2p_channel_options *o) {
    if (!s || !o || o->struct_size < sizeof(*o) || !o->id ||
        (o->kind != FASTP2P_CHANNEL_STREAM && o->kind != FASTP2P_CHANNEL_DATAGRAM) ||
        (unsigned)o->priority > FASTP2P_PRIORITY_BULK)
        return FASTP2P_EINVAL;
    bool dg = o->kind == FASTP2P_CHANNEL_DATAGRAM;
    int rc = FASTP2P_OK;
    lock(&s->hub->lock);
    channel *ch = s->state == FASTP2P_SESSION_CLOSED ? NULL : channel_get(s, o->id);
    if (!ch) {
        rc = s->state == FASTP2P_SESSION_CLOSED ? FASTP2P_ECLOSED : FASTP2P_ENOMEM;
    } else if (ch->kind) {
        rc = FASTP2P_ESTATE;
    } else {
        ch->kind = o->kind;
        ch->priority = o->priority;
        ch->send_limit = o->send_queue_bytes ? o->send_queue_bytes : dg ? 512u << 10 : 1u << 20;
        ch->recv_limit = o->recv_queue_bytes ? o->recv_queue_bytes : 2u << 20;
        ch->max_age_ms = dg ? o->max_age_ms : 0;
        check_kind(ch);
        rc = ch->error;
        wake(s->hub);
    }
    unlock(&s->hub->lock);
    return rc;
}
/* An open channel of the given kind, or NULL with *rc set. */
static channel *channel_use(session *s, uint8_t id, int kind, int *rc) {
    channel *ch = s->channels[id];
    *rc = !ch || ch->kind != kind ? FASTP2P_EINVAL : ch->error;
    return *rc ? NULL : ch;
}
int fastp2p_channel_finish(fastp2p_session *s, uint8_t id) {
    if (!s)
        return FASTP2P_EINVAL;
    lock(&s->hub->lock);
    channel *ch = s->channels[id];
    int rc = !ch || !ch->kind ? FASTP2P_EINVAL : s->state != FASTP2P_SESSION_OPEN ? FASTP2P_ESTATE : FASTP2P_OK;
    if (!rc && !ch->finished) {
        ch->finished = true;
        if (ch->kind == FASTP2P_CHANNEL_STREAM) {
            if (!ch->tx && s->link)
                ch->tx = stream_begin(s, ch);
            if (ch->tx)
                ch->tx->fin = true;
        } else {
            dq_clear(&ch->out);
            dq_clear(&ch->in);
        }
        cond_all(&ch->readable);
        cond_all(&ch->writable);
        wake(s->hub);
    }
    unlock(&s->hub->lock);
    return rc;
}
int fastp2p_datagram_send(fastp2p_session *s, uint8_t id, const fastp2p_slice *p, size_t count, size_t *queued) {
    size_t done = 0;
    int rc;
    if (queued)
        *queued = 0;
    if (!s || !p || !count)
        return FASTP2P_EINVAL;
    lock(&s->hub->lock);
    channel *ch = channel_use(s, id, FASTP2P_CHANNEL_DATAGRAM, &rc);
    if (ch && (s->state == FASTP2P_SESSION_CLOSED || ch->finished))
        rc = FASTP2P_ECLOSED;
    else if (ch && s->state != FASTP2P_SESSION_OPEN)
        rc = FASTP2P_ESTATE;
    uint64_t now = mono();
    for (; !rc && done < count; ++done) {
        const fastp2p_slice *x = &p[done];
        if ((x->head_size && !x->head) || (x->body_size && !x->body)) {
            rc = FASTP2P_EINVAL;
        } else if (x->head_size > FASTP2P_DATAGRAM_MAX || x->body_size > FASTP2P_DATAGRAM_MAX - x->head_size ||
                   !(x->head_size + x->body_size)) {
            rc = FASTP2P_EMSGSIZE;
        } else if (ch->out.count >= DGRAM_COUNT_MAX ||
                   ch->out.bytes + x->head_size + x->body_size > ch->send_limit) {
            ch->want_room = true;
            rc = FASTP2P_EAGAIN;
        } else {
            dgram *d = malloc(sizeof(*d) + x->head_size + x->body_size);
            if (!d) {
                rc = FASTP2P_ENOMEM;
            } else {
                d->at = now;
                d->size = x->head_size + x->body_size;
                if (x->head_size)
                    memcpy(d->data, x->head, x->head_size);
                if (x->body_size)
                    memcpy(d->data + x->head_size, x->body, x->body_size);
                dq_push(&ch->out, d);
            }
        }
        if (rc)
            break;
    }
    if (done)
        wake(s->hub);
    unlock(&s->hub->lock);
    if (queued)
        *queued = done;
    return rc;
}
int fastp2p_datagram_discard(fastp2p_session *s, uint8_t id) {
    int rc;
    if (!s)
        return FASTP2P_EINVAL;
    lock(&s->hub->lock);
    channel *ch = channel_use(s, id, FASTP2P_CHANNEL_DATAGRAM, &rc);
    if (ch) {
        rc = (int)dq_clear(&ch->out);
        ch->discarded += (unsigned)rc;
        room(s, ch, 0);
    }
    unlock(&s->hub->lock);
    return rc;
}
int fastp2p_datagram_recv(fastp2p_session *s, uint8_t id, fastp2p_datagram *p, size_t count, int timeout_ms) {
    if (!s || !p || !count)
        return FASTP2P_EINVAL;
    for (size_t i = 0; i < count; ++i)
        if (!p[i].data || p[i].capacity < FASTP2P_DATAGRAM_MAX)
            return FASTP2P_EMSGSIZE;
    uint64_t end = until(timeout_ms);
    int rc;
    lock(&s->hub->lock);
    channel *ch = channel_use(s, id, FASTP2P_CHANNEL_DATAGRAM, &rc);
    while (ch && !ch->in.head && !rc) {
        rc = ch->error ? ch->error : s->state == FASTP2P_SESSION_CLOSED || ch->finished ? FASTP2P_ECLOSED : 0;
        if (!rc && !wait_on(s->hub, &ch->readable, end))
            rc = timeout_ms ? FASTP2P_ETIMEDOUT : FASTP2P_EAGAIN;
    }
    if (ch && ch->in.head) {
        for (rc = 0; (size_t)rc < count && rc < 0x7fffffff && ch->in.head; ++rc) {
            dgram *d = dq_pop(&ch->in);
            memcpy(p[rc].data, d->data, d->size);
            p[rc].size = d->size;
            p[rc].received_us = d->at / 1000;
            free(d);
        }
    }
    unlock(&s->hub->lock);
    return rc;
}
int fastp2p_stream_write(fastp2p_session *s, uint8_t id, const void *data, size_t size, size_t *done, int timeout_ms) {
    size_t put = 0;
    int rc;
    if (done)
        *done = 0;
    if (!s || (size && !data))
        return FASTP2P_EINVAL;
    uint64_t end = until(timeout_ms);
    lock(&s->hub->lock);
    channel *ch = channel_use(s, id, FASTP2P_CHANNEL_STREAM, &rc);
    while (!rc && put < size) {
        if (ch->error || s->state == FASTP2P_SESSION_CLOSED || ch->finished) {
            rc = ch->error ? ch->error : FASTP2P_ECLOSED;
            break;
        }
        if (s->state != FASTP2P_SESSION_OPEN || !s->link) {
            rc = FASTP2P_ESTATE;
            break;
        }
        if (!ch->tx && !(ch->tx = stream_begin(s, ch))) {
            rc = FASTP2P_ENOMEM;
            break;
        }
        uint64_t used = ch->tx->end - ch->tx->acked;
        if (used >= ch->send_limit) {
            ch->want_room = true;
            if (!wait_on(s->hub, &ch->writable, end))
                rc = timeout_ms ? FASTP2P_ETIMEDOUT : FASTP2P_EAGAIN;
            continue;
        }
        size_t n = size - put;
        if (n > ch->send_limit - used)
            n = (size_t)(ch->send_limit - used);
        if (n > CHUNK_MAX)
            n = CHUNK_MAX;
        if (stream_put(ch->tx, (const uint8_t *)data + put, n)) {
            rc = FASTP2P_ENOMEM;
            break;
        }
        put += n;
        ch->sent += n;
        wake(s->hub);
    }
    unlock(&s->hub->lock);
    if (done)
        *done = put;
    return rc;
}
int fastp2p_stream_read(fastp2p_session *s, uint8_t id, void *data, size_t capacity, size_t *done, int timeout_ms) {
    size_t got = 0;
    int rc;
    if (done)
        *done = 0;
    if (!s || !data || !capacity)
        return FASTP2P_EINVAL;
    uint64_t end = until(timeout_ms);
    lock(&s->hub->lock);
    channel *ch = channel_use(s, id, FASTP2P_CHANNEL_STREAM, &rc);
    while (!rc && !ch->rx_head) {
        rc = ch->error ? ch->error : ch->peer_fin || s->state == FASTP2P_SESSION_CLOSED ? FASTP2P_ECLOSED : 0;
        if (!rc && !wait_on(s->hub, &ch->readable, end))
            rc = timeout_ms ? FASTP2P_ETIMEDOUT : FASTP2P_EAGAIN;
    }
    while (!rc && got < capacity && ch->rx_head) {
        chunk *c = ch->rx_head;
        size_t n = c->size - c->taken < capacity - got ? c->size - c->taken : capacity - got;
        memcpy((uint8_t *)data + got, c->data + c->taken, n);
        c->taken += n;
        got += n;
        if (c->taken == c->size) {
            ch->rx_head = c->next;
            if (!ch->rx_head)
                ch->rx_tail = NULL;
            free(c);
        }
    }
    if (got) {
        ch->rx_bytes -= (uint32_t)got;
        if (ch->rx) {
            ch->rx->credit += got;
            if (ch->rx->credit >= CREDIT_STEP)
                wake(s->hub);
        }
    }
    unlock(&s->hub->lock);
    if (done)
        *done = got;
    return rc;
}
int fastp2p_channel_get_stats(fastp2p_session *s, uint8_t id, fastp2p_channel_stats *out) {
    if (!s || !out || out->struct_size < sizeof(*out))
        return FASTP2P_EINVAL;
    size_t size = out->struct_size;
    lock(&s->hub->lock);
    channel *ch = s->channels[id];
    int rc = ch && ch->kind ? FASTP2P_OK : FASTP2P_EINVAL;
    if (!rc) {
        bool dg = ch->kind == FASTP2P_CHANNEL_DATAGRAM;
        *out = (fastp2p_channel_stats){
            .struct_size = size,
            .send_queued_bytes = dg ? ch->out.bytes : ch->tx ? (uint32_t)(ch->tx->end - ch->tx->acked) : 0,
            .recv_queued_bytes = dg ? ch->in.bytes : ch->rx_bytes,
            .sent = ch->sent, .received = ch->received, .expired = ch->expired,
            .discarded = ch->discarded, .recv_dropped = ch->recv_dropped, .split = ch->split,
        };
    }
    unlock(&s->hub->lock);
    return rc;
}
const char *fastp2p_strerror(int code) {
    switch (code) {
    case FASTP2P_OK: return "ok";
    case FASTP2P_EINVAL: return "invalid argument";
    case FASTP2P_ENOMEM: return "out of memory";
    case FASTP2P_ESTATE: return "not possible in this state";
    case FASTP2P_EIO: return "transport error";
    case FASTP2P_ELIMIT: return "limit reached";
    case FASTP2P_EAGAIN: return "would block";
    case FASTP2P_ETIMEDOUT: return "timed out";
    case FASTP2P_EMSGSIZE: return "invalid size";
    case FASTP2P_ECLOSED: return "closed";
    case FASTP2P_EDENIED: return "denied";
    case FASTP2P_EUNSUPPORTED: return "not supported by the peer or path";
    case FASTP2P_EKEY: return "peer key mismatch";
    case FASTP2P_EUNREACH: return "peer unreachable";
    default: return code > 0 ? "application code" : "unknown error";
    }
}
