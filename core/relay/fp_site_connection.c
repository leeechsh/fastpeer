#include "fp_site_connection.h"
#include "fp_site_window.h"
#include "wire.h"
#include "fp_site_auth.h"
#include <stdlib.h>
#ifdef __linux__
#include <unistd.h>
#endif
#include <string.h>

#define SECOND UINT64_C(1000000000)
enum { CHANNELS = 32, QUEUE = FP_SITE_QUEUE_DATA + 16, BURST = 64 };

typedef struct {
    uint64_t remote, session, scope, next_check, sent_at, smoothed, busy_until;
    fp_peer *peer;
    fp_crypto *crypto;
    fp_site_receive receive;
    void *user;
    fp_peer_link active, pending;
    uint8_t challenge[32];
    bool initial_probe_seen;
} channel;

typedef struct {
    channel *owner;
    size_t len, offset;
    uint16_t kind;
    uint8_t bytes[FP_SITE_MESSAGE];
} outbound;

struct fp_site_connection {
    CURLM *multi;
    CURL *ws;
    curl_socket_t socket;
    fp_site_state state;
    uint64_t local, epoch, retry, deadline, ping_at, pong_by, stable_at;
    unsigned failures;
    uint8_t ping[8], rx[FP_SITE_MESSAGE];
    size_t used;
    channel peers[CHANNELS];
    outbound queue[QUEUE];
    unsigned first, count;
    fp_site_stats stats;
    fp_site_window window;
    bool paused;
    char *url, *ca, *cert, *key;
    fp_site_identity *identity;
    uint8_t proof[FP_AUTH_MAX];
    size_t proof_len, proof_sent;
};

static char *copy_text(const char *s) {
    size_t n = strlen(s) + 1;
    char *p = malloc(n);
    if (p)
        memcpy(p, s, n);
    return p;
}

static bool valid_url(const char *url) {
    if (!url || strncmp(url, "wss://", 6) || strpbrk(url, "@?#\\ \t\r\n"))
        return false;
    const char *path = strchr(url + 6, '/');
    return path && path > url + 6 && strlen(url) <= 512 &&
           (!strcmp(path, "/v1/relay") || !strcmp(path, "/fastpeer/"));
}

static fp_site_connection *create_site(CURLM *multi, const fp_site_config *cfg, EVP_PKEY *key,
                                       const uint8_t *ticket, size_t size) {
    if (!multi || !cfg || !valid_url(cfg->url))
        return NULL;
    if (key) {
        if (strcmp(strchr(cfg->url + 6, '/'), "/fastpeer/"))
            return NULL;
    } else if (!cfg->ca || !*cfg->ca || !cfg->cert || !*cfg->cert || !cfg->key || !*cfg->key)
        return NULL;
#ifdef _WIN32
    const curl_version_info_data *v = curl_version_info(CURLVERSION_NOW);
    if (v && v->ssl_version && strstr(v->ssl_version, "Schannel"))
        return NULL; /* A disabled site must not break the legacy gateway. */
#endif
    fp_site_connection *s = calloc(1, sizeof(*s));
    if (!s)
        return NULL;
    fp_site_window_reset(&s->window);
    s->multi = multi;
    s->socket = CURL_SOCKET_BAD;
    s->url = copy_text(cfg->url);
    if (cfg->ca && *cfg->ca)
        s->ca = copy_text(cfg->ca);
    if (!key) {
        s->cert = copy_text(cfg->cert);
        s->key = copy_text(cfg->key);
    }
    if (!s->url || (cfg->ca && *cfg->ca && !s->ca) || (!key && (!s->cert || !s->key))) {
        fp_site_destroy(s);
        return NULL;
    }
    if (!strcmp(strchr(s->url + 6, '/'), "/fastpeer/")) {
        s->identity = key ? fp_site_ticket(key, ticket, size) : fp_site_identity_load(s->cert, s->key);
        if (!s->identity) {
            fp_site_destroy(s);
            return NULL;
        }
    }
    return s;
}

fp_site_connection *fp_site_create(CURLM *multi, const fp_site_config *cfg) {
    return create_site(multi, cfg, NULL, NULL, 0);
}

fp_site_connection *fp_site_create_auto(CURLM *multi, const fp_site_config *cfg, EVP_PKEY *key,
                                        const uint8_t *ticket, size_t size) {
    return key ? create_site(multi, cfg, key, ticket, size) : NULL;
}

bool fp_site_renew(fp_site_connection *s, EVP_PKEY *key, const uint8_t *ticket, size_t size) {
    if (!s || s->cert || s->count >= QUEUE)
        return false;
    fp_site_identity *id = fp_site_ticket(key, ticket, size);
    if (!id)
        return false;
    fp_site_identity_free(s->identity);
    s->identity = id;
    if (s->state == FP_SITE_READY) {
        /* Keep even partially sent frames in order. Destination zero is reserved. */
        outbound *f = &s->queue[(s->first + s->count++) % QUEUE];
        *f = (outbound){.len = 8 + size};
        memcpy(f->bytes + 8, ticket, size);
    }
    return true;
}

fp_site_state fp_site_status(const fp_site_connection *s) {
    return s ? s->state : FP_SITE_WAIT;
}

uint64_t fp_site_epoch(const fp_site_connection *s) {
    return s && s->state == FP_SITE_READY ? s->epoch : 0;
}

bool fp_site_authority(const fp_site_connection *s, char *out, size_t capacity) {
    if (!s || !out || !valid_url(s->url))
        return false;
    const char *start = s->url + 6;
    size_t n = strcspn(start, "/");
    if (n > 4 && !memcmp(start + n - 4, ":443", 4))
        n -= 4;
    if (!n || n >= capacity)
        return false;
    memcpy(out, start, n);
    out[n] = 0;
    return true;
}

bool fp_site_matches_url(const fp_site_connection *s, const uint8_t *url, size_t len) {
    return s && url && strlen(s->url) == len && !memcmp(s->url, url, len);
}

bool fp_site_client_cert(const fp_site_connection *s, CURL *control) {
    return s && control && curl_easy_setopt(control, CURLOPT_SSLCERT, s->cert) == CURLE_OK &&
           curl_easy_setopt(control, CURLOPT_SSLKEY, s->key) == CURLE_OK;
}

static void invalidate(channel *p) {
    if (p->peer) {
        fp_peer_drop(p->peer, p->active);
        fp_peer_drop(p->peer, p->pending);
    }
    p->active = p->pending = (fp_peer_link){0};
    p->busy_until = p->sent_at = p->smoothed = p->next_check = 0;
    p->initial_probe_seen = false;
}

static void release(fp_site_connection *s) {
    if (s->ws) {
        curl_multi_remove_handle(s->multi, s->ws);
        curl_easy_cleanup(s->ws);
        s->ws = NULL;
    }
    s->socket = CURL_SOCKET_BAD;
    s->state = FP_SITE_WAIT;
    s->proof_len = s->proof_sent = 0;
    s->stats.discarded += s->count;
    fp_site_window_reset(&s->window);
    s->paused = false;
    s->used = s->first = s->count = 0;
    s->pong_by = 0;
    for (int i = 0; i < CHANNELS; ++i)
        invalidate(&s->peers[i]);
}

void fp_site_suspend(fp_site_connection *s) {
    if (s)
        release(s);
}

void fp_site_destroy(fp_site_connection *s) {
    if (!s)
        return;
    release(s);
    fp_site_identity_free(s->identity);
    free(s->url);
    free(s->ca);
    free(s->cert);
    free(s->key);
    free(s);
}

static void retry(fp_site_connection *s, uint64_t now) {
    release(s);
    uint32_t jitter;
    fp_random(&jitter, sizeof(jitter));
    s->retry = now + (SECOND << s->failures) + jitter % (SECOND / 2);
    if (s->failures < 5)
        ++s->failures;
}

static bool dial(fp_site_connection *s, uint64_t now) {
    s->ws = curl_easy_init();
    if (!s->ws)
        return false;
#define OPTION(name, value) do { \
    if (curl_easy_setopt(s->ws, CURLOPT_##name, value) != CURLE_OK) return false; \
} while (0)
    OPTION(URL, s->url);
    OPTION(PROTOCOLS_STR, "wss");
    OPTION(CONNECT_ONLY, 2L);
    OPTION(NOSIGNAL, 1L);
    OPTION(PROXY, "");
    OPTION(CONNECTTIMEOUT_MS, 10000L);
    OPTION(TIMEOUT_MS, 15000L);
    OPTION(SSL_VERIFYPEER, 1L);
    OPTION(SSL_VERIFYHOST, 2L);
    OPTION(SSLVERSION, (long)CURL_SSLVERSION_TLSv1_3);
    if (s->ca) {
        OPTION(CAINFO, s->ca);
    } else {
#if defined(__linux__)
        const char *paths[] = {"/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt",
                               "/etc/ssl/cert.pem", "/etc/ssl/certs/ca-bundle.crt", NULL};
        for (int i = 0; paths[i]; ++i)
            if (!access(paths[i], R_OK)) {
                OPTION(CAINFO, paths[i]);
                break;
            }
#elif defined(_WIN32) || defined(__APPLE__)
        OPTION(SSL_OPTIONS, (long)CURLSSLOPT_NATIVE_CA);
#endif
    }
    if (!s->identity && !fp_site_client_cert(s, s->ws))
        return false;
#undef OPTION
    if (curl_multi_add_handle(s->multi, s->ws) != CURLM_OK)
        return false;
    s->state = FP_SITE_CONNECTING;
    s->deadline = now + 15 * SECOND;
    return true;
}

bool fp_site_done(fp_site_connection *s, const CURLMsg *m, uint64_t now) {
    if (!s || !s->ws || m->msg != CURLMSG_DONE || m->easy_handle != s->ws)
        return false;
    if (m->data.result != CURLE_OK ||
        curl_easy_getinfo(s->ws, CURLINFO_ACTIVESOCKET, &s->socket) != CURLE_OK ||
        s->socket == CURL_SOCKET_BAD) {
        retry(s, now);
    } else {
        s->state = FP_SITE_REGISTERING;
        s->deadline = now + 5 * SECOND;
    }
    return true;
}

bool fp_site_waitfd(const fp_site_connection *s, struct curl_waitfd *fd) {
    if (!s || s->socket == CURL_SOCKET_BAD)
        return false;
    *fd = (struct curl_waitfd){.fd = s->socket,
        .events = (short)(CURL_WAIT_POLLIN | ((s->count || s->proof_sent < s->proof_len) ? CURL_WAIT_POLLOUT : 0))};
    return true;
}

static channel *lookup(fp_site_connection *s, uint64_t remote) {
    for (int i = 0; i < CHANNELS; ++i)
        if (s->peers[i].remote == remote)
            return &s->peers[i];
    return NULL;
}

static bool authorized(const channel *p, uint64_t now) {
    return p && p->peer && p->scope == p->peer->paths.scope &&
           now < p->peer->authorized_until && !p->crypto->broken;
}

bool fp_site_attach(fp_site_connection *s, uint64_t remote, uint64_t session,
                    fp_peer *peer, fp_crypto *crypto, fp_site_receive receive, void *user) {
    if (!s || !remote || s->local == remote || !session || !peer || !peer->paths.scope ||
        !crypto || crypto->broken || !receive || lookup(s, remote))
        return false;
    for (int i = 0; i < CHANNELS; ++i)
        if (s->peers[i].peer == peer || s->peers[i].crypto == crypto)
            return false;
    channel *p = lookup(s, 0);
    if (!p)
        return false;
    *p = (channel){.remote = remote, .session = session, .scope = peer->paths.scope,
                   .peer = peer, .crypto = crypto, .receive = receive, .user = user};
    return true;
}

void fp_site_detach(fp_site_connection *s, uint64_t remote) {
    channel *p = s && remote ? lookup(s, remote) : NULL;
    if (!p)
        return;
    for (unsigned i = 0; i < s->count; ++i) {
        outbound *f = &s->queue[(s->first + i) % QUEUE];
        if (f->owner == p)
            f->owner = NULL;
    }
    invalidate(p);
    *p = (channel){0};
}

fp_site_stats fp_site_queue_stats(const fp_site_connection *s) {
    fp_site_stats stats = s ? s->stats : (fp_site_stats){0};
    stats.depth = s ? s->count : 0;
    stats.high = s ? s->window.high : 0;
    stats.low = stats.high / 2;
    return stats;
}

bool fp_site_backpressured(const fp_site_connection *s) {
    return s && s->paused;
}

static void update_pressure(fp_site_connection *s) {
    if (!s->paused && s->count >= s->window.high) {
        s->paused = true;
        ++s->stats.pauses;
    } else if (s->paused && s->count <= s->window.high / 2) {
        s->paused = false;
    }
}

static bool enqueue(fp_site_connection *s, channel *p, uint16_t kind,
                    const uint8_t *data, size_t len) {
    if (s->count >= (kind == FP_SITE_DATA ? FP_SITE_QUEUE_DATA : QUEUE)) {
        ++s->stats.full;
        return false;
    }
    outbound *f = &s->queue[(s->first + s->count) % QUEUE];
    if (fp_site_seal(p->crypto, p->remote, p->session, kind, data, len, f->bytes,
                     sizeof(f->bytes), &f->len)) {
        ++s->stats.seal_failed;
        return false;
    }
    f->offset = 0;
    f->owner = p;
    f->kind = kind;
    ++s->count;
    if (s->count > s->stats.peak)
        s->stats.peak = s->count;
    update_pressure(s);
    return true;
}

static bool selected(channel *p, uint64_t now) {
    return fp_peer_accepts(p->peer, p->active, now) &&
           fp_peer_select(p->peer, now).ref.kind == FP_PATH_SITE;
}

unsigned fp_site_rtt_ms(fp_site_connection *s, uint64_t remote, uint64_t now) {
    channel *p = s && remote ? lookup(s, remote) : NULL;
    if (!authorized(p, now) || !selected(p, now))
        return 0;
    return (unsigned)((p->smoothed + 999999) / 1000000);
}

static void note_traffic(channel *p, uint64_t now) {
    if (now >= p->busy_until && !p->pending.binding)
        p->next_check = now;
    p->busy_until = now + 2 * SECOND;
}

bool fp_site_send(fp_site_connection *s, uint64_t remote, const uint8_t *packet,
                  size_t len, uint64_t now) {
    channel *p = s && remote ? lookup(s, remote) : NULL;
    if (!authorized(p, now) || s->state != FP_SITE_READY || !selected(p, now)) {
        if (s)
            ++s->stats.rejected;
        return false;
    }
    note_traffic(p, now);
    return enqueue(s, p, FP_SITE_DATA, packet, len);
}

static void probe(fp_site_connection *s, channel *p, uint64_t now) {
    if (!authorized(p, now)) {
        invalidate(p);
        return;
    }
    /* An active flow should not spend the entire idle lease on a silent
     * connection. Keep the pending challenge for recovery, including WANs
     * with an RTT above the normal probe interval. */
    if (now < p->busy_until && p->active.binding && p->pending.binding) {
        uint64_t deadline = 4 * p->smoothed + SECOND / 10;
        if (deadline < SECOND / 2)
            deadline = SECOND / 2;
        if (now >= p->sent_at + deadline) {
            fp_peer_drop(p->peer, p->active);
            p->active = (fp_peer_link){0};
        }
    }
    if (now < p->next_check || s->count == QUEUE)
        return;
    uint64_t generation = p->peer->paths.slots[FP_PATH_SITE].latest + 1;
    fp_peer_link link = {{p->scope, generation, FP_PATH_SITE}, s->epoch};
    if (!fp_peer_begin(p->peer, link, now, now + 3 * SECOND))
        return;
    p->pending = link;
    p->sent_at = now;
    p->next_check = now + 3 * SECOND;
    fp_random(p->challenge, sizeof(p->challenge));
    if (!enqueue(s, p, FP_SITE_PROBE, p->challenge, sizeof(p->challenge))) {
        fp_peer_drop(p->peer, link);
        p->pending = (fp_peer_link){0};
        p->next_check = now + SECOND / 5;
    }
}

static bool dispatch(fp_site_connection *s, const uint8_t *msg, size_t n, uint64_t now) {
    if (s->state == FP_SITE_REGISTERING) {
        if (s->identity) {
            if (!s->proof_len) {
                s->proof_len = fp_site_proof(s->identity, s->url, msg, n, s->proof);
                return s->proof_len != 0;
            }
            if (s->proof_sent < s->proof_len)
                return false;
        }
        if (n != 8 || op_u64(msg) != s->local || s->epoch == UINT64_MAX)
            return false;
        ++s->epoch;
        s->state = FP_SITE_READY;
        s->ping_at = now + 15 * SECOND;
        s->stable_at = now + 30 * SECOND;
        return true;
    }
    if (n <= FP_SITE_OVERHEAD)
        return false;
    channel *p = lookup(s, op_u64(msg));
    if (!authorized(p, now))
        return true;
    uint8_t plain[FP_SITE_MAX];
    size_t len;
    uint16_t kind;
    int rc = fp_site_open(p->crypto, p->remote, p->session, msg, n, &kind,
                          plain, sizeof(plain), &len);
    if (rc) {
        if (rc == -2)
            invalidate(p);
        return true;
    }
    if (kind == FP_SITE_PROBE && len == sizeof(p->challenge)) {
        /* The outstanding challenge may predate the peer's grant or WSS
         * reconnect. Send a new challenge before replying so our proof
         * returns ahead of the peer's first data. Once per unverified
         * interval, otherwise simultaneous challenges could loop. */
        if (!p->initial_probe_seen && !fp_peer_accepts(p->peer, p->active, now)) {
            if (s->count > QUEUE - 2)
                return true;
            p->initial_probe_seen = true;
            p->next_check = 0;
            probe(s, p, now);
        }
        enqueue(s, p, FP_SITE_REPLY, plain, len);
    } else if (kind == FP_SITE_REPLY && len == sizeof(p->challenge) &&
               fp_equal(plain, p->challenge, len)) {
        fp_peer_link ingress = {p->pending.ref, s->epoch};
        if (fp_peer_confirm(p->peer, p->pending, ingress, now, now + 3 * SECOND)) {
            uint64_t sample = now > p->sent_at ? now - p->sent_at : 1;
            /* A queued reply after a stall must not bias several seconds of
             * fresh measurements. The gateway separately damps switchback. */
            p->smoothed = p->smoothed ? (p->smoothed + sample) / 2 : sample;
            p->initial_probe_seen = false;
            p->active = p->pending;
            p->pending = (fp_peer_link){0};
            p->next_check = now + (now < p->busy_until ? SECOND / 5 : SECOND);
        }
    } else if (kind == FP_SITE_DATA && fp_peer_accepts(p->peer, p->active, now)) {
        note_traffic(p, now);
        s->stats.rx_bytes += len;
        p->receive(p->user, p->remote, plain, len);
    }
    return true;
}

static bool read_frames(fp_site_connection *s, uint64_t now) {
    for (int i = 0; i < BURST; ++i) {
        uint8_t buf[FP_SITE_MESSAGE];
        size_t n = 0;
#if LIBCURL_VERSION_NUM >= 0x080200
        const struct curl_ws_frame *meta = NULL;
#else
        struct curl_ws_frame *meta = NULL;
#endif
        CURLcode rc = curl_ws_recv(s->ws, buf, sizeof(buf), &n, &meta);
        if (rc == CURLE_AGAIN)
            break;
        if (rc != CURLE_OK || !meta || (meta->flags & CURLWS_CLOSE))
            return false;
        if (meta->flags & CURLWS_PONG) {
            if (n == sizeof(s->ping) && !meta->bytesleft && fp_equal(buf, s->ping, n))
                s->pong_by = 0;
            continue;
        }
        if (meta->flags & CURLWS_PING)
            continue; /* libcurl automatically replies. */
        if (!(meta->flags & CURLWS_BINARY) || n > sizeof(s->rx) - s->used)
            return false;
        memcpy(s->rx + s->used, buf, n);
        s->used += n;
        if (!meta->bytesleft && !(meta->flags & CURLWS_CONT)) {
            if (!dispatch(s, s->rx, s->used, now))
                return false;
            s->used = 0;
        }
    }
    return true;
}

static bool write_proof(fp_site_connection *s) {
    size_t sent = 0, left = s->proof_len - s->proof_sent;
    CURLcode rc = curl_ws_send(s->ws, s->proof + s->proof_sent, left, &sent,
                               s->proof_sent ? 0 : (curl_off_t)s->proof_len,
                               CURLWS_BINARY | CURLWS_OFFSET);
    if (sent > left || (rc != CURLE_OK && rc != CURLE_AGAIN))
        return false;
    s->proof_sent += sent;
    return true;
}

static bool write_frames(fp_site_connection *s, uint64_t now) {
    unsigned completed = 0;
    bool blocked = false;
    for (int i = 0; i < BURST && s->count; ++i) {
        outbound *f = &s->queue[s->first];
        if (f->kind && (!authorized(f->owner, now) ||
            (f->kind == FP_SITE_DATA && !f->offset && !selected(f->owner, now)))) {
            /* A partially written frame cannot be removed from a WS stream. */
            if (f->offset)
                return false;
            ++s->stats.discarded;
        } else {
            size_t sent = 0, left = f->len - f->offset;
            CURLcode rc = curl_ws_send(s->ws, f->bytes + f->offset, left, &sent,
                                       f->offset ? 0 : (curl_off_t)f->len,
                                       CURLWS_BINARY | CURLWS_OFFSET);
            if (sent > left || (rc != CURLE_OK && rc != CURLE_AGAIN))
                return false;
            f->offset += sent;
            if (sent != left) {
                blocked = f->kind == FP_SITE_DATA;
                break;
            }
            if (f->kind == FP_SITE_DATA) {
                s->stats.tx_bytes += f->len - FP_SITE_OVERHEAD;
                ++completed;
            }
        }
        s->first = (s->first + 1) % QUEUE;
        --s->count;
    }
    unsigned high = s->window.high;
    fp_site_window_note(&s->window, now, completed, blocked);
    if (s->window.high < high)
        ++s->stats.window_cuts;
    update_pressure(s);
    return true;
}

static bool heartbeat(fp_site_connection *s, uint64_t now) {
    if (s->pong_by)
        return now < s->pong_by;
    if (now < s->ping_at)
        return true;
    if (now >= s->ping_at + 10 * SECOND)
        return false;
    if (s->count && s->queue[s->first].offset)
        return true;
    fp_random(s->ping, sizeof(s->ping));
    size_t sent = 0;
    CURLcode rc = curl_ws_send(s->ws, s->ping, sizeof(s->ping), &sent, 0, CURLWS_PING);
    if (rc == CURLE_AGAIN && !sent)
        return true;
    if (rc != CURLE_OK || sent != sizeof(s->ping))
        return false;
    s->ping_at = now + 15 * SECOND;
    s->pong_by = now + 10 * SECOND;
    return true;
}

void fp_site_step(fp_site_connection *s, uint64_t local_id, uint64_t now) {
    if (!s)
        return;
    if (s->local && s->local != local_id) {
        release(s);
        memset(s->peers, 0, sizeof(s->peers));
    }
    s->local = local_id;
    if (!local_id)
        return;
    if (s->state == FP_SITE_WAIT) {
        if (now >= s->retry && !dial(s, now))
            retry(s, now);
        return;
    }
    if (s->state != FP_SITE_READY && now >= s->deadline) {
        retry(s, now);
        return;
    }
    if (s->state == FP_SITE_CONNECTING)
        return;
    if (!read_frames(s, now)) {
        retry(s, now);
        return;
    }
    if (s->state == FP_SITE_REGISTERING && s->proof_sent < s->proof_len) {
        if (!write_proof(s))
            retry(s, now);
        return;
    }
    if (s->state != FP_SITE_READY)
        return;
    if (now >= s->stable_at)
        s->failures = 0;
    for (int i = 0; i < CHANNELS; ++i)
        if (s->peers[i].peer)
            probe(s, &s->peers[i], now);
    if (!heartbeat(s, now) || !write_frames(s, now))
        retry(s, now);
}
