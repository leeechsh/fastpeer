#include "fp_site_mesh.h"
#include "wire.h"
#include <openssl/crypto.h>
#include <openssl/hmac.h>
#include <stdlib.h>
#include <string.h>

#define SECOND UINT64_C(1000000000)
enum { GRANT = 56 };

typedef struct {
    fp_crypto crypto;
    fp_peer peer;
    bool attached;
} lane;

typedef struct {
    fp_peer_grant grant;
    uint8_t probe_key[32];
    uint64_t until, hint, hint_until;
    lane paths[FP_SITE_LIMIT];
} route;

typedef struct {
    uint64_t id, expiry;
    fp_site_connection *connection;
} station;

struct fp_site_mesh {
    /* Stable ID slots survive removal until the session ends. Never restart
     * an AEAD counter when a disabled site returns or its URL changes. */
    station slots[FP_SITE_LIMIT];
    unsigned order[FP_SITE_LIMIT], count;
    bool managed;
    fp_site_receive receive;
    void *user;
    uint64_t local, nonce, sent, next, generation, next_report;
    uint32_t address;
    route routes[FP_SDWAN_MAX_PEERS];
};

fp_site_mesh *fp_site_mesh_create(fp_site_connection *site, fp_site_receive receive, void *user) {
    if (!receive)
        return NULL;
    fp_site_mesh *m = calloc(1, sizeof(*m));
    if (m) {
        m->slots[0].connection = site;
        m->count = site ? 1 : 0;
        m->receive = receive;
        m->user = user;
    }
    return m;
}

unsigned fp_site_mesh_count(const fp_site_mesh *m) {
    return m ? m->count : 0;
}

fp_site_connection *fp_site_mesh_at(const fp_site_mesh *m, unsigned index) {
    return m && index < m->count ? m->slots[m->order[index]].connection : NULL;
}

void fp_site_mesh_suspend(fp_site_mesh *m) {
    for (unsigned i = 0; i < fp_site_mesh_count(m); ++i)
        fp_site_suspend(fp_site_mesh_at(m, i));
}

bool fp_site_mesh_install(fp_site_mesh *m, CURLM *multi, EVP_PKEY *key, const char *ca,
                          const fp_site_offer *offers, unsigned count, bool refresh) {
    if (!m || count > FP_SITE_LIMIT || (!m->managed && m->count))
        return false;
    unsigned order[FP_SITE_LIMIT] = {0};
    station next[FP_SITE_LIMIT];
    memcpy(next, m->slots, sizeof(next));
    for (unsigned j = 0; j < FP_SITE_LIMIT; ++j)
        next[j].connection = NULL;
    for (unsigned i = 0; i < count; ++i) {
        const fp_site_offer *o = &offers[i];
        unsigned j = 0;
        while (j < FP_SITE_LIMIT && next[j].id && next[j].id != o->id)
            ++j;
        if (j == FP_SITE_LIMIT || next[j].connection || !o->id || o->size < 12)
            goto fail;
        order[i] = j;
        next[j].id = o->id;
        next[j].expiry = op_u64(o->ticket + 4);
        fp_site_connection *old = m->slots[j].connection;
        if (fp_site_matches_url(old, (const uint8_t *)o->url, strlen(o->url))) {
            next[j].connection = old;
            if ((refresh || next[j].expiry > m->slots[j].expiry) &&
                !fp_site_renew(old, key, o->ticket, o->size)) {
                /* A full FIFO must not take all other stations offline. */
                fp_site_suspend(old);
                if (!fp_site_renew(old, key, o->ticket, o->size))
                    goto fail;
            }
        } else {
            fp_site_config cfg = {o->url, ca, NULL, NULL};
            next[j].connection = fp_site_create_auto(multi, &cfg, key, o->ticket, o->size);
            if (!next[j].connection)
                goto fail;
        }
    }
    bool changed = count != m->count || memcmp(m->order, order, sizeof(order));
    for (unsigned j = 0; j < FP_SITE_LIMIT; ++j) {
        if (next[j].connection == m->slots[j].connection)
            continue;
        fp_site_destroy(m->slots[j].connection);
        for (int k = 0; k < FP_SDWAN_MAX_PEERS; ++k)
            m->routes[k].paths[j].attached = false;
        changed = true;
    }
    memcpy(m->slots, next, sizeof(next));
    memcpy(m->order, order, sizeof(order));
    m->count = count;
    m->managed = true;
    if (changed) {
        fp_site_mesh_gap(m);
        m->next_report = 0;
        for (int k = 0; k < FP_SDWAN_MAX_PEERS; ++k)
            m->routes[k].hint_until = 0;
    }
    return true;
fail:
    for (unsigned j = 0; j < FP_SITE_LIMIT; ++j)
        if (next[j].connection != m->slots[j].connection)
            fp_site_destroy(next[j].connection);
    return false;
}

static void remove_route(fp_site_mesh *m, route *r) {
    if (!r->grant.remote)
        return;
    for (unsigned j = 0; j < FP_SITE_LIMIT; ++j) {
        lane *l = &r->paths[j];
        if (l->attached)
            fp_site_detach(m->slots[j].connection, r->grant.remote);
    }
    OPENSSL_cleanse(r, sizeof(*r));
}

void fp_site_mesh_revoke(fp_site_mesh *m, uint64_t remote) {
    if (!m || !remote)
        return;
    for (int i = 0; i < FP_SDWAN_MAX_PEERS; ++i)
        if (m->routes[i].grant.remote == remote)
            remove_route(m, &m->routes[i]);
    /* Reject delayed replies issued before the policy change. */
    m->nonce = m->next = 0;
}

void fp_site_mesh_reset(fp_site_mesh *m) {
    if (!m)
        return;
    for (int i = 0; i < FP_SDWAN_MAX_PEERS; ++i)
        remove_route(m, &m->routes[i]);
    m->nonce = m->next = m->local = m->address = 0;
}

void fp_site_mesh_free(fp_site_mesh *m) {
    fp_site_mesh_reset(m);
    if (m && m->managed)
        for (unsigned i = 0; i < m->count; ++i)
            fp_site_destroy(fp_site_mesh_at(m, i));
    free(m);
}

static bool bind_lane(fp_site_mesh *m, route *r, unsigned j, const uint8_t *secret) {
    lane *l = &r->paths[j];
    if (!l->peer.paths.scope) {
        static const uint8_t label[] = "FastPeer station v2";
        uint8_t context[sizeof(label) + 8];
        uint8_t subkey[32];
        unsigned length;
        uint64_t a = r->grant.local, b = r->grant.remote;
        if (m->managed) {
            memcpy(context, label, sizeof(label));
            op_put64(context + sizeof(label), m->slots[j].id);
            if (!HMAC(EVP_sha256(), secret, FP_SESSION_SECRET, context, sizeof(context),
                      subkey, &length) || length != sizeof(subkey))
                return false;
            secret = subkey;
        }
        int rc = fp_crypto_init(&l->crypto, secret, r->grant.session,
                                a < b ? a : b, a < b ? b : a, a < b);
        OPENSSL_cleanse(subkey, sizeof(subkey));
        if (rc)
            return false;
        fp_peer_init(&l->peer, ++m->generation, r->until);
    }
    l->peer.authorized_until = r->until;
    if (!l->attached)
        l->attached = fp_site_attach(m->slots[j].connection, r->grant.remote, r->grant.session,
                                     &l->peer, &l->crypto, m->receive, m->user);
    return l->attached;
}

/* A stale or failed recommendation never makes a path usable. During
 * convergence both receivers accept data over every locally proven path. */
fp_site_connection *fp_site_mesh_selected(const fp_site_mesh *m, int owner, uint64_t now) {
    if (!m || owner < 0 || owner >= FP_SDWAN_MAX_PEERS)
        return NULL;
    const route *r = &m->routes[owner];
    fp_site_connection *fallback = NULL;
    for (unsigned i = 0; i < m->count; ++i) {
        unsigned j = m->order[i];
        const lane *l = &r->paths[j];
        if (!l->attached || l->crypto.broken || fp_peer_select(&l->peer, now).ref.kind != FP_PATH_SITE)
            continue;
        if (r->hint_until > now && r->hint == m->slots[j].id)
            return m->slots[j].connection;
        if (!fallback)
            fallback = m->slots[j].connection;
    }
    return fallback;
}

/* 5/16: revision, site count, peer count, connection rows, then per-peer
 * session, selected ID and an RTT vector in the same order. Zero = unproven. */
size_t fp_site_mesh_report(fp_site_mesh *m, uint64_t revision, uint64_t now, uint8_t *b) {
    if (!m || !m->managed || !revision || !m->count || now < m->next_report)
        return 0;
    m->next_report = now + SECOND;
    op_put64(b, revision);
    b[8] = (uint8_t)m->count;
    b[9] = 0;
    size_t pos = 10;
    for (unsigned i = 0; i < m->count; ++i) {
        station *s = &m->slots[m->order[i]];
        fp_site_stats stats = fp_site_queue_stats(s->connection);
        op_put64(b + pos, s->id);
        b[pos+8] = fp_site_status(s->connection) == FP_SITE_READY;
        op_put64(b + pos + 9, stats.tx_bytes);
        op_put64(b + pos + 17, stats.rx_bytes);
        pos += 25;
    }
    for (int k = 0; k < FP_SDWAN_MAX_PEERS; ++k) {
        route *r = &m->routes[k];
        if (!r->grant.session || now >= r->until)
            continue;
        fp_site_connection *chosen = fp_site_mesh_selected(m, k, now);
        op_put64(b + pos, r->grant.remote);
        op_put64(b + pos + 8, r->grant.session);
        op_put64(b + pos + 16, 0);
        for (unsigned i = 0; i < m->count; ++i) {
            station *s = &m->slots[m->order[i]];
            if (chosen == s->connection)
                op_put64(b + pos + 16, s->id);
            op_put16(b + pos + 24 + 2*i, (uint16_t)fp_site_rtt_ms(s->connection, r->grant.remote, now));
        }
        pos += 24 + 2*m->count;
        ++b[9];
    }
    return pos;
}

/* 5/17: one current pair, ordered by the gateway control connection. */
void fp_site_mesh_hint(fp_site_mesh *m, const uint8_t *b, size_t len, uint64_t now) {
    if (!m || !m->managed || len != 24)
        return;
    for (int i = 0; i < FP_SDWAN_MAX_PEERS; ++i) {
        route *r = &m->routes[i];
        if (r->grant.remote == op_u64(b) && r->grant.session == op_u64(b+8) && now < r->until) {
            r->hint = op_u64(b+16);
            r->hint_until = now + 4 * SECOND;
            return;
        }
    }
}

static const route *match(const fp_site_mesh *m, const fp_sdwan *state, int owner) {
    if (!m || !state || state->central || state->no_relay || state->address != m->address ||
        owner < 0 || (unsigned)owner >= state->peer_count)
        return NULL;
    const route *r = &m->routes[owner];
    return r->grant.remote && r->grant.remote == op_node_id(state->peers[owner].node) ? r : NULL;
}

uint64_t fp_site_mesh_grant(const fp_site_mesh *m, const fp_sdwan *state, int owner, uint64_t now) {
    const route *r = match(m, state, owner);
    return r && now < r->until ? r->grant.session : 0;
}

bool fp_site_mesh_ready(const fp_site_mesh *m, const fp_sdwan *state, int owner, uint64_t now) {
    const route *r = match(m, state, owner);
    return r && fp_site_mesh_selected(m, owner, now);
}

bool fp_site_mesh_source(const fp_site_mesh *m, const fp_sdwan *state, int owner,
                         uint64_t remote, uint32_t src, uint32_t dst) {
    const route *r = match(m, state, owner);
    return r && fp_peer_matches(&r->grant, m->local, remote, dst, src);
}

int fp_site_mesh_send(fp_site_mesh *m, fp_sdwan *state, int owner,
                       const uint8_t *packet, size_t len, uint64_t now) {
    const route *r = match(m, state, owner);
    uint32_t src, dst;
    if (!r || fp_sdwan_ipv4(packet, len, &src, &dst) ||
        !fp_peer_matches(&r->grant, m->local, r->grant.remote, src, dst))
        return 0;
    fp_site_connection *site = fp_site_mesh_selected(m, owner, now);
    return fp_site_send(site, r->grant.remote, packet, len, now) ? 1 : -1;
}

size_t fp_site_mesh_request(fp_site_mesh *m, fp_sdwan *state, uint64_t local,
                            uint64_t now, uint8_t out[FP_SITE_REQUEST_SIZE]) {
    if (!m || !local || !state || state->central || state->no_relay)
        return 0;
    if (m->local != local || m->address != state->address) {
        fp_site_mesh_reset(m);
        m->local = local;
        m->address = state->address;
    }
    if (now < m->next)
        return 0;
    fp_random(&m->nonce, sizeof(m->nonce));
    m->nonce |= 1;
    op_put64(out, m->nonce);
    m->sent = now;
    m->next = now + 5 * SECOND;
    size_t n = 8;
    for (int i = 0; i < FP_SDWAN_MAX_PEERS; ++i) {
        route *r = &m->routes[i];
        if (!r->grant.remote)
            continue;
        bool broken = false;
        for (unsigned j = 0; j < m->count; ++j)
            broken |= r->paths[m->order[j]].crypto.broken != 0;
        if (!match(m, state, i) || broken || now >= r->until) {
            remove_route(m, r);
            continue;
        }
        op_put64(out + n, r->grant.remote);
        op_put64(out + n + 8, r->grant.session);
        n += 16;
    }
    return n;
}

static uint32_t ipv4(const uint8_t *p) {
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

bool fp_site_mesh_expedite(fp_site_mesh *m, uint64_t now) {
    /* The gateway rate limits this operation to once per second. Leave
     * margin for transit jitter, and never replace a pending challenge. */
    if (!m || m->nonce || now >= m->next || now < m->sent ||
        now - m->sent < SECOND + SECOND / 4)
        return false;
    m->next = now;
    return true;
}

void fp_site_mesh_gap(fp_site_mesh *m) {
    if (m)
        m->next = m->nonce = 0;
}

static void apply_snapshot(bool partial, fp_site_mesh *m, fp_sdwan *state, uint64_t local, uint64_t now,
                        const uint8_t *msg, size_t size) {
    if (!m || !state || !msg || size < 10 || !m->nonce || op_u64(msg) != m->nonce ||
        now - m->sent >= 5 * SECOND || m->local != local)
        return;
    m->nonce = 0;
    size_t header = 10u + op_u16(msg + 8);
    fp_site_connection *site = fp_site_mesh_at(m, 0);
    if (header > size || (size - header) % GRANT ||
        size - header > GRANT * FP_SDWAN_MAX_PEERS ||
        (site ? !fp_site_matches_url(site, msg + 10, header - 10) : header != 10) ||
        state->central || state->no_relay || state->address != m->address) {
        fp_site_mesh_reset(m);
        return;
    }
    const uint8_t *accepted[FP_SDWAN_MAX_PEERS] = {0};
    for (size_t i = header; i < size; i += GRANT) {
        const uint8_t *g = msg + i;
        uint64_t remote = op_u64(g);
        int k = fp_sdwan_owner(state, ipv4(g + 12));
        if (k < 0 || (unsigned)k >= state->peer_count || !remote || remote == local ||
            op_node_id(state->peers[k].node) != remote || ipv4(g + 8) != state->address ||
            (!op_u64(g + 16) && (!partial || memcmp(g + 24, (uint8_t[32]){0}, 32))))
            continue;
        if (accepted[k]) {
            fp_site_mesh_reset(m);
            return;
        }
        accepted[k] = g;
    }
    /* Remove first so a slot reassignment cannot collide with an old binding. */
    for (int i = 0; i < FP_SDWAN_MAX_PEERS; ++i) {
        const uint8_t *g = accepted[i];
        route *r = &m->routes[i];
        if (g && !op_u64(g + 16) && now < r->until &&
            fp_peer_matches(&r->grant, local, op_u64(g), state->address, ipv4(g + 12)))
            continue;
        if (!g || r->grant.session != op_u64(g + 16) || r->grant.remote != op_u64(g) ||
            r->grant.destination != ipv4(g + 12))
            remove_route(m, r);
    }
    uint64_t until = m->sent + 40 * SECOND;
    for (int i = 0; i < FP_SDWAN_MAX_PEERS; ++i) {
        const uint8_t *g = accepted[i];
        if (!g || !op_u64(g + 16))
            continue;
        route *r = &m->routes[i];
        if (!r->grant.remote) {
            r->grant.local = local;
            r->grant.source = state->address;
            r->grant.remote = op_u64(g);
            r->grant.session = op_u64(g + 16);
            r->grant.destination = ipv4(g + 12);
            static const uint8_t label[] = "FastPeer UDP candidate v1";
            unsigned length = 0;
            if (!HMAC(EVP_sha256(), g + 24, FP_SESSION_SECRET, label, sizeof(label),
                      r->probe_key, &length) || length != sizeof(r->probe_key)) {
                remove_route(m, r);
                continue;
            }
        }
        r->until = until;
        for (unsigned j = 0; j < m->count; ++j) {
            if (!bind_lane(m, r, m->order[j], g + 24)) {
                remove_route(m, r);
                break;
            }
        }
    }
    m->next = now + (size == header ? 2 : 12) * SECOND;
}

/* Authenticate the frame header, tunnel ID, challenge, direction and grant.
 * Separate from the site's ordered AEAD stream and replay window. */
bool fp_site_mesh_probe(const fp_site_mesh *m, const fp_sdwan *state, uint64_t remote,
                        uint64_t now, bool incoming, uint8_t packet[FP_ALT_SIZE]) {
    if (!m || !state || !remote || !packet || op_u32(packet) != FP_ALT_SIZE - 8 ||
        op_u16(packet + 4) != 4 || op_u16(packet + 6) < FP_ALT_HELLO ||
        op_u16(packet + 6) > FP_ALT_REPLY || !op_u64(packet + 8))
        return false;
    for (unsigned i = 0; i < state->peer_count; ++i) {
        if (m->routes[i].grant.remote != remote)
            continue;
        if (!fp_site_mesh_ready(m, state, (int)i, now))
            return false;
        const route *r = &m->routes[i];
        uint8_t data[56], mac[32];
        memcpy(data, packet, 32);
        op_put64(data + 32, incoming ? remote : m->local);
        op_put64(data + 40, incoming ? m->local : remote);
        op_put64(data + 48, r->grant.session);
        unsigned length = 0;
        if (!HMAC(EVP_sha256(), r->probe_key, sizeof(r->probe_key), data, sizeof(data),
                  mac, &length) || length != sizeof(mac))
            return false;
        if (incoming)
            return fp_equal(mac, packet + 32, 16);
        memcpy(packet + 32, mac, 16);
        return true;
    }
    return false;
}

void fp_site_mesh_apply(fp_site_mesh *m, fp_sdwan *state, uint64_t local, uint64_t now,
                        const uint8_t *msg, size_t size) {
    apply_snapshot(false, m, state, local, now, msg, size);
}

void fp_site_mesh_partial(fp_site_mesh *m, fp_sdwan *state, uint64_t local, uint64_t now,
                          const uint8_t *msg, size_t size) {
    apply_snapshot(true, m, state, local, now, msg, size);
}
