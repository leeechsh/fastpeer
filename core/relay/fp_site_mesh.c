#include "fp_site_mesh.h"
#include "wire.h"
#include <openssl/crypto.h>
#include <openssl/hmac.h>
#include <stdlib.h>
#include <string.h>

#define SECOND UINT64_C(1000000000)
enum { GRANT = 56 };

typedef struct {
    fp_peer_grant grant;
    uint8_t probe_key[32];
    fp_crypto crypto;
    fp_peer peer;
} route;

struct fp_site_mesh {
    fp_site_connection *site;
    fp_site_receive receive;
    void *user;
    uint64_t local, nonce, sent, next, generation;
    uint32_t address;
    route routes[FP_SDWAN_MAX_PEERS];
};

fp_site_mesh *fp_site_mesh_create(fp_site_connection *site, fp_site_receive receive, void *user) {
    if (!site || !receive)
        return NULL;
    fp_site_mesh *m = calloc(1, sizeof(*m));
    if (m) {
        m->site = site;
        m->receive = receive;
        m->user = user;
    }
    return m;
}

static void remove_route(fp_site_mesh *m, route *r) {
    if (r->grant.remote) {
        fp_site_detach(m->site, r->grant.remote);
        fp_peer_revoke(&r->peer);
        fp_crypto_clear(&r->crypto);
        OPENSSL_cleanse(r->probe_key, sizeof(r->probe_key));
        *r = (route){0};
    }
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
    free(m);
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
    return r && !r->crypto.broken && now < r->peer.authorized_until ? r->grant.session : 0;
}

bool fp_site_mesh_ready(const fp_site_mesh *m, const fp_sdwan *state, int owner, uint64_t now) {
    const route *r = match(m, state, owner);
    return r && fp_peer_select(&r->peer, now).ref.kind == FP_PATH_SITE;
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
    return fp_site_send(m->site, r->grant.remote, packet, len, now) ? 1 : -1;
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
        if (!match(m, state, i) || r->crypto.broken || now >= r->peer.authorized_until) {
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
    if (header > size || (size - header) % GRANT ||
        size - header > GRANT * FP_SDWAN_MAX_PEERS ||
        !fp_site_matches_url(m->site, msg + 10, header - 10) ||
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
        if (g && !op_u64(g + 16) && now < r->peer.authorized_until && !r->crypto.broken &&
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
        if (r->grant.remote) {
            r->peer.authorized_until = until;
            continue;
        }
        r->grant.local = local;
        r->grant.source = state->address;
        r->grant.remote = op_u64(g);
        r->grant.session = op_u64(g + 16);
        r->grant.destination = ipv4(g + 12);
        fp_peer_init(&r->peer, ++m->generation, until);
        uint64_t first = local < r->grant.remote ? local : r->grant.remote;
        uint64_t second = local < r->grant.remote ? r->grant.remote : local;
        static const uint8_t label[] = "FastPeer UDP candidate v1";
        unsigned length = 0;
        if (!HMAC(EVP_sha256(), g + 24, FP_SESSION_SECRET, label, sizeof(label),
                  r->probe_key, &length) || length != sizeof(r->probe_key) ||
            fp_crypto_init(&r->crypto, g + 24, r->grant.session, first, second, first == local) ||
            !fp_site_attach(m->site, r->grant.remote, r->grant.session, &r->peer, &r->crypto,
                            m->receive, m->user))
            remove_route(m, r);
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
