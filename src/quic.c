#include "platform.h"
#include "quic.h"
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_ossl.h>
#include <openssl/ssl.h>
#include <openssl/rand.h>
#include <openssl/x509.h>

#define QLIMIT (4u * 1024u * 1024u)
#define DIRECT_CID_LEN 16
#define OPQ_MTU_DEFAULT 1380u
#define OPQ_MTU_FALLBACK 1200u
#define OPQ_MTU_PROBE_ID 3u
#define OPQ_MTU_PROBE_MIN UINT64_C(50000000)
#define OPQ_MTU_PROBE_MAX UINT64_C(30000000000)
#define OPQ_DGRAM_MAX 1400u
/* QUIC v2 (RFC 9369) only. Peers on FastPeer 0.4.7 or older speak v1 and
 * fall back to TCP or a relay. */
#define OPQ_VERSION NGTCP2_PROTO_VER_V2
#define OPQ_DGRAM_RING 256u
#define OPQ_STEP_BURST 128
/* Datagrams up to this size (pings, DNS, TCP ACKs, control) skip ahead of
 * bulk ones. */
#define OPQ_DGRAM_PRIO_MAX 192u
#define OPQ_DGRAM_PRIO_RING 32u
/* Bulk datagrams that waited longer than twice the RTT, clamped to this
 * range, are dropped instead of sent late. */
#define OPQ_DGRAM_SOJOURN_MIN_NS UINT64_C(60000000)
#define OPQ_DGRAM_SOJOURN_MAX_NS UINT64_C(150000000)
#define OPQ_SRV_REBIND_SILENCE_NS UINT64_C(1000000000)
#if defined(_MSC_VER)
#define OPQ_TLS __declspec(thread)
#else
#define OPQ_TLS __thread
#endif
static OPQ_TLS int opq_rx_auth_ok;
static OPQ_TLS uint8_t opq_rx_nonce[12];
static OPQ_TLS uint8_t opq_rx_nonce_len;
struct qchunk {
    struct qchunk *next;
    uint64_t offset;
    size_t len, sent;
    uint8_t data[];
};
struct qdgram {
    uint64_t queued_ns;
    uint16_t len;
    uint8_t data[OPQ_DGRAM_MAX];
};
#define OPQ_RATE_SPAN UINT64_C(1000000000)
#define OPQ_RATE_STEP UINT64_C(50000000)
#define OPQ_RATE_SLOTS 24u
struct opq {
    ngtcp2_crypto_conn_ref ref;
    ngtcp2_conn *conn;
    unsigned tx_ifindex;
    op_addr tx_endpoint;
    SSL_CTX *tls_context;
    SSL *tls;
    ngtcp2_crypto_ossl_ctx *native_tls;
    op_socket fd;
    int server, shared, failed, ready, more_tx, stream_opened;
    int peer_fin, stream_closed;
    int datagram_allowed, migrate_allowed, has_expected_id, asymmetric_rx;
    uint8_t expected_id[OPQ_DIRECT_ID_LEN];
    uint64_t conn_created_ns;
    uint64_t total_acked;
    uint64_t big_tx_acked_snap;
    uint64_t big_tx_sent_ns;
    uint64_t last_rx_ns;
    uint64_t last_same_peer_rx_ns;
    uint64_t rx_progress_seq;
    uint64_t small_ack_recent_ns;
    uint8_t seen_nonces[32][12];
    uint8_t seen_nonce_pos;
    uint8_t seen_nonce_count;
    uint8_t big_tx_active;
    uint8_t big_tx_pto_streak;
    uint8_t big_dg_lost_streak;
    uint8_t server_rebound;
    size_t tx_mtu;
    int64_t stream;
    struct sockaddr_storage local, peer;
    op_socklen local_len, peer_len;
    struct qchunk *head, *tail;
    struct qdgram *tx_dgrams, *rx_dgrams, *fb_dgrams, *prio_dgrams;
    unsigned tx_dg_head, tx_dg_count;
    unsigned prio_dg_head, prio_dg_count;
    uint64_t dg_sojourn_ns;
    unsigned rx_dg_head, rx_dg_count;
    unsigned fb_dg_head, fb_dg_count;
    uint64_t next_offset;
    size_t pending, rxlen, rxcap, rxoff;
    uint8_t *rx;
    uint8_t blocked_packet[1500];
    size_t blocked_len;
    int blocked_has_dg, blocked_session;
    struct qdgram blocked_dg;
    struct sockaddr_storage blocked_peer;
    op_socklen blocked_peer_len;
    const opq_session_ops *ops;
    void *ops_user;
    uint64_t uni_limit;
    uint64_t mtu_probe_at, mtu_probe_wait;
    struct rate_sample { uint64_t at, delivered, waited; } rate[OPQ_RATE_SLOTS];
    unsigned rate_count;
    uint64_t waited_ns, wait_since; /* data was ready, but could not be sent */
    uint64_t big_dg_since; /* first large session datagram without an ACK since */
    char error[160];
};
static int quic_env_flag(const char *name, int def_val) {
    const char *v = getenv(name);
    if (!v || !*v)
        return def_val;
    if (!strcmp(v, "0") || !strcmp(v, "false") || !strcmp(v, "off"))
        return 0;
    return 1;
}
static int quic_migrate_enabled(void) {
    return quic_env_flag("FASTP2P_QUIC_MIGRATE", 1);
}
static int quic_mtu_1380_enabled(void) {
    return quic_env_flag("FASTP2P_QUIC_MTU_1380", 1);
}
static int quic_datagram_enabled(void) {
    return quic_env_flag("FASTP2P_QUIC_DATAGRAM", 1);
}
static int quic_bbr_enabled(void) {
    return quic_env_flag("FASTP2P_QUIC_BBR", 1);
}
static void push_oversized_datagram(opq *q, const uint8_t *data, uint16_t len) {
    if (!q || !data || !len || len > OPQ_DGRAM_MAX)
        return;
    if (!q->fb_dgrams) {
        q->fb_dgrams = malloc(OPQ_DGRAM_RING * sizeof(*q->fb_dgrams));
        if (!q->fb_dgrams)
            return;
    }
    if (q->fb_dg_count == OPQ_DGRAM_RING) {
        q->fb_dg_head = (q->fb_dg_head + 1u) % OPQ_DGRAM_RING;
        --q->fb_dg_count;
    }
    unsigned slot = (q->fb_dg_head + q->fb_dg_count) % OPQ_DGRAM_RING;
    q->fb_dgrams[slot].len = len;
    memcpy(q->fb_dgrams[slot].data, data, len);
    ++q->fb_dg_count;
}
static uint64_t now_ns(void) {
    return op_monotonic_ns();
}
static int fail(opq *q, const char *message, int code) {
    snprintf(q->error, sizeof(q->error), "%s: %s", message,
             code ? ngtcp2_strerror(code) : strerror(errno));
    q->failed = 1;
    return -1;
}
static ngtcp2_conn *get_conn(ngtcp2_crypto_conn_ref *ref) {
    return ((opq *)ref->user_data)->conn;
}
static int qrandom(uint8_t *data, size_t len) {
    return len > INT_MAX || RAND_bytes(data, (int)len) != 1 ? -1 : 0;
}
static void random_bytes(uint8_t *dst, size_t len, const ngtcp2_rand_ctx *ctx) {
    (void)ctx;
    if (qrandom(dst, len))
        abort();
}
static int new_cid(ngtcp2_conn *conn, ngtcp2_cid *cid, uint8_t *token, size_t len, void *user) {
    (void)conn;
    (void)user;
    cid->datalen = len;
    if (qrandom(cid->data, len) || qrandom(token, NGTCP2_STATELESS_RESET_TOKENLEN))
        return NGTCP2_ERR_CALLBACK_FAILURE;
    return 0;
}
static int handshake_done(ngtcp2_conn *conn, void *user) {
    (void)conn;
    ((opq *)user)->ready = 1;
    return 0;
}
static int stream_open(ngtcp2_conn *conn, int64_t sid, void *user) {
    (void)conn;
    opq *q = user;
    if (sid != 0) {
        void *stream = NULL;
        if (ngtcp2_is_bidi_stream(sid) || !q->ops || q->ops->opened(q->ops_user, sid, &stream) ||
            ngtcp2_conn_set_stream_user_data(conn, sid, stream))
            return NGTCP2_ERR_CALLBACK_FAILURE;
        return 0;
    }
    q->stream = sid;
    return 0;
}
/* The initial limit is reported here too, always 0 for session streams. */
static int uni_streams_granted(ngtcp2_conn *conn, uint64_t max, void *user) {
    (void)conn;
    ((opq *)user)->uni_limit = max;
    return 0;
}
static int stream_writable(ngtcp2_conn *conn, int64_t sid, uint64_t max, void *user, void *stream) {
    (void)conn;
    (void)max;
    opq *q = user;
    if (sid != 0 && q->ops && stream)
        q->ops->writable(q->ops_user, stream);
    return 0;
}
static int stream_close_cb(ngtcp2_conn *conn, uint32_t flags, int64_t sid,
                           uint64_t app_error_code, void *user, void *stream_user) {
    (void)conn;
    (void)flags;
    opq *q = user;
    if (sid != 0 && q->ops) {
        if (stream_user)
            q->ops->closed(q->ops_user, stream_user);
        if (!ngtcp2_conn_is_local_stream(conn, sid))
            ngtcp2_conn_extend_max_streams_uni(conn, 1);
    }
    if (sid == 0) {
        q->stream = -1;
        q->stream_closed = 1;
        if (app_error_code != 0)
            fail(q, "QUIC stream closed with error", 0);
    }
    return 0;
}
static int stream_reset_cb(ngtcp2_conn *conn, int64_t sid, uint64_t final_size,
                           uint64_t app_error_code, void *user, void *stream_user) {
    (void)conn;
    (void)final_size;
    (void)app_error_code;
    (void)stream_user;
    opq *q = user;
    if (sid == 0)
        fail(q, "QUIC stream reset", 0);
    return 0;
}
static int receive_stream(ngtcp2_conn *conn, uint32_t flags, int64_t sid, uint64_t offset,
                          const uint8_t *data, size_t len, void *user, void *stream_user) {
    opq *q = user;
    (void)offset;
    if (sid != 0) {
        if (!q->ops || (flags & NGTCP2_STREAM_DATA_FLAG_0RTT))
            return NGTCP2_ERR_CALLBACK_FAILURE;
        ++q->rx_progress_seq;
        /* Unread session data must not consume the window of stream 0. The
         * per-stream window still bounds what a peer can make us hold. */
        ngtcp2_conn_extend_max_offset(conn, len);
        return stream_user && q->ops->data(q->ops_user, stream_user, data, len,
                                           (flags & NGTCP2_STREAM_DATA_FLAG_FIN) != 0)
                   ? NGTCP2_ERR_CALLBACK_FAILURE : 0;
    }
    if ((flags & NGTCP2_STREAM_DATA_FLAG_0RTT) || len > QLIMIT - q->rxlen)
        return NGTCP2_ERR_CALLBACK_FAILURE;
    q->stream = sid;
    if (flags & NGTCP2_STREAM_DATA_FLAG_FIN) {
        q->peer_fin = 1;
        ++q->rx_progress_seq;
    }
    if (!len)
        return 0;
    ++q->rx_progress_seq;
    if (q->rxlen + len > q->rxcap) {
        size_t cap = q->rxcap ? q->rxcap : 4096;
        while (cap < q->rxlen + len)
            cap = cap > QLIMIT / 2 ? QLIMIT : cap * 2;
        uint8_t *p;
        if (!q->rxoff) {
            p = realloc(q->rx, cap);
        } else {
            p = malloc(cap);
            if (p) {
                size_t first = q->rxcap - q->rxoff;
                if (first > q->rxlen) first = q->rxlen;
                memcpy(p, q->rx + q->rxoff, first);
                if (q->rxlen > first) memcpy(p + first, q->rx, q->rxlen - first);
                free(q->rx);
            }
        }
        if (!p)
            return NGTCP2_ERR_CALLBACK_FAILURE;
        q->rx = p;
        q->rxcap = cap;
        q->rxoff = 0;
    }
    size_t tail = q->rxoff + q->rxlen;
    if (tail >= q->rxcap) tail -= q->rxcap;
    size_t first = q->rxcap - tail;
    if (first > len) first = len;
    memcpy(q->rx + tail, data, first);
    if (len > first) memcpy(q->rx, data + first, len - first);
    q->rxlen += len;
    (void)conn;
    return 0;
}
static int acknowledged(ngtcp2_conn *conn, int64_t sid, uint64_t offset, uint64_t len, void *user,
                        void *stream_user) {
    opq *q = user;
    (void)conn;
    uint64_t end = offset + len;
    if (sid != 0) {
        ++q->rx_progress_seq;
        q->small_ack_recent_ns = now_ns();
        if (q->ops && stream_user)
            q->ops->acked(q->ops_user, stream_user, end);
        return 0;
    }
    if (end > q->total_acked) {
        q->total_acked = end;
        ++q->rx_progress_seq;
        q->small_ack_recent_ns = now_ns();
        if (q->big_tx_active && q->total_acked > q->big_tx_acked_snap) {
            q->big_tx_active = 0;
            q->big_tx_pto_streak = 0;
            q->big_tx_sent_ns = 0;
        }
    }
    while (q->head && q->head->offset + q->head->len <= offset + len) {
        struct qchunk *p = q->head;
        q->head = p->next;
        q->pending -= p->len;
        free(p);
    }
    if (!q->head)
        q->tail = NULL;
    return 0;
}
static int receive_datagram(ngtcp2_conn *conn, uint32_t flags, const uint8_t *data,
                            size_t datalen, void *user) {
    opq *q = user;
    (void)conn;
    if ((flags & NGTCP2_DATAGRAM_FLAG_0RTT) || !datalen || datalen > OPQ_DGRAM_MAX)
        return 0;
    if (data[0]) {
        ++q->rx_progress_seq;
        if (q->ops)
            q->ops->datagram(q->ops_user, data, datalen);
        return 0;
    }
    if (!q->rx_dgrams) {
        q->rx_dgrams = malloc(OPQ_DGRAM_RING * sizeof(*q->rx_dgrams));
        if (!q->rx_dgrams)
            return 0;
    }
    if (q->rx_dg_count == OPQ_DGRAM_RING) {
        q->rx_dg_head = (q->rx_dg_head + 1u) % OPQ_DGRAM_RING;
        --q->rx_dg_count;
    }
    unsigned slot = (q->rx_dg_head + q->rx_dg_count) % OPQ_DGRAM_RING;
    q->rx_dgrams[slot].len = (uint16_t)datalen;
    memcpy(q->rx_dgrams[slot].data, data, datalen);
    ++q->rx_dg_count;
    ++q->rx_progress_seq;
    return 0;
}
static int ack_datagram_cb(ngtcp2_conn *conn, uint64_t dgram_id, void *user) {
    opq *q = user;
    (void)conn;
    ++q->rx_progress_seq;
    if (dgram_id == OPQ_MTU_PROBE_ID) {
        if (q->tx_mtu < OPQ_MTU_DEFAULT)
            q->tx_mtu = OPQ_MTU_DEFAULT;
        q->big_dg_lost_streak = 0;
        q->big_dg_since = 0;
        q->mtu_probe_at = 0;
    } else if (dgram_id == 1u) {
        q->big_dg_lost_streak = 0;
        q->big_dg_since = 0;
    } else
        q->small_ack_recent_ns = now_ns();
    return 0;
}
static int lost_datagram_cb(ngtcp2_conn *conn, uint64_t dgram_id, void *user) {
    opq *q = user;
    (void)conn;
    if (dgram_id == 1u && q->ready && q->tx_mtu > OPQ_MTU_FALLBACK) {
        uint64_t now = now_ns();
        if (q->big_dg_lost_streak < 255u)
            ++q->big_dg_lost_streak;
        /* With sessions a probe undoes a wrong guess, so do not wait for a
         * small packet to get through: the application may send none. */
        if (q->big_dg_lost_streak >= 12u &&
            (q->ops || (q->small_ack_recent_ns && now >= q->small_ack_recent_ns &&
                        now - q->small_ack_recent_ns <= UINT64_C(1000000000)))) {
            q->tx_mtu = OPQ_MTU_FALLBACK;
            q->big_dg_lost_streak = 0;
        }
    }
    return 0;
}
typedef struct {
    int ready, failed;
    uint8_t digest[32];
    EVP_PKEY *key;
    X509 *cert;
} fp_identity;
static fp_identity identity;
static op_once identity_once = OP_ONCE_INIT;
static void identity_init(void) {
    EVP_PKEY_CTX *generator = NULL;
    BIGNUM *serial = NULL;
    uint8_t bytes[16];
    unsigned length = 0;
    if (qrandom(bytes, sizeof(bytes)))
        goto done;
    generator = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
    identity.cert = X509_new();
    if (!generator || !identity.cert || EVP_PKEY_keygen_init(generator) <= 0 ||
        EVP_PKEY_CTX_set_ec_paramgen_curve_nid(generator, NID_X9_62_prime256v1) <= 0 ||
        EVP_PKEY_keygen(generator, &identity.key) <= 0 || !X509_set_version(identity.cert, 2))
        goto done;
    serial = BN_bin2bn(bytes, sizeof(bytes), NULL);
    if (!serial || !BN_to_ASN1_INTEGER(serial, X509_get_serialNumber(identity.cert)) ||
        !X509_gmtime_adj(X509_getm_notBefore(identity.cert), -60) ||
        !X509_gmtime_adj(X509_getm_notAfter(identity.cert), 7 * 86400) ||
        !X509_set_pubkey(identity.cert, identity.key))
        goto done;
    X509_NAME *name = X509_get_subject_name(identity.cert);
    if (!X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, (const unsigned char *)"fastp2p", -1,
                                    -1, 0) ||
        !X509_set_issuer_name(identity.cert, name) ||
        !X509_sign(identity.cert, identity.key, EVP_sha256()) ||
        !X509_digest(identity.cert, EVP_sha256(), identity.digest, &length) || length != 32)
        goto done;
    identity.ready = 1;
done:
    BN_free(serial);
    EVP_PKEY_CTX_free(generator);
    if (!identity.ready) {
        X509_free(identity.cert);
        EVP_PKEY_free(identity.key);
        identity.cert = NULL;
        identity.key = NULL;
        identity.failed = 1;
    }
}
static fp_identity *get_identity(void) {
    op_once_run(&identity_once, identity_init);
    return identity.ready ? &identity : NULL;
}
static int accept_any_certificate(int preverify_ok, X509_STORE_CTX *ctx) {
    (void)preverify_ok;
    (void)ctx;
    return 1;
}
static int select_alpn(SSL *ssl, const unsigned char **out, unsigned char *outlen,
                       const unsigned char *in, unsigned int inlen, void *argument) {
    (void)ssl;
    (void)argument;
    static const unsigned char protocol[] = "\x09" "fastp2pv2";
    unsigned char *selected = NULL;
    if (SSL_select_next_proto(&selected, outlen, protocol, sizeof(protocol) - 1, in, inlen) !=
        OPENSSL_NPN_NEGOTIATED)
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    *out = selected;
    return SSL_TLSEXT_ERR_OK;
}
static int opq_decrypt_cb(uint8_t *dest, const ngtcp2_crypto_aead *aead,
                          const ngtcp2_crypto_aead_ctx *aead_ctx, const uint8_t *ciphertext,
                          size_t ciphertextlen, const uint8_t *nonce, size_t noncelen,
                          const uint8_t *aad, size_t aadlen) {
    int rv = ngtcp2_crypto_decrypt_cb(dest, aead, aead_ctx, ciphertext, ciphertextlen, nonce,
                                      noncelen, aad, aadlen);
    if (rv == 0) {
        opq_rx_auth_ok = 1;
        if (nonce && noncelen >= 12u) {
            memcpy(opq_rx_nonce, nonce, 12u);
            opq_rx_nonce_len = 12u;
        }
    }
    return rv;
}
static int opq_nonce_record(opq *q, const uint8_t *nonce, uint8_t len) {
    if (!q || !nonce || len < 12u)
        return 0;
    for (uint8_t i = 0; i < q->seen_nonce_count; ++i)
        if (!memcmp(q->seen_nonces[i], nonce, 12u))
            return 0;
    memcpy(q->seen_nonces[q->seen_nonce_pos], nonce, 12u);
    q->seen_nonce_pos = (uint8_t)((q->seen_nonce_pos + 1u) & 31u);
    if (q->seen_nonce_count < 32u)
        ++q->seen_nonce_count;
    return 1;
}
static int init_conn(opq *q, const ngtcp2_pkt_hd *first, const uint8_t *direct_id) {
    ngtcp2_callbacks cb = {
        .client_initial = ngtcp2_crypto_client_initial_cb,
        .recv_client_initial = ngtcp2_crypto_recv_client_initial_cb,
        .recv_crypto_data = ngtcp2_crypto_recv_crypto_data_cb,
        .handshake_completed = handshake_done,
        .stream_open = stream_open,
        .stream_close = stream_close_cb,
        .stream_reset = stream_reset_cb,
        .recv_stream_data = receive_stream,
        .acked_stream_data_offset = acknowledged,
        .extend_max_local_streams_uni = uni_streams_granted,
        .extend_max_stream_data = stream_writable,
        .recv_datagram = receive_datagram,
        .ack_datagram = ack_datagram_cb,
        .lost_datagram = lost_datagram_cb,
        .encrypt = ngtcp2_crypto_encrypt_cb,
        .decrypt = opq_decrypt_cb,
        .hp_mask = ngtcp2_crypto_hp_mask_cb,
        .recv_retry = ngtcp2_crypto_recv_retry_cb,
        .rand = random_bytes,
        .get_new_connection_id = new_cid,
        .update_key = ngtcp2_crypto_update_key_cb,
        .delete_crypto_aead_ctx = ngtcp2_crypto_delete_crypto_aead_ctx_cb,
        .delete_crypto_cipher_ctx = ngtcp2_crypto_delete_crypto_cipher_ctx_cb,
        .get_path_challenge_data = ngtcp2_crypto_get_path_challenge_data_cb,
        .version_negotiation = ngtcp2_crypto_version_negotiation_cb,
    };
    ngtcp2_settings settings;
    ngtcp2_transport_params params;
    ngtcp2_cid dcid, scid;
    ngtcp2_path path = {{(struct sockaddr *)&q->local, q->local_len},
                        {(struct sockaddr *)&q->peer, q->peer_len},
                        NULL};
    q->tx_mtu = quic_mtu_1380_enabled() ? OPQ_MTU_DEFAULT : OPQ_MTU_FALLBACK;
    ngtcp2_settings_default(&settings);
    static const uint32_t versions[] = {OPQ_VERSION};
    settings.preferred_versions = versions;
    settings.preferred_versionslen = 1;
    settings.initial_ts = now_ns();
    if (quic_bbr_enabled())
        settings.cc_algo = NGTCP2_CC_ALGO_BBR;
    settings.no_pmtud = 1;
    /* Peers are punched direct paths; the 333 ms default only delays the
     * first retransmit. */
    settings.initial_rtt = 100 * NGTCP2_MILLISECONDS;
    settings.max_tx_udp_payload_size = q->tx_mtu;
    if (q->tx_mtu > OPQ_MTU_FALLBACK)
        settings.no_tx_udp_payload_size_shaping = 1;
    ngtcp2_transport_params_default(&params);
    params.initial_max_streams_bidi = 1;
    params.initial_max_stream_data_bidi_local = QLIMIT;
    params.initial_max_stream_data_bidi_remote = QLIMIT;
    params.initial_max_data = QLIMIT;
    params.initial_max_stream_data_uni = OPQ_UNI_WINDOW;
    params.max_idle_timeout = 60 * NGTCP2_SECONDS;
    params.max_udp_payload_size = 2048;
    params.max_ack_delay = 5 * NGTCP2_MILLISECONDS;
    if (q->datagram_allowed)
        params.max_datagram_frame_size = OPQ_DGRAM_MAX;
    scid.datalen = 16;
    if (qrandom(scid.data, scid.datalen))
        return -1;
    int rv;
    if (q->server) {
        dcid = first->scid;
        params.original_dcid = first->dcid;
        params.original_dcid_present = 1;
        rv = ngtcp2_conn_server_new(&q->conn, &dcid, &scid, &path, first->version, &cb, &settings,
                                    &params, NULL, q);
    } else {
        dcid.datalen = direct_id ? DIRECT_CID_LEN : NGTCP2_MIN_INITIAL_DCIDLEN;
        if (qrandom(dcid.data, dcid.datalen))
            return -1;
        if (direct_id)
            memcpy(dcid.data, direct_id, OPQ_DIRECT_ID_LEN);
        rv = ngtcp2_conn_client_new(&q->conn, &dcid, &scid, &path, OPQ_VERSION, &cb,
                                    &settings, &params, NULL, q);
    }
    if (rv)
        return fail(q, "QUIC connection", rv);
    q->conn_created_ns = now_ns();
    ngtcp2_conn_set_tls_native_handle(q->conn, q->native_tls);
    return 0;
}
static opq *create(op_socket fd, const struct sockaddr *peer, op_socklen peer_len,
                   int server, int shared, const uint8_t *direct_id, const char *tls_host) {
    if ((size_t)peer_len > sizeof(struct sockaddr_storage))
        return NULL;
    opq *q = calloc(1, sizeof(*q));
    if (!q)
        return NULL;
    if (!shared && op_pin_public_peer(fd, peer, peer_len)) {
        free(q);
        return NULL;
    }
    q->fd = fd;
    q->server = server;
    q->shared = shared;
    q->datagram_allowed = quic_datagram_enabled();
    q->migrate_allowed = quic_migrate_enabled();
    q->stream = -1;
    q->peer_len = peer_len;
    memcpy(&q->peer, peer, peer_len);
    q->local_len = sizeof(q->local);
    q->ref.get_conn = get_conn;
    q->ref.user_data = q;
    if (op_getsockname(fd, (struct sockaddr *)&q->local, &q->local_len))
        goto error;
    fp_identity *id = get_identity();
    if (!id)
        goto error;
    q->tls_context = SSL_CTX_new(server ? TLS_server_method() : TLS_client_method());
    if (!q->tls_context || !SSL_CTX_set_min_proto_version(q->tls_context, TLS1_3_VERSION))
        goto error;
    SSL_CTX_set_verify(q->tls_context, SSL_VERIFY_PEER, accept_any_certificate);
    if (SSL_CTX_use_certificate(q->tls_context, id->cert) != 1 ||
        SSL_CTX_use_PrivateKey(q->tls_context, id->key) != 1)
        goto error;
    if (server)
        SSL_CTX_set_alpn_select_cb(q->tls_context, select_alpn, NULL);
    q->tls = SSL_new(q->tls_context);
    if (!q->tls || ngtcp2_crypto_ossl_ctx_new(&q->native_tls, q->tls))
        goto error;
    SSL_set_app_data(q->tls, &q->ref);
    if (server) {
        SSL_set_accept_state(q->tls);
        if (ngtcp2_crypto_ossl_configure_server_session(q->tls))
            goto error;
    } else {
        SSL_set_connect_state(q->tls);
        static const unsigned char alpn[] = "\x09" "fastp2pv2";
        if ((tls_host && SSL_set_tlsext_host_name(q->tls, tls_host) != 1) ||
            SSL_set_alpn_protos(q->tls, alpn, sizeof(alpn) - 1) ||
            ngtcp2_crypto_ossl_configure_client_session(q->tls))
            goto error;
    }
    if (!server && init_conn(q, NULL, direct_id))
        goto error;
    return q;
error:
    opq_free(q);
    return NULL;
}
opq *opq_new(op_socket fd, const struct sockaddr *peer, op_socklen peer_len, int server,
             const char *tls_host) {
    return create(fd, peer, peer_len, server, 0, NULL, tls_host);
}
opq *opq_dial_listener(op_socket fd, const struct sockaddr *peer, op_socklen peer_len,
                      const uint8_t id[OPQ_DIRECT_ID_LEN], const char *tls_host) {
    return create(fd, peer, peer_len, 0, 0, id, tls_host);
}
opq *opq_accept_listener(op_socket fd, const struct sockaddr *peer, op_socklen peer_len) {
    return create(fd, peer, peer_len, 1, 1, NULL, NULL);
}
void opq_set_expected_id(opq *q, const uint8_t id[OPQ_DIRECT_ID_LEN]) {
    if (!q || !id)
        return;
    memcpy(q->expected_id, id, OPQ_DIRECT_ID_LEN);
    q->has_expected_id = 1;
}
static int extract_v4_bytes(const struct sockaddr *sa, op_socklen len, uint8_t out[4]) {
    if (!sa || len < (op_socklen)sizeof(struct sockaddr))
        return 0;
    if (sa->sa_family == AF_INET && len >= (op_socklen)sizeof(struct sockaddr_in)) {
        memcpy(out, &((const struct sockaddr_in *)sa)->sin_addr, 4);
        return 1;
    }
    if (sa->sa_family == AF_INET6 && len >= (op_socklen)sizeof(struct sockaddr_in6)) {
        const uint8_t *b = ((const struct sockaddr_in6 *)sa)->sin6_addr.s6_addr;
        static const uint8_t v4map[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
        if (!memcmp(b, v4map, 12)) {
            memcpy(out, b + 12, 4);
            return 1;
        }
    }
    return 0;
}
static int same_peer_subnet(const struct sockaddr *a, op_socklen alen, const struct sockaddr *b,
                            op_socklen blen) {
    uint8_t av4[4], bv4[4];
    int ha = extract_v4_bytes(a, alen, av4);
    int hb = extract_v4_bytes(b, blen, bv4);
    if (ha && hb)
        return av4[0] == bv4[0] && av4[1] == bv4[1] && av4[2] == bv4[2];
    if (ha || hb)
        return 0;
    if (a && b && a->sa_family == AF_INET6 && b->sa_family == AF_INET6 &&
        alen >= (op_socklen)sizeof(struct sockaddr_in6) &&
        blen >= (op_socklen)sizeof(struct sockaddr_in6)) {
        const struct sockaddr_in6 *x = (const struct sockaddr_in6 *)a;
        const struct sockaddr_in6 *y = (const struct sockaddr_in6 *)b;
        return x->sin6_scope_id == y->sin6_scope_id &&
               !memcmp(&x->sin6_addr, &y->sin6_addr, 8);
    }
    return 0;
}
static int reset_server_handshake(opq *q) {
    if (!q || !q->server || q->ready || !q->tls_context)
        return -1;
    if (q->conn) {
        ngtcp2_conn_del(q->conn);
        q->conn = NULL;
    }
    if (q->tls) {
        SSL_set_app_data(q->tls, NULL);
        SSL_free(q->tls);
        q->tls = NULL;
    }
    if (q->native_tls) {
        ngtcp2_crypto_ossl_ctx_del(q->native_tls);
        q->native_tls = NULL;
    }
    q->stream = -1;
    q->stream_opened = 0;
    q->more_tx = 0;
    q->blocked_len = 0;
    q->blocked_has_dg = 0;
    q->blocked_peer_len = 0;
    q->conn_created_ns = 0;
    q->total_acked = 0;
    q->big_tx_acked_snap = 0;
    q->big_tx_sent_ns = 0;
    q->last_rx_ns = 0;
    q->last_same_peer_rx_ns = 0;
    q->rx_progress_seq = 0;
    q->seen_nonce_pos = 0;
    q->seen_nonce_count = 0;
    q->big_tx_active = 0;
    q->big_tx_pto_streak = 0;
    q->big_dg_lost_streak = 0;
    q->small_ack_recent_ns = 0;
    q->server_rebound = 0;
    q->uni_limit = 0;
    q->mtu_probe_at = 0;
    q->big_dg_since = 0;
    q->tls = SSL_new(q->tls_context);
    if (!q->tls || ngtcp2_crypto_ossl_ctx_new(&q->native_tls, q->tls))
        return -1;
    SSL_set_app_data(q->tls, &q->ref);
    SSL_set_accept_state(q->tls);
    if (ngtcp2_crypto_ossl_configure_server_session(q->tls))
        return -1;
    return 0;
}
static int can_retarget_initial(const opq *q, const uint8_t *packet, size_t length,
                                const struct sockaddr *src, op_socklen src_len) {
    uint8_t got[OPQ_DIRECT_ID_LEN];
    if (!q || !q->server || q->ready || !q->has_expected_id || !src ||
        (size_t)src_len > sizeof(q->peer))
        return 0;
    if (q->conn) {
        uint64_t now = now_ns();
        if (!q->conn_created_ns || now < q->conn_created_ns + UINT64_C(300000000))
            return 0;
    }
    if (!same_peer_subnet(src, src_len, (const struct sockaddr *)&q->peer, q->peer_len))
        return 0;
    if (!opq_initial_tunnel_id(packet, length, got))
        return 0;
    return !memcmp(got, q->expected_id, OPQ_DIRECT_ID_LEN);
}
int opq_is_initial(const uint8_t *packet, size_t length) {
    ngtcp2_pkt_hd first;
    return length >= 1200 && ngtcp2_pkt_decode_hd_long(&first, packet, length) >= 0 &&
           first.version == OPQ_VERSION && first.type == NGTCP2_PKT_INITIAL;
}
int opq_initial_tunnel_id(const uint8_t *packet, size_t length, uint8_t id[OPQ_DIRECT_ID_LEN]) {
    ngtcp2_pkt_hd first;
    if (length < 1200 || ngtcp2_pkt_decode_hd_long(&first, packet, length) < 0 ||
        first.version != OPQ_VERSION || first.type != NGTCP2_PKT_INITIAL ||
        first.dcid.datalen != DIRECT_CID_LEN)
        return 0;
    memcpy(id, first.dcid.data, OPQ_DIRECT_ID_LEN);
    return 1;
}
static int is_transient_icmp_err(int err) {
    return err == ECONNREFUSED || err == ECONNRESET ||
           err == EHOSTUNREACH || err == ENETUNREACH;
}
static int send_packet_to(opq *q, const struct sockaddr *peer, op_socklen peer_len,
                          const uint8_t *data, size_t len) {
    op_ssize n;
    unsigned index;
    do {
        n = op_underlay_send_index(q->fd, data, len, MSG_DONTWAIT, peer, peer_len, &index);
    } while (n < 0 && errno == EINTR);
    if (n < 0 && is_transient_icmp_err(errno)) {
        do {
            n = op_underlay_send_index(q->fd, data, len, MSG_DONTWAIT, peer, peer_len, &index);
        } while (n < 0 && errno == EINTR);
        if (n < 0 && is_transient_icmp_err(errno))
            return 0;
    }
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == ENOBUFS))
        return 1;
    if (n < 0 && errno == EMSGSIZE && q->tx_mtu > OPQ_MTU_FALLBACK) {
        q->tx_mtu = OPQ_MTU_FALLBACK;
        return 2;
    }
    if (n != (op_ssize)len)
        return fail(q, "QUIC send", 0);
    q->tx_ifindex = index;
    if (index && (size_t)peer_len <= sizeof(q->tx_endpoint.u)) {
        memcpy(&q->tx_endpoint.u, peer, (size_t)peer_len);
        q->tx_endpoint.len = peer_len;
    } else {
        q->tx_endpoint.len = 0;
    }
    return 0;
}
int opq_matches_dcid(const opq *q, const uint8_t *packet, size_t length) {
    if (!q || !q->conn || !packet || length < 1 + DIRECT_CID_LEN)
        return 0;
    if ((packet[0] & 0xc0u) != 0x40u)
        return 0;
    size_t n = ngtcp2_conn_get_scid(q->conn, NULL);
    if (!n || n > 16)
        return 0;
    ngtcp2_cid scids[16];
    ngtcp2_conn_get_scid(q->conn, scids);
    for (size_t i = 0; i < n; ++i) {
        if (scids[i].datalen > 0 && length >= 1 + scids[i].datalen &&
            !memcmp(packet + 1, scids[i].data, scids[i].datalen))
            return 1;
    }
    return 0;
}
static int client_matches_asymmetric_peer(const opq *q, const uint8_t *packet, size_t length,
                                          const struct sockaddr *src, op_socklen src_len) {
    if (!q || q->server || !q->conn || !packet || !length || !src)
        return 0;
    if (!same_peer_subnet(src, src_len, (const struct sockaddr *)&q->peer, q->peer_len))
        return 0;
    if (packet[0] & 0x80u) {
        ngtcp2_pkt_hd hd;
        if (ngtcp2_pkt_decode_hd_long(&hd, packet, length) < 0 || !hd.dcid.datalen)
            return 0;
        size_t n = ngtcp2_conn_get_scid(q->conn, NULL);
        if (!n || n > 16)
            return 0;
        ngtcp2_cid scids[16];
        ngtcp2_conn_get_scid(q->conn, scids);
        for (size_t i = 0; i < n; ++i)
            if (scids[i].datalen == hd.dcid.datalen &&
                !memcmp(scids[i].data, hd.dcid.data, hd.dcid.datalen))
                return 1;
        return 0;
    }
    return opq_matches_dcid(q, packet, length);
}
int opq_peer_endpoint(const opq *q, struct sockaddr_storage *out, op_socklen *out_len) {
    if (!q || !out || !out_len)
        return -1;
    *out = q->peer;
    *out_len = q->peer_len;
    return 0;
}
/* q owns the actual descriptor even on a shared listener. A rebinding
 * invalidates the old packet selector until we send to the new peer. */
int opq_observe(const opq *q, op_socket *fd, op_addr *peer, unsigned *index, uint64_t *rtt_ns) {
    if (!q || !q->conn || opq_peer_endpoint(q, &peer->u.storage, &peer->len))
        return -1;
    *fd = q->fd;
    *index = q->tx_endpoint.len && op_addr_equal(peer, &q->tx_endpoint) ? q->tx_ifindex : 0;
    ngtcp2_conn_info info = {0};
    ngtcp2_conn_get_conn_info(q->conn, &info);
    *rtt_ns = info.latest_rtt && info.latest_rtt != UINT64_MAX ? info.smoothed_rtt : 0;
    return 0;
}
static int is_fatal_quic_read_err(int rv) {
    return rv == NGTCP2_ERR_DROP_CONN || rv == NGTCP2_ERR_DRAINING ||
           rv == NGTCP2_ERR_CLOSING || rv == NGTCP2_ERR_CRYPTO ||
           rv == NGTCP2_ERR_CALLBACK_FAILURE || rv == NGTCP2_ERR_NOMEM;
}
static void sync_authenticated_peer(opq *q) {
    if (!q || !q->conn || !q->ready || (!q->server && q->server_rebound))
        return;
    const ngtcp2_path *np = ngtcp2_conn_get_path(q->conn);
    if (np && np->remote.addr && np->remote.addrlen > 0 &&
        (size_t)np->remote.addrlen <= sizeof(q->peer) &&
        !op_address_equal(np->remote.addr, (op_socklen)np->remote.addrlen,
                          (const struct sockaddr *)&q->peer, q->peer_len)) {
        memcpy(&q->peer, np->remote.addr, (size_t)np->remote.addrlen);
        q->peer_len = (op_socklen)np->remote.addrlen;
    }
}
int opq_receive_from(opq *q, const uint8_t *packet, size_t length, const struct sockaddr *peer,
                     op_socklen peer_len) {
    if (!q || q->failed || !packet || !length || !(packet[0] & 0x40))
        return 0;
    const struct sockaddr *src = peer ? peer : (const struct sockaddr *)&q->peer;
    op_socklen src_len = peer ? peer_len : q->peer_len;
    int same_peer = op_address_equal(src, src_len, (const struct sockaddr *)&q->peer, q->peer_len);
    int asym = 0;
    int srv_rebind_cand = 0;
    if (!same_peer) {
        if ((!q->ready || q->asymmetric_rx) &&
            client_matches_asymmetric_peer(q, packet, length, src, src_len)) {
            asym = 1;
        } else if (!q->server && q->ready && q->migrate_allowed && !q->asymmetric_rx &&
                   !(packet[0] & 0x80u) &&
                   client_matches_asymmetric_peer(q, packet, length, src, src_len)) {
            srv_rebind_cand = 1;
        } else if (!q->ready || !q->migrate_allowed) {
            if (!can_retarget_initial(q, packet, length, src, src_len))
                return 0;
            if (q->conn && reset_server_handshake(q))
                return fail(q, "QUIC retarget reset", 0);
            memcpy(&q->peer, src, (size_t)src_len);
            q->peer_len = src_len;
            same_peer = 1;
        }
    }
    if (!q->conn) {
        ngtcp2_pkt_hd first;
        if (length < 1200 || ngtcp2_pkt_decode_hd_long(&first, packet, length) < 0 ||
            first.version != OPQ_VERSION || first.type != NGTCP2_PKT_INITIAL)
            return 0;
        if (init_conn(q, &first, NULL))
            return -1;
    }
    const struct sockaddr *path_peer = src;
    op_socklen path_peer_len = src_len;
    if (asym) {
        path_peer = (const struct sockaddr *)&q->peer;
        path_peer_len = q->peer_len;
    } else if (srv_rebind_cand || (!q->server && q->server_rebound)) {
        const ngtcp2_path *np = ngtcp2_conn_get_path(q->conn);
        if (np && np->remote.addr && np->remote.addrlen > 0) {
            path_peer = np->remote.addr;
            path_peer_len = (op_socklen)np->remote.addrlen;
        } else {
            path_peer = (const struct sockaddr *)&q->peer;
            path_peer_len = q->peer_len;
        }
    }
    ngtcp2_path path = {{(struct sockaddr *)&q->local, q->local_len},
                        {(struct sockaddr *)path_peer, path_peer_len},
                        NULL};
    ngtcp2_pkt_info pi = {0};
    uint64_t progress_before = q->rx_progress_seq;
    opq_rx_auth_ok = 0;
    opq_rx_nonce_len = 0;
    int rv = ngtcp2_conn_read_pkt(q->conn, &path, &pi, packet, length, now_ns());
    int auth_ok = opq_rx_auth_ok;
    uint8_t pkt_nonce[12];
    uint8_t pkt_nonce_len = opq_rx_nonce_len;
    if (pkt_nonce_len >= 12u)
        memcpy(pkt_nonce, opq_rx_nonce, 12u);
    opq_rx_auth_ok = 0;
    opq_rx_nonce_len = 0;
    if (rv) {
        if (!same_peer || !is_fatal_quic_read_err(rv))
            return 0;
        return fail(q, "QUIC packet", rv);
    }
    int progressed = q->rx_progress_seq != progress_before;
    int fresh_nonce = auth_ok && pkt_nonce_len >= 12u && opq_nonce_record(q, pkt_nonce, pkt_nonce_len);
    if (asym && auth_ok)
        q->asymmetric_rx = 1;
    if (q->ready && auth_ok && (progressed || fresh_nonce)) {
        uint64_t rx_now = now_ns();
        q->last_rx_ns = rx_now;
        if (same_peer) {
            q->last_same_peer_rx_ns = rx_now;
        } else if (srv_rebind_cand && progressed && (size_t)src_len <= sizeof(q->peer) &&
                   (!q->last_same_peer_rx_ns ||
                    rx_now >= q->last_same_peer_rx_ns + OPQ_SRV_REBIND_SILENCE_NS)) {
            memcpy(&q->peer, src, (size_t)src_len);
            q->peer_len = src_len;
            q->server_rebound = 1;
            q->last_same_peer_rx_ns = rx_now;
        }
    }
    sync_authenticated_peer(q);
    return 0;
}
int opq_receive(opq *q, const uint8_t *packet, size_t length) {
    return q ? opq_receive_from(q, packet, length, (const struct sockaddr *)&q->peer, q->peer_len)
             : -1;
}
static int receive_packets(opq *q) {
#if defined(__linux__)
    /* Read once per thread; this runs on every receive. Buffers are thread
     * local to keep the event loop's stack small on mobile threads. */
    static OPQ_TLS int mmsg = -1;
    if (mmsg < 0)
        mmsg = quic_env_flag("FASTP2P_QUIC_MMSG", 1);
    if (mmsg) {
        enum { MMSG_BATCH = 16 };
        static OPQ_TLS uint8_t bufs[MMSG_BATCH][2048];
        struct sockaddr_storage peers[MMSG_BATCH];
        struct iovec iovs[MMSG_BATCH];
        struct mmsghdr msgs[MMSG_BATCH];
        int err_budget = 16;
        for (int round = 0; round < OPQ_STEP_BURST / MMSG_BATCH; ++round) {
            memset(msgs, 0, sizeof(msgs));
            for (int b = 0; b < MMSG_BATCH; ++b) {
                iovs[b].iov_base = bufs[b];
                iovs[b].iov_len = sizeof(bufs[b]);
                msgs[b].msg_hdr.msg_name = &peers[b];
                msgs[b].msg_hdr.msg_namelen = sizeof(peers[b]);
                msgs[b].msg_hdr.msg_iov = &iovs[b];
                msgs[b].msg_hdr.msg_iovlen = 1;
            }
            int got = recvmmsg((int)q->fd, msgs, MMSG_BATCH, MSG_DONTWAIT, NULL);
            if (got < 0) {
                if (errno == EINTR || is_transient_icmp_err(errno)) {
                    if (--err_budget < 0)
                        return 0;
                    --round;
                    continue;
                }
                if (errno == EAGAIN || errno == EWOULDBLOCK)
                    return 0;
                if (errno == ENOSYS || errno == EINVAL)
                    break;
                return fail(q, "QUIC receive", 0);
            }
            if (got == 0)
                return 0;
            for (int b = 0; b < got; ++b) {
                if (msgs[b].msg_hdr.msg_flags & MSG_TRUNC)
                    continue;
                op_socklen plen = (op_socklen)msgs[b].msg_hdr.msg_namelen;
                if (!q->ready && !op_address_equal((struct sockaddr *)&peers[b], plen,
                                                   (struct sockaddr *)&q->peer, q->peer_len) &&
                    !can_retarget_initial(q, bufs[b], (size_t)msgs[b].msg_len,
                                          (struct sockaddr *)&peers[b], plen) &&
                    !client_matches_asymmetric_peer(q, bufs[b], (size_t)msgs[b].msg_len,
                                                    (struct sockaddr *)&peers[b], plen))
                    continue;
                if (opq_receive_from(q, bufs[b], (size_t)msgs[b].msg_len,
                                     (struct sockaddr *)&peers[b], plen))
                    return -1;
            }
            if (got < MMSG_BATCH)
                return 0;
        }
        return 0;
    }
#endif
    static OPQ_TLS uint8_t packet[65536];
    int err_budget = 16;
    for (int i = 0; i < OPQ_STEP_BURST; ++i) {
        struct sockaddr_storage peer;
        op_socklen plen = sizeof(peer);
        op_ssize n = op_recvfrom(q->fd, packet, sizeof(packet), MSG_DONTWAIT,
                                 (struct sockaddr *)&peer, &plen);
        if (n < 0) {
            if (errno == EINTR || is_transient_icmp_err(errno)) {
                if (--err_budget < 0)
                    break;
                --i;
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK)
                break;
            return fail(q, "QUIC receive", 0);
        }
        if (!q->ready && !op_address_equal((struct sockaddr *)&peer, plen,
                                           (struct sockaddr *)&q->peer, q->peer_len) &&
            !can_retarget_initial(q, packet, (size_t)n, (struct sockaddr *)&peer, plen) &&
            !client_matches_asymmetric_peer(q, packet, (size_t)n, (struct sockaddr *)&peer, plen))
            continue;
        if (opq_receive_from(q, packet, (size_t)n, (struct sockaddr *)&peer, plen))
            return -1;
    }
    return 0;
}
size_t opq_max_datagram(const opq *q) {
    if (!q || !q->conn || !q->ready || !q->datagram_allowed)
        return 0;
    const ngtcp2_transport_params *rp = ngtcp2_conn_get_remote_transport_params(q->conn);
    if (!rp || rp->max_datagram_frame_size <= 8u)
        return 0;
    size_t peer_cap = rp->max_datagram_frame_size > OPQ_DGRAM_MAX
                          ? OPQ_DGRAM_MAX
                          : (size_t)rp->max_datagram_frame_size;
    if (peer_cap > 4u)
        peer_cap -= 4u;
    size_t path_mtu = q->tx_mtu ? q->tx_mtu : OPQ_MTU_FALLBACK;
    size_t local_cap = path_mtu > 44u ? path_mtu - 44u : 0u;
    return peer_cap < local_cap ? peer_cap : local_cap;
}
/* Next datagram to send: the oldest small one, else the oldest bulk one that
 * has not waited too long. */
static struct qdgram *tx_dg_front(opq *q, uint64_t now) {
    if (q->prio_dg_count)
        return &q->prio_dgrams[q->prio_dg_head];
    while (q->tx_dg_count) {
        struct qdgram *dg = &q->tx_dgrams[q->tx_dg_head];
        if (!q->dg_sojourn_ns || now - dg->queued_ns <= q->dg_sojourn_ns)
            return dg;
        q->tx_dg_head = (q->tx_dg_head + 1u) % OPQ_DGRAM_RING;
        --q->tx_dg_count;
    }
    return NULL;
}
static void tx_dg_pop(opq *q, const struct qdgram *dg) {
    if (q->prio_dg_count && dg == &q->prio_dgrams[q->prio_dg_head]) {
        q->prio_dg_head = (q->prio_dg_head + 1u) % OPQ_DGRAM_PRIO_RING;
        --q->prio_dg_count;
    } else if (q->tx_dg_count) {
        q->tx_dg_head = (q->tx_dg_head + 1u) % OPQ_DGRAM_RING;
        --q->tx_dg_count;
    }
}
static void update_dg_sojourn(opq *q) {
    q->dg_sojourn_ns = 0;
    if (!q->conn || !q->ready)
        return;
    ngtcp2_conn_info info;
    ngtcp2_conn_get_conn_info(q->conn, &info);
    if (!info.latest_rtt || info.latest_rtt == UINT64_MAX)
        return;
    uint64_t limit = 2 * info.smoothed_rtt;
    if (limit < OPQ_DGRAM_SOJOURN_MIN_NS)
        limit = OPQ_DGRAM_SOJOURN_MIN_NS;
    if (limit > OPQ_DGRAM_SOJOURN_MAX_NS)
        limit = OPQ_DGRAM_SOJOURN_MAX_NS;
    q->dg_sojourn_ns = limit;
}
/* After a fallback, offer one full-size datagram now and then. Its ACK proves
 * that the path carries large packets again. Receivers ignore type 0x1f. */
static int probe_mtu(opq *q, uint64_t now) {
    if (!q->ops || !q->ready || q->tx_mtu != OPQ_MTU_FALLBACK || !quic_mtu_1380_enabled())
        return 0;
    if (!q->mtu_probe_at) {
        q->mtu_probe_wait = OPQ_MTU_PROBE_MIN;
        q->mtu_probe_at = now + q->mtu_probe_wait;
    }
    if (now < q->mtu_probe_at)
        return 0;
    uint8_t body[OPQ_MTU_DEFAULT - 44u] = {0x1f};
    ngtcp2_vec vec = {body, sizeof(body)};
    ngtcp2_path_storage path;
    ngtcp2_path_storage_zero(&path);
    ngtcp2_pkt_info pi = {0};
    int accepted = 0;
    ngtcp2_ssize n = ngtcp2_conn_writev_datagram(q->conn, &path.path, &pi, q->blocked_packet, OPQ_MTU_DEFAULT,
                                                 &accepted, 0, OPQ_MTU_PROBE_ID, &vec, 1, now);
    if (n < 0)
        return fail(q, "QUIC probe", (int)n);
    if (accepted) {
        q->mtu_probe_wait = q->mtu_probe_wait * 2 < OPQ_MTU_PROBE_MAX ? q->mtu_probe_wait * 2 : OPQ_MTU_PROBE_MAX;
        q->mtu_probe_at = now + q->mtu_probe_wait;
    }
    if (!n)
        return 0;
    const struct sockaddr *dst = path.path.remote.addrlen ? path.path.remote.addr : (const struct sockaddr *)&q->peer;
    op_socklen len = path.path.remote.addrlen ? (op_socklen)path.path.remote.addrlen : q->peer_len;
    /* An interface that refuses this size is one more lost probe. */
    q->tx_mtu = OPQ_MTU_DEFAULT;
    int rv = send_packet_to(q, dst, len, q->blocked_packet, (size_t)n);
    q->tx_mtu = OPQ_MTU_FALLBACK;
    return rv < 0 ? -1 : 0;
}
static struct rate_sample rate_now(const opq *q, uint64_t now) {
    ngtcp2_conn_info i = {0};
    ngtcp2_conn_get_conn_info(q->conn, &i);
    uint64_t gone = i.bytes_in_flight + i.bytes_lost;
    return (struct rate_sample){now, i.bytes_sent > gone ? i.bytes_sent - gone : 0,
                                q->waited_ns + (q->wait_since ? now - q->wait_since : 0)};
}
static void sample_rate(opq *q, uint64_t now) {
    if (q->wait_since)
        q->waited_ns += now - q->wait_since;
    q->wait_since = 0;
    if (q->ops && (!q->rate_count || now - q->rate[(q->rate_count - 1) % OPQ_RATE_SLOTS].at >= OPQ_RATE_STEP))
        q->rate[q->rate_count++ % OPQ_RATE_SLOTS] = rate_now(q, now);
}
/* The window over RTT says nothing here: it also grows while the
 * application sends little. Count what really arrived instead. */
static void measure_rate(const opq *q, uint64_t now, opq_stats *out) {
    if (!q->rate_count)
        return;
    struct rate_sample end = rate_now(q, now), after = end, from = end;
    uint64_t start = now > OPQ_RATE_SPAN ? now - OPQ_RATE_SPAN : 0;
    unsigned kept = q->rate_count < OPQ_RATE_SLOTS ? q->rate_count : OPQ_RATE_SLOTS;
    for (unsigned k = 1; k <= kept && from.at > start; ++k) {
        after = from;
        from = q->rate[(q->rate_count - k) % OPQ_RATE_SLOTS];
    }
    if (from.at < start) { /* the window starts between two samples */
        double part = (double)(start - from.at) / (double)(after.at - from.at);
        if (after.delivered > from.delivered)
            from.delivered += (uint64_t)(part * (double)(after.delivered - from.delivered));
        from.waited += (uint64_t)(part * (double)(after.waited - from.waited));
        from.at = start;
    }
    uint64_t span = now - from.at;
    if (span < 2 * OPQ_RATE_STEP || end.delivered < from.delivered)
        return;
    out->delivery_bps = (uint64_t)((double)(end.delivered - from.delivered) * 8e9 / (double)span);
    out->waiting_percent = (unsigned)((end.waited - from.waited) * 100 / span);
}
static int flush_packets(opq *q) {
    q->more_tx = 0;
    if (!q->conn)
        return 0;
    uint64_t now = now_ns();
    sample_rate(q, now);
    if (ngtcp2_conn_get_expiry(q->conn) <= now) {
        uint64_t pto = ngtcp2_conn_get_pto(q->conn);
        int rv = ngtcp2_conn_handle_expiry(q->conn, now);
        if (rv)
            return fail(q, "QUIC timer", rv);
        /* Timeout probes carry the next datagram. If only large ones wait, a
         * narrow path drops every probe too, and nothing would ever move. */
        if (q->ops && q->tx_mtu > OPQ_MTU_FALLBACK && q->big_dg_since && now > q->big_dg_since + 2 * pto &&
            now > q->last_rx_ns + pto) {
            q->tx_mtu = OPQ_MTU_FALLBACK;
            q->big_dg_since = 0;
        }
        if (q->ready && q->tx_mtu > OPQ_MTU_FALLBACK && q->big_tx_active && q->pending > 0 &&
            q->total_acked == q->big_tx_acked_snap) {
            uint64_t pto_min = pto > UINT64_C(20000000) ? (pto * 3u) / 4u : pto;
            if (!q->big_tx_sent_ns || now >= q->big_tx_sent_ns + pto_min) {
                q->big_tx_sent_ns = now;
                if (++q->big_tx_pto_streak >= 2u) {
                    q->tx_mtu = OPQ_MTU_FALLBACK;
                    q->big_tx_active = 0;
                    q->big_tx_pto_streak = 0;
                    q->big_tx_sent_ns = 0;
                }
            }
        }
    }
    if (!q->server && q->stream == -1 && q->ready)
        (void)ngtcp2_conn_open_bidi_stream(q->conn, &q->stream, NULL);
    if (q->blocked_len) {
        const struct sockaddr *bpeer = (!q->server && q->server_rebound)
                                           ? (const struct sockaddr *)&q->peer
                                           : (q->blocked_peer_len
                                                  ? (const struct sockaddr *)&q->blocked_peer
                                                  : (const struct sockaddr *)&q->peer);
        op_socklen bplen = (!q->server && q->server_rebound)
                               ? q->peer_len
                               : (q->blocked_peer_len ? q->blocked_peer_len : q->peer_len);
        int rv = send_packet_to(q, bpeer, bplen, q->blocked_packet, q->blocked_len);
        if (rv < 0)
            return -1;
        if (rv == 1) {
            q->wait_since = now;
            return 0;
        }
        if (rv == 0 && q->ready && q->tx_mtu > OPQ_MTU_FALLBACK && !q->blocked_has_dg &&
            !q->blocked_session &&
            q->blocked_len > OPQ_MTU_FALLBACK && !q->big_tx_active) {
            q->big_tx_active = 1;
            q->big_tx_acked_snap = q->total_acked;
            q->big_tx_sent_ns = now;
            q->big_tx_pto_streak = 0;
        }
        if (rv == 2 && q->blocked_has_dg)
            push_oversized_datagram(q, q->blocked_dg.data, q->blocked_dg.len);
        q->blocked_len = 0;
        q->blocked_peer_len = 0;
        q->blocked_has_dg = 0;
    }
    if (probe_mtu(q, now))
        return -1;
    update_dg_sojourn(q);
    int emitted = 0;
    int dg_cwnd_blocked = 0;
    int stream_idle = 0;
    int session_idle = !q->ops || !q->ready;
    size_t pkt_cap = q->ready && q->tx_mtu >= OPQ_MTU_FALLBACK ? q->tx_mtu : OPQ_MTU_FALLBACK;
    if (pkt_cap > sizeof(q->blocked_packet))
        pkt_cap = sizeof(q->blocked_packet);
    for (int i = 0; i < OPQ_STEP_BURST; ++i) {
        struct qchunk *p = q->head;
        while (p && p->sent == p->len)
            p = p->next;
        int can_send_stream = !stream_idle;
        int can_send_dg = !dg_cwnd_blocked && opq_dgram_queued(q) > 0 && q->ready;
        if (!can_send_stream && !can_send_dg && session_idle)
            break;
        ngtcp2_path_storage path;
        ngtcp2_path_storage_zero(&path);
        ngtcp2_pkt_info pi = {0};
        ngtcp2_ssize accepted = -1;
        ngtcp2_ssize n = 0;
        struct qdgram *sent_dg = NULL;
        /* Share with stream 0 and overlay packets, but go first otherwise:
         * the idle stream 0 write below only flushes ACKs. */
        opq_item item;
        int session = !session_idle && ((!p && !can_send_dg) || (i & 1) == 0);
        op_ssize taken = -1;
        if (session) {
            memset(&item, 0, sizeof(item));
            if (!q->ops->pick(q->ops_user, &item, opq_max_datagram(q))) {
                session_idle = 1;
                continue;
            }
            ngtcp2_vec vecs[OPQ_ITEM_VECS];
            for (unsigned k = 0; k < item.count; ++k)
                vecs[k] = (ngtcp2_vec){(uint8_t *)item.vec[k].data, item.vec[k].size};
            if (item.datagram) {
                int dg_accepted = 0;
                n = ngtcp2_conn_writev_datagram(q->conn, &path.path, &pi, q->blocked_packet, pkt_cap,
                                                &dg_accepted, 0,
                                                vecs[0].len > OPQ_MTU_FALLBACK - 44u ? 1u : 0u,
                                                vecs, 1, now_ns());
                if (dg_accepted)
                    taken = 1;
            } else {
                /* Only datagrams report the loss of large packets so far, so
                 * keep streams at the size every path carries. */
                n = ngtcp2_conn_writev_stream(q->conn, &path.path, &pi, q->blocked_packet,
                                              OPQ_MTU_FALLBACK, &accepted,
                                              item.fin ? NGTCP2_WRITE_STREAM_FLAG_FIN : 0, item.sid,
                                              vecs, item.count, now_ns());
                if (n == NGTCP2_ERR_STREAM_DATA_BLOCKED || n == NGTCP2_ERR_STREAM_SHUT_WR ||
                    n == NGTCP2_ERR_STREAM_NOT_FOUND) {
                    q->ops->sent(q->ops_user, &item, -1, 1);
                    continue;
                }
                taken = (op_ssize)accepted;
            }
            if (n < 0)
                return fail(q, "QUIC session", (int)n);
            if (!n) {
                q->ops->sent(q->ops_user, &item, taken, 0);
                session_idle = 1;
                q->wait_since = now;
                continue;
            }
            if (!item.datagram)
                q->ops->sent(q->ops_user, &item, taken, 0);
            else if (vecs[0].len > OPQ_MTU_FALLBACK - 44u && taken > 0 && !q->big_dg_since)
                q->big_dg_since = now_ns();
        }
        int pick_dg = !session && can_send_dg && (!can_send_stream || !p || (i & 1) == 1);
        if (pick_dg) {
            struct qdgram *dg = tx_dg_front(q, now_ns());
            if (!dg)
                continue;
            size_t max_dg = opq_max_datagram(q);
            if (!max_dg || dg->len > max_dg) {
                push_oversized_datagram(q, dg->data, dg->len);
                tx_dg_pop(q, dg);
                continue;
            }
            int dg_accepted = 0;
            uint64_t dg_id = dg->len > OPQ_MTU_FALLBACK - 44u ? 1u : 0u;
            ngtcp2_vec dvec = {dg->data, dg->len};
            n = ngtcp2_conn_writev_datagram(q->conn, &path.path, &pi, q->blocked_packet, pkt_cap,
                                            &dg_accepted, 0, dg_id, &dvec, 1, now_ns());
            if (n < 0)
                return fail(q, "QUIC datagram", (int)n);
            if (dg_accepted != 0) {
                sent_dg = dg;
            } else if (!n) {
                dg_cwnd_blocked = 1;
                q->wait_since = now;
                if (can_send_stream)
                    continue;
                break;
            }
            if (!n) {
                if (sent_dg)
                    tx_dg_pop(q, sent_dg);
                break;
            }
        } else if (!session) {
            uint8_t empty = 0;
            ngtcp2_vec vec = {NULL, 0};
            int announce_stream = !q->server && q->ready && q->stream >= 0 && !q->stream_opened && !p;
            int64_t sid = (p || announce_stream) && q->stream >= 0 ? q->stream : -1;
            if (sid >= 0) {
                if (p) {
                    vec.base = p->data + p->sent;
                    vec.len = p->len - p->sent;
                } else {
                    vec.base = &empty;
                    vec.len = 0;
                }
            }
            n = ngtcp2_conn_writev_stream(q->conn, &path.path, &pi, q->blocked_packet, pkt_cap,
                                          &accepted, 0, sid, &vec, sid >= 0 ? 1 : 0, now_ns());
            if (n == NGTCP2_ERR_STREAM_DATA_BLOCKED) {
                stream_idle = 1;
                if (can_send_dg)
                    continue;
                break;
            }
            if (n < 0)
                return fail(q, "QUIC stream", (int)n);
            if (sid >= 0 && accepted >= 0)
                q->stream_opened = 1;
            if (accepted > 0 && p)
                p->sent += (size_t)accepted;
            if (!n) {
                if (p && p->sent < p->len)
                    q->wait_since = now;
                stream_idle = 1;
                if (can_send_dg)
                    continue;
                break;
            }
        }
        const struct sockaddr *dst =
            (!q->server && q->server_rebound)
                ? (const struct sockaddr *)&q->peer
                : ((path.path.remote.addr && path.path.remote.addrlen > 0)
                       ? path.path.remote.addr
                       : (const struct sockaddr *)&q->peer);
        op_socklen dst_len =
            (!q->server && q->server_rebound)
                ? q->peer_len
                : ((path.path.remote.addr && path.path.remote.addrlen > 0)
                       ? (op_socklen)path.path.remote.addrlen
                       : q->peer_len);
        sync_authenticated_peer(q);
        int rv = send_packet_to(q, dst, dst_len, q->blocked_packet, (size_t)n);
        if (rv < 0)
            return -1;
        /* Too big for the interface: offer it again at the lower limit. */
        if (session && item.datagram)
            q->ops->sent(q->ops_user, &item, rv == 2 ? -1 : taken, 0);
        if (rv == 2 && pkt_cap > OPQ_MTU_FALLBACK) {
            pkt_cap = OPQ_MTU_FALLBACK;
            q->big_tx_active = 0;
            q->big_tx_pto_streak = 0;
            q->big_tx_sent_ns = 0;
        }
        if (rv == 1) {
            if (sent_dg) {
                q->blocked_dg = *sent_dg;
                q->blocked_has_dg = 1;
                tx_dg_pop(q, sent_dg);
            } else {
                q->blocked_has_dg = 0;
            }
            q->wait_since = now;
            q->blocked_len = (size_t)n;
            q->blocked_session = session;
            if ((size_t)dst_len <= sizeof(q->blocked_peer)) {
                memcpy(&q->blocked_peer, dst, (size_t)dst_len);
                q->blocked_peer_len = dst_len;
            }
            break;
        }
        if (sent_dg) {
            if (rv == 2)
                push_oversized_datagram(q, sent_dg->data, sent_dg->len);
            tx_dg_pop(q, sent_dg);
        }
        if (rv == 0) {
            if (q->ready && q->tx_mtu > OPQ_MTU_FALLBACK && !sent_dg && !session &&
                (size_t)n > OPQ_MTU_FALLBACK && !q->big_tx_active) {
                q->big_tx_active = 1;
                q->big_tx_acked_snap = q->total_acked;
                q->big_tx_sent_ns = now_ns();
                q->big_tx_pto_streak = 0;
            }
            ++emitted;
        }
        pkt_cap = q->ready && q->tx_mtu >= OPQ_MTU_FALLBACK ? q->tx_mtu : OPQ_MTU_FALLBACK;
        if (pkt_cap > sizeof(q->blocked_packet))
            pkt_cap = sizeof(q->blocked_packet);
    }
    q->more_tx = (emitted == OPQ_STEP_BURST && !q->blocked_len) ? 1 : 0;
    return 0;
}
int opq_step(opq *q) {
    if (!q || q->failed || (!q->shared && receive_packets(q)))
        return -1;
    if (flush_packets(q))
        return -1;
    if (!q->failed && (q->peer_fin || q->stream_closed) && !q->rxlen)
        return fail(q, "QUIC stream closed by peer", 0);
    return 0;
}
int opq_flush_tx(opq *q) {
    if (!q || q->failed)
        return -1;
    return flush_packets(q);
}
int opq_write_datagram(opq *q, const void *data, size_t len) {
    if (!q || q->failed)
        return -1;
    size_t max_dg = opq_max_datagram(q);
    if (!len || !max_dg || len > max_dg || len > OPQ_DGRAM_MAX)
        return -1;
    uint64_t now = now_ns();
    if (len <= OPQ_DGRAM_PRIO_MAX) {
        if (!q->prio_dgrams)
            q->prio_dgrams = malloc(OPQ_DGRAM_PRIO_RING * sizeof(*q->prio_dgrams));
        if (q->prio_dgrams && q->prio_dg_count < OPQ_DGRAM_PRIO_RING) {
            unsigned slot = (q->prio_dg_head + q->prio_dg_count) % OPQ_DGRAM_PRIO_RING;
            q->prio_dgrams[slot].queued_ns = now;
            q->prio_dgrams[slot].len = (uint16_t)len;
            memcpy(q->prio_dgrams[slot].data, data, len);
            ++q->prio_dg_count;
            return 0;
        }
    }
    if (!q->tx_dgrams) {
        q->tx_dgrams = malloc(OPQ_DGRAM_RING * sizeof(*q->tx_dgrams));
        if (!q->tx_dgrams)
            return -1;
    }
    if (q->tx_dg_count == OPQ_DGRAM_RING) {
        q->tx_dg_head = (q->tx_dg_head + 1u) % OPQ_DGRAM_RING;
        --q->tx_dg_count;
    }
    unsigned slot = (q->tx_dg_head + q->tx_dg_count) % OPQ_DGRAM_RING;
    q->tx_dgrams[slot].queued_ns = now;
    q->tx_dgrams[slot].len = (uint16_t)len;
    memcpy(q->tx_dgrams[slot].data, data, len);
    ++q->tx_dg_count;
    return 0;
}
size_t opq_read_datagram(opq *q, void *data, size_t cap) {
    if (!q || (!data && cap))
        return 0;
    while (q->rx_dg_count > 0) {
        struct qdgram *dg = &q->rx_dgrams[q->rx_dg_head];
        uint16_t len = dg->len;
        q->rx_dg_head = (q->rx_dg_head + 1u) % OPQ_DGRAM_RING;
        --q->rx_dg_count;
        if (len <= cap) {
            memcpy(data, dg->data, len);
            return len;
        }
    }
    return 0;
}
size_t opq_pop_oversized_datagram(opq *q, void *data, size_t cap) {
    if (!q || (!data && cap))
        return 0;
    while (q->fb_dg_count > 0) {
        struct qdgram *dg = &q->fb_dgrams[q->fb_dg_head];
        uint16_t len = dg->len;
        q->fb_dg_head = (q->fb_dg_head + 1u) % OPQ_DGRAM_RING;
        --q->fb_dg_count;
        if (len <= cap) {
            memcpy(data, dg->data, len);
            return len;
        }
    }
    return 0;
}
size_t opq_dgram_queued(const opq *q) {
    return q ? q->tx_dg_count + q->prio_dg_count : 0;
}
int opq_write_blocked(const opq *q) {
    return q && q->blocked_len > 0;
}
int opq_has_more_tx(const opq *q) {
    return q && q->more_tx;
}
uint64_t opq_expiry(const opq *q) {
    if (!q || !q->conn || q->failed)
        return UINT64_MAX;
    return ngtcp2_conn_get_expiry(q->conn);
}
int opq_write(opq *q, const void *data, size_t len) {
    if (!q || q->failed || len > QLIMIT - q->pending)
        return -1;
    if (!len)
        return 0;
    struct qchunk *p = malloc(sizeof(*p) + len);
    if (!p)
        return -1;
    p->next = NULL;
    p->offset = q->next_offset;
    p->len = len;
    p->sent = 0;
    memcpy(p->data, data, len);
    if (q->tail)
        q->tail->next = p;
    else
        q->head = p;
    q->tail = p;
    q->pending += len;
    q->next_offset += len;
    return 0;
}
size_t opq_read(opq *q, void *data, size_t cap) {
    if (!q || (!data && cap))
        return 0;
    size_t n = q->rxlen < cap ? q->rxlen : cap;
    if (n) {
        size_t first = q->rxcap - q->rxoff;
        if (first > n) first = n;
        memcpy(data, q->rx + q->rxoff, first);
        if (n > first) memcpy((uint8_t *)data + first, q->rx, n - first);
        q->rxlen -= n;
        if (q->rxlen) {
            q->rxoff += n;
            if (q->rxoff >= q->rxcap) q->rxoff -= q->rxcap;
        } else q->rxoff = 0;
        if (q->conn) {
            if (q->stream >= 0 && !q->peer_fin && !q->stream_closed)
                ngtcp2_conn_extend_max_stream_offset(q->conn, q->stream, n);
            ngtcp2_conn_extend_max_offset(q->conn, n);
        }
    }
    return n;
}
size_t opq_pending(const opq *q) {
    return q ? q->pending : 0;
}
size_t opq_tx_avail(const opq *q) {
    if (!q || q->failed || q->pending >= QLIMIT)
        return 0;
    return QLIMIT - q->pending;
}
uint64_t opq_last_rx_ns(const opq *q) {
    return q ? q->last_rx_ns : 0;
}
int opq_ready(const opq *q) {
    return q && q->ready;
}
int opq_peer_digest(opq *q, uint8_t out[32]) {
    if (!q || !q->tls || q->failed)
        return -1;
    X509 *certificate = SSL_get1_peer_certificate(q->tls);
    if (!certificate)
        return -1;
    unsigned length = 0;
    int rv = X509_digest(certificate, EVP_sha256(), out, &length) && length == 32 ? 0 : -1;
    X509_free(certificate);
    return rv;
}
int opq_identity_digest(uint8_t out[32]) {
    fp_identity *id = get_identity();
    if (!id)
        return -1;
    memcpy(out, id->digest, 32);
    return 0;
}
int opq_session_attach(opq *q, const opq_session_ops *ops, void *user) {
    if (!q || q->failed || !q->ready || !q->conn || q->ops || !ops)
        return -1;
    q->ops = ops;
    q->ops_user = user;
    ngtcp2_conn_extend_max_streams_uni(q->conn, OPQ_UNI_STREAMS);
    return 0;
}
void opq_session_detach(opq *q) {
    if (q) {
        q->ops = NULL;
        q->ops_user = NULL;
    }
}
int opq_session_support(const opq *q) {
    if (!q || !q->conn || !q->ready)
        return 0;
    const ngtcp2_transport_params *rp = ngtcp2_conn_get_remote_transport_params(q->conn);
    if (!rp)
        return 0;
    if (!rp->initial_max_stream_data_uni || opq_max_datagram(q) < OPQ_MTU_FALLBACK - 44u)
        return -1;
    return q->uni_limit > 0;
}
int opq_open_stream(opq *q, void *stream, int64_t *sid) {
    return !q || q->failed || !q->conn || !q->ready || !q->uni_limit ||
                   ngtcp2_conn_open_uni_stream(q->conn, sid, stream) ? -1 : 0;
}
void opq_stream_credit(opq *q, int64_t sid, uint64_t bytes) {
    if (q && !q->failed && q->conn && bytes)
        (void)ngtcp2_conn_extend_max_stream_offset(q->conn, sid, bytes);
}
void opq_stream_abort(opq *q, int64_t sid) {
    if (!q || q->failed || !q->conn || sid <= 0)
        return;
    if (ngtcp2_conn_is_local_stream(q->conn, sid))
        (void)ngtcp2_conn_shutdown_stream_write(q->conn, 0, sid, 0);
    else
        (void)ngtcp2_conn_shutdown_stream_read(q->conn, 0, sid, 0);
}
int opq_get_stats(const opq *q, opq_stats *out) {
    if (!q || !q->conn || !out)
        return -1;
    ngtcp2_conn_info info = {0};
    ngtcp2_conn_get_conn_info(q->conn, &info);
    int measured = info.latest_rtt && info.latest_rtt != UINT64_MAX;
    *out = (opq_stats){
        .rtt_ns = measured ? info.smoothed_rtt : 0,
        .rtt_min_ns = measured ? info.min_rtt : 0,
        .rtt_var_ns = measured ? info.rttvar : 0,
        .sent = info.pkt_sent, .lost = info.pkt_lost,
        .bytes_sent = info.bytes_sent, .bytes_received = info.bytes_recv,
    };
    measure_rate(q, now_ns(), out);
    return 0;
}
int opq_export(const opq *q, const char *label, uint8_t *out, size_t size) {
    return q && q->tls && q->ready && !q->failed &&
           SSL_export_keying_material(q->tls, out, size, label, strlen(label), NULL, 0, 0) == 1 ? 0 : -1;
}
const char *opq_error(const opq *q) {
    return q ? q->error : "QUIC initialization failed";
}
void opq_free(opq *q) {
    if (!q)
        return;
    if (q->conn)
        ngtcp2_conn_del(q->conn);
    if (q->tls) {
        SSL_set_app_data(q->tls, NULL);
        SSL_free(q->tls);
    }
    if (q->native_tls)
        ngtcp2_crypto_ossl_ctx_del(q->native_tls);
    if (q->tls_context)
        SSL_CTX_free(q->tls_context);
    while (q->head) {
        struct qchunk *p = q->head;
        q->head = p->next;
        free(p);
    }
    free(q->tx_dgrams);
    free(q->prio_dgrams);
    free(q->rx_dgrams);
    free(q->fb_dgrams);
    free(q->rx);
    free(q);
}
