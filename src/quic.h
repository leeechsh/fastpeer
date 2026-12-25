#include "platform.h"
#ifndef FASTP2P_QUIC_H
#define FASTP2P_QUIC_H
#include <stddef.h>
#include <stdint.h>

typedef struct opq opq;
#define OPQ_DIRECT_ID_LEN 8
opq *opq_new(op_socket fd, const struct sockaddr *peer, op_socklen peer_len, int server,
             const char *tls_host);
opq *opq_dial_listener(op_socket fd, const struct sockaddr *peer, op_socklen peer_len,
                      const uint8_t id[OPQ_DIRECT_ID_LEN], const char *tls_host);
opq *opq_accept_listener(op_socket fd, const struct sockaddr *peer, op_socklen peer_len);
void opq_set_expected_id(opq *q, const uint8_t id[OPQ_DIRECT_ID_LEN]);
int opq_is_initial(const uint8_t *packet, size_t length);
int opq_initial_tunnel_id(const uint8_t *packet, size_t length, uint8_t id[OPQ_DIRECT_ID_LEN]);
int opq_matches_dcid(const opq *q, const uint8_t *packet, size_t length);
int opq_receive(opq *q, const uint8_t *packet, size_t length);
int opq_receive_from(opq *q, const uint8_t *packet, size_t length, const struct sockaddr *peer,
                     op_socklen peer_len);
int opq_peer_endpoint(const opq *q, struct sockaddr_storage *out, op_socklen *out_len);
int opq_observe(const opq *q, op_socket *fd, op_addr *peer, unsigned *index, uint64_t *rtt_ns);
int opq_step(opq *q);
int opq_flush_tx(opq *q);
int opq_write(opq *q, const void *data, size_t length);
size_t opq_read(opq *q, void *data, size_t capacity);
size_t opq_max_datagram(const opq *q);
int opq_write_datagram(opq *q, const void *data, size_t length);
size_t opq_read_datagram(opq *q, void *data, size_t capacity);
size_t opq_pop_oversized_datagram(opq *q, void *data, size_t capacity);
size_t opq_dgram_queued(const opq *q);
size_t opq_pending(const opq *q);
size_t opq_tx_avail(const opq *q);
uint64_t opq_last_rx_ns(const opq *q);
int opq_write_blocked(const opq *q);
int opq_has_more_tx(const opq *q);
uint64_t opq_expiry(const opq *q);
int opq_ready(const opq *q);
int opq_peer_digest(opq *q, uint8_t out[32]);
int opq_identity_digest(uint8_t out[32]);
const char *opq_error(const opq *q);

/* Session streams and datagrams, beside stream 0 and the legacy datagrams.
 * Each reliable direction is one unidirectional stream. Peers without this
 * advertise no unidirectional window, so neither side ever opens one there.
 * All callbacks run on the owner thread, inside opq_receive*, step or flush,
 * and must not call back into the same opq. */
#define OPQ_UNI_WINDOW (1024u * 1024u)
#define OPQ_UNI_STREAMS 256u
#define OPQ_ITEM_VECS 8
typedef struct {
    int datagram;     /* 1: vec[0] is one whole datagram */
    int64_t sid;
    int fin;          /* the vectors end the stream */
    unsigned count;
    struct { const uint8_t *data; size_t size; } vec[OPQ_ITEM_VECS];
    void *context;
} opq_item;
typedef struct {
    int (*opened)(void *user, int64_t sid, void **stream);
    int (*data)(void *user, void *stream, const uint8_t *data, size_t size, int fin);
    void (*acked)(void *user, void *stream, uint64_t end);
    void (*writable)(void *user, void *stream);
    /* The last use of stream. Its unacknowledged data may be freed now. */
    void (*closed)(void *user, void *stream);
    void (*datagram)(void *user, const uint8_t *data, size_t size);
    /* Next item to send, or 0. It stays valid until sent() reports it. */
    int (*pick)(void *user, opq_item *item, size_t datagram_max);
    /* accepted: stream bytes taken, 1 for a datagram, or -1 for not sent.
     * blocked: the stream has no flow control credit until writable(). */
    void (*sent)(void *user, const opq_item *item, op_ssize accepted, int blocked);
} opq_session_ops;
/* Attach once the peer is authenticated: this grants its first streams. */
int opq_session_attach(opq *q, const opq_session_ops *ops, void *user);
void opq_session_detach(opq *q);
/* 1 ready, 0 not yet, -1 the peer has no session support. */
int opq_session_support(const opq *q);
int opq_open_stream(opq *q, void *stream, int64_t *sid);
void opq_stream_credit(opq *q, int64_t sid, uint64_t bytes);
/* Reset a stream we send, or ask the peer to stop one we receive. */
void opq_stream_abort(opq *q, int64_t sid);
typedef struct {
    uint64_t rtt_ns, rtt_min_ns, rtt_var_ns, sent, lost, bytes_sent, bytes_received;
    /* Over the last second: bits the peer confirmed, and the share of time
     * data waited for the congestion window or the interface. */
    uint64_t delivery_bps;
    unsigned waiting_percent;
} opq_stats;
int opq_get_stats(const opq *q, opq_stats *out);
/* TLS exporter value, equal on both ends of this connection only. */
int opq_export(const opq *q, const char *label, uint8_t *out, size_t size);
void opq_free(opq *q);
#endif
