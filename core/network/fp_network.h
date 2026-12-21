#ifndef FP_NETWORK_H
#define FP_NETWORK_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "../peer/fp_route_stats.h"

#define FP_SDWAN_MTU 1280
#define FP_SDWAN_LOCAL (-1)
#define FP_SDWAN_NO_ROUTE (-2)
#define FP_SDWAN_MAX_PEERS 32
#define FP_SDWAN_MAX_ROUTES 128
#define FP_NET_QUEUE_LIMIT 64

typedef struct {
    uint32_t network;
    unsigned bits;
    int owner;
    unsigned char shared;
} fp_sdwan_route;

/* Destinations remembered by fp_net_owner; a power of two. Four slots thrash
 * as soon as a few hosts talk at once. */
#define FP_NET_CACHE_BITS 6
#define FP_NET_CACHE (1u << FP_NET_CACHE_BITS)

/* Build once in prefix order. A platform may exclude a conflicting route
 * afterwards, but must invalidate both positive and negative lookups. */
typedef struct {
    fp_sdwan_route routes[FP_SDWAN_MAX_ROUTES];
    unsigned count;
    unsigned char skipped[FP_SDWAN_MAX_ROUTES];
    uint32_t cache_ip[FP_NET_CACHE];
    int cache_owner[FP_NET_CACHE];
    unsigned char valid[FP_NET_CACHE];
} fp_net_table;

bool fp_net_unicast(uint32_t address);
int fp_net_add(fp_net_table *, uint32_t network, unsigned bits, int owner, int shared);
void fp_net_skip(fp_net_table *, unsigned index);
void fp_net_reset_skips(fp_net_table *);
int fp_net_owner(fp_net_table *, uint32_t address);
int fp_sdwan_ipv4(const uint8_t *packet, size_t length, uint32_t *source, uint32_t *destination);
void fp_sdwan_clamp_tcp_mss(uint8_t *packet, size_t length, uint16_t max_mss);

typedef enum { FP_NET_LOCAL, FP_NET_NATIVE, FP_NET_RELAY } fp_net_origin;
typedef enum { FP_NET_OK, FP_NET_MALFORMED, FP_NET_BAD_SOURCE, FP_NET_BAD_DEST } fp_net_result;
typedef struct {
    uint32_t src, dst;
    int from, to;
} fp_net_packet;

/* Ownership only. The caller must still authenticate the ingress peer
 * and check the grant before local delivery or forwarding. */
fp_net_result fp_net_inspect(fp_net_table *, unsigned peers, fp_net_origin,
                             const uint8_t *, size_t, fp_net_packet *);
int fp_net_hop(int owner, bool central, int center);
/* Only for inspected, authenticated native packets. */
bool fp_net_forward(const fp_net_packet *, bool hub, uint8_t *packet, size_t length);

/* Native is the permitted fallback. A fresh direct proof takes priority
 * over authorized node and site candidates. No path grants are minted here. */
fp_route_kind fp_net_choose(fp_route_kind native, bool direct_verified, bool node, bool site);
bool fp_net_wait(fp_route_kind choice, bool direct_verified, bool pending_grant);

typedef struct {
    uint64_t expires;
    unsigned owner, length;
    uint8_t data[FP_SDWAN_MTU];
} fp_net_pending;
typedef struct {
    fp_net_pending items[FP_NET_QUEUE_LIMIT];
    unsigned count;
} fp_net_queue;

/* Monotonic nanoseconds. The retry callback must not mutate the queue or
 * retain a packet. WAIT keeps it unchanged, FAILED means a send was attempted
 * and its transport already accounted for the drop. */
typedef enum { FP_NET_WAIT, FP_NET_SENT, FP_NET_FAILED, FP_NET_REJECT } fp_net_retry;
typedef fp_net_retry (*fp_net_send_fn)(void *, unsigned, uint8_t *, unsigned, uint64_t);
typedef struct { unsigned sent, rejected, failed; } fp_net_batch;

bool fp_net_enqueue(fp_net_queue *, unsigned peers, unsigned owner, const uint8_t *,
                    size_t length, uint64_t now, uint64_t opening_until);
fp_net_batch fp_net_flush(fp_net_queue *, fp_net_table *, unsigned peers, uint64_t now,
                          fp_net_send_fn, void *user);
unsigned fp_net_clear(fp_net_queue *);

#endif
