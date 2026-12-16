#ifndef FP_ROUTE_STATS_H
#define FP_ROUTE_STATS_H
#include <stdint.h>

/* Local observations only. Never used to grant, rank or authenticate a path.
 * Zero-initialize per peer on each mesh configuration. Times are monotonic ns. */
typedef enum {
    FP_ROUTE_NONE, FP_ROUTE_SITE, FP_ROUTE_NODE, FP_ROUTE_DIRECT, FP_ROUTE_RELAY, FP_ROUTE_COUNT
} fp_route_kind;

typedef struct {
    uint64_t tx, rx; /* Inner IP bytes accepted by the sender / validated at ingress. */
} fp_route_bytes;

/* Newest successful enqueue transitions, not changes in the predicted route.
 * No pointers into tunnels: history survives socket replacement. */
#define FP_ROUTE_HISTORY 8
typedef struct {
    uint64_t at, proof, lease, probe, rtt, late;
    fp_route_kind from, to;
    const char *reason;
    unsigned attempts, replies, rejected, pending, overdue;
} fp_route_event;

typedef struct {
    fp_route_event history[FP_ROUTE_HISTORY];
    fp_route_bytes bytes[FP_ROUTE_COUNT];
    fp_route_kind last, previous;
    const char *reason;
    uint64_t changed_at, last_tx, switches;
    uint64_t fallback_at, return_ns;
    int measuring, returned;
} fp_route_stats;

const char *fp_route_name(fp_route_kind kind);
void fp_route_sent(fp_route_stats *s, fp_route_kind kind, uint64_t bytes,
                   uint64_t now, int verified, int direct_expired);
void fp_route_received(fp_route_stats *s, fp_route_kind kind, uint64_t bytes);
#endif
