#ifndef FP_NODE_H
#define FP_NODE_H
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>

enum { FP_NODE_DEFAULT = 4, FP_NODE_CAPACITY = 64, FP_NODE_BATCH = 4, FP_NODE_QUICK_TRIES = 6, FP_NODE_RETRIES = 7 };
/* One bounded sweep. Only a request actually emitted consumes the batch.
 * The cursor survives early exits and handles membership changes. */
static inline bool fp_node_next(unsigned *cursor, unsigned peers, unsigned *remaining,
                                unsigned sent, unsigned *index) {
    if (!peers || !*remaining || sent >= FP_NODE_BATCH)
        return false;
    *index = *cursor % peers;
    *cursor = (*index + 1) % peers;
    --*remaining;
    return true;
}

typedef struct {
    uint64_t session, endpoints[2], expires;
    uint8_t tickets[2][16];
    bool joined[2];
} fp_node_permit;

typedef struct {
    fp_node_permit permits[FP_NODE_CAPACITY];
} fp_node_table;

/* New JOINs have no shared network credential. The control channel supplies
 * a different random ticket for each leg. Renewals never clear consumption. */
bool fp_node_allow(fp_node_table *table, const uint8_t *msg, size_t len, uint64_t now);
bool fp_node_join(fp_node_table *table, uint64_t session, uint64_t from, uint64_t to,
                  const uint8_t ticket[16], uint64_t now);
/* A matching unused side may correlate punch retries, never authorize JOIN. */
bool fp_node_pending(const fp_node_table *table, uint64_t session, uint64_t from, uint64_t now);
bool fp_node_live(const fp_node_table *table, uint64_t session, uint64_t now);
#endif
