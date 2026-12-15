#ifndef FP_NODE_DIAL_H
#define FP_NODE_DIAL_H

#include "secure.h"
#include <stdbool.h>
#include <stdint.h>

/* Single-owner transfer between transport attempts. No socket, tunnel slot,
 * QUIC handle, derived path proof or implicit permission to renew a lease. */
typedef struct {
    uint64_t grant, session, until, next;
    fp_crypto crypto;
    uint8_t secret[FP_SESSION_SECRET], ticket[16], retries;
    char provider[32], remote[32];
    bool owner;
} fp_node_dial;

static inline bool fp_node_unused(const fp_crypto *state) {
    return !state->broken && !state->tx_seq && !state->rx_started;
}

#endif
