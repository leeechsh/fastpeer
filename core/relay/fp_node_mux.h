#ifndef FP_NODE_MUX_H
#define FP_NODE_MUX_H

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include "wire.h"

/* The authenticated outer stream identifies the immediate peer. Bind each
 * inner frame to a session on that stream, never a user-chosen next hop. */
enum { FP_MUX_HEADER = 10, FP_MUX_ACK = 0xff01, FP_MUX_CLOSE = 0xff02,
       FP_MUX_MOVE = 0xff03, FP_MUX_ACCEPT, FP_MUX_COMMIT, FP_MUX_DONE, FP_MUX_DECLINE,
       FP_MUX_WATER = 128 * 1024 };
typedef struct {
    uint64_t carrier, nonce, next;
    int slot;
    uint16_t phase;
} fp_mux_move;
typedef struct {
    fp_mux_move move;
    uint64_t drain_until;
    uint64_t carrier, session, waiting, accepted, ready, pause;
    unsigned join_retries;
    int slot;
    bool capable, movable;
} fp_mux;

static inline bool fp_mux_bound(const fp_mux *m, int slot, uint64_t carrier, uint64_t session) {
    return carrier && session && m->slot == slot && m->carrier == carrier && m->session == session;
}

/* No recursive frames, keepalives, connection control or arbitrary streams. */
static inline bool fp_mux_length(uint16_t kind, size_t n, size_t mtu, size_t overhead) {
    switch (kind) {
    case FP_MUX_ACK: case FP_MUX_CLOSE: return !n;
    case FP_MUX_MOVE: case FP_MUX_ACCEPT: case FP_MUX_COMMIT: case FP_MUX_DONE:
    case FP_MUX_DECLINE: return n == 16;
    case 10: return n == 32;
    case 11: return n == 8;
    case 13: return n >= overhead + 20 && n <= overhead + mtu;
    case 16: case 17: return n == overhead + mtu || n == overhead + 32;
    default: return false;
    }
}
#endif
