#ifndef FASTP2P_SYM_PREDICT_H
#define FASTP2P_SYM_PREDICT_H
#include <stdint.h>

/* Symmetric NAT port prediction.
 *
 * The client extrapolates the peer's next mapped port from its last observed
 * port and allocation rate: base + rate * elapsed. When the rate was
 * overestimated the real port lies between the observed and the extrapolated
 * base, which a window that only walks forward never reaches. A back lead
 * spends part of the window behind the extrapolated base. The window keeps its
 * size; it only starts earlier. */

/* Ports to probe behind the extrapolated base: half the extrapolated drift,
 * at most 3/8 of the window. Small drifts keep the forward-only window. */
static inline int32_t fp_sym_back_lead(int32_t drift, uint32_t span) {
    if (drift < 4 || !span)
        return 0;
    int32_t lead = drift / 2;
    int32_t cap = (int32_t)(span * 3u / 8u);
    return lead < cap ? lead : cap;
}

/* Signed distance from the extrapolated base for window index i, in the
 * direction the peer allocates. Without a lead this is 1 + i. With one, the
 * first 2 * lead indexes alternate ahead and behind, closest first
 * (+1, 0, +2, -1, ...), and later indexes continue ahead. Indexes 0..n-1 map
 * to the contiguous range [1 - lead, n - lead] without repeats. */
static inline int32_t fp_sym_step(uint32_t i, int32_t lead) {
    if (lead <= 0)
        return 1 + (int32_t)i;
    if (i < 2u * (uint32_t)lead)
        return (i & 1u) ? -(int32_t)(i >> 1) : 1 + (int32_t)(i >> 1);
    return 1 + (int32_t)i - lead;
}
#endif
