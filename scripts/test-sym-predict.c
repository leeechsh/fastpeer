#include "../src/sym_predict.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* True when the window of n probes reaches distance d from the observed base,
 * given drift ports of extrapolation. */
static int covers(int32_t drift, uint32_t n, int32_t d) {
    int32_t lead = fp_sym_back_lead(drift, n);
    for (uint32_t i = 0; i < n; ++i)
        if (drift + fp_sym_step(i, lead) == d)
            return 1;
    return 0;
}

int main(void) {
    /* Lead sizing. */
    assert(fp_sym_back_lead(0, 64) == 0);
    assert(fp_sym_back_lead(3, 64) == 0);
    assert(fp_sym_back_lead(4, 64) == 2);
    assert(fp_sym_back_lead(20, 64) == 10);
    assert(fp_sym_back_lead(200, 64) == 24);
    assert(fp_sym_back_lead(200, 0) == 0);

    /* Without a lead the window is unchanged: 1, 2, 3, ... */
    for (uint32_t i = 0; i < 1000; ++i)
        assert(fp_sym_step(i, 0) == 1 + (int32_t)i);

    /* With a lead, n indexes cover [1 - lead, n - lead] exactly once, and the
     * alternating part goes outwards from the extrapolated base. */
    for (int32_t lead = 1; lead <= 96; ++lead) {
        for (uint32_t n = 2u * (uint32_t)lead; n <= 2u * (uint32_t)lead + 300u; n += 7u) {
            char *seen = calloc(n, 1);
            assert(seen);
            for (uint32_t i = 0; i < n; ++i) {
                int32_t step = fp_sym_step(i, lead);
                int32_t slot = step - (1 - lead);
                assert(slot >= 0 && (uint32_t)slot < n);
                assert(!seen[slot]);
                seen[slot] = 1;
            }
            free(seen);
        }
        int32_t last = 0;
        for (uint32_t i = 0; i < 2u * (uint32_t)lead; ++i) {
            int32_t step = fp_sym_step(i, lead);
            int32_t dist = step > 0 ? 2 * step - 1 : 1 - 2 * step;
            assert(dist >= last);
            last = dist;
        }
    }

    /* Rate overestimated twofold: extrapolated 40 ports, the peer moved 22.
     * The forward-only window misses it; the back lead reaches it. */
    assert(fp_sym_back_lead(40, 64) == 20);
    {
        int32_t drift = 40;
        uint32_t n = 64;
        int old_hit = 0;
        for (uint32_t i = 0; i < n; ++i)
            old_hit |= drift + 1 + (int32_t)i == 22;
        assert(!old_hit);
        assert(covers(drift, n, 22));
        /* The window still reaches well ahead of the extrapolated base. */
        assert(covers(drift, n, drift + (int32_t)n - 20));
        assert(!covers(drift, n, drift + (int32_t)n - 19));
    }
    puts("sym-predict ok");
    return 0;
}
