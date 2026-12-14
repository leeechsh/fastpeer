#ifndef FP_SITE_WINDOW_H
#define FP_SITE_WINDOW_H

#include "fp_site_connection.h"

/* Local TUN read watermarks, not a remote congestion signal. No influence
 * on FIFO capacity, framing, control reserve or already accepted packets. */
typedef struct {
    unsigned high, written;
    uint64_t blocked_since, clear_since;
} fp_site_window;

static inline void fp_site_window_reset(fp_site_window *w) {
    *w = (fp_site_window){.high = FP_SITE_HIGH};
}

/* Observe one writer pass. Only repeated incomplete data writes without
 * a completed frame are a stall. Isolated EAGAINs must not shrink bursts. */
static inline void fp_site_window_note(fp_site_window *w, uint64_t now, unsigned completed,
                                       bool blocked) {
    if (blocked) {
        w->clear_since = 0;
        w->written = 0;
        if (completed || !w->blocked_since || now < w->blocked_since)
            w->blocked_since = now;
        if (now - w->blocked_since >= UINT64_C(20000000)) {
            w->high = w->high > 2 * FP_SITE_MIN_HIGH ? w->high / 2 : FP_SITE_MIN_HIGH;
            w->blocked_since = now;
        }
        return;
    }
    w->blocked_since = 0;
    if (!completed || w->high == FP_SITE_HIGH)
        return;
    if (!w->clear_since || now < w->clear_since)
        w->clear_since = now;
    if (w->written < FP_SITE_LOW)
        w->written += completed;
    if (w->written >= FP_SITE_LOW && now - w->clear_since >= UINT64_C(250000000)) {
        w->high = w->high + 8 < FP_SITE_HIGH ? w->high + 8 : FP_SITE_HIGH;
        w->written = 0;
        w->clear_since = now;
    }
}

#endif
