#include "fp_route_stats.h"

const char *fp_route_name(fp_route_kind kind) {
    static const char *const names[] = {"none", "site", "node", "direct", "relay"};
    return (unsigned)kind < FP_ROUTE_COUNT ? names[kind] : names[0];
}

void fp_route_sent(fp_route_stats *s, fp_route_kind kind, uint64_t bytes,
                   uint64_t now, int verified, int direct_expired) {
    if (kind <= FP_ROUTE_NONE || kind >= FP_ROUTE_COUNT || !bytes)
        return;
    s->bytes[kind].tx += bytes;
    s->last_tx = now;
    if (s->last == kind)
        return;
    s->previous = s->last;
    s->last = kind;
    s->changed_at = now;
    if (!s->previous) {
        s->reason = "first_tx";
        return;
    }
    ++s->switches;
    if (s->previous == FP_ROUTE_DIRECT) {
        s->fallback_at = now;
        s->measuring = 1;
        s->returned = 0;
        s->reason = direct_expired ? "direct_expired" : "direct_not_selected";
    } else if (kind == FP_ROUTE_DIRECT) {
        s->reason = verified ? "direct_verified" : "native_ready";
        if (s->measuring && now >= s->fallback_at) {
            s->return_ns = now - s->fallback_at;
            s->returned = 1;
            s->measuring = 0;
        }
    } else if (kind == FP_ROUTE_NODE) {
        s->reason = "node_verified";
    } else {
        s->reason = kind == FP_ROUTE_SITE ? "site_selected" : "relay_selected";
    }
    s->history[(s->switches - 1) % FP_ROUTE_HISTORY] = (fp_route_event){
        .from = s->previous, .to = kind, .reason = s->reason, .at = now
    };
}

void fp_route_received(fp_route_stats *s, fp_route_kind kind, uint64_t bytes) {
    if (kind > FP_ROUTE_NONE && kind < FP_ROUTE_COUNT)
        s->bytes[kind].rx += bytes;
}
