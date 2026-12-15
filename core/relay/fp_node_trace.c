#include "fp_node_trace.h"
#include <openssl/sha.h>
#include <stddef.h>

uint32_t fp_node_generation(uint64_t session) {
    if (!session)
        return 0;
    unsigned char in[8], digest[SHA256_DIGEST_LENGTH];
    for (unsigned i = 0; i < 8; ++i)
        in[i] = (unsigned char)(session >> (8 * i));
    if (!SHA256(in, sizeof(in), digest))
        return 0;
    /* Short correlation tag only, never used to authorize or index a leg. */
    return (uint32_t)digest[0] << 24 | (uint32_t)digest[1] << 16 |
           (uint32_t)digest[2] << 8 | digest[3];
}

void fp_node_record_event(fp_node_trace *history, fp_node_record record) {
    record.seq = ++history->total;
    history->records[(record.seq - 1) % FP_NODE_HISTORY] = record;
}

const fp_node_record *fp_node_record_at(const fp_node_trace *history, uint64_t seq) {
    if (!seq || seq > history->total || history->total - seq >= FP_NODE_HISTORY)
        return NULL;
    return &history->records[(seq - 1) % FP_NODE_HISTORY];
}

const char *fp_node_event_name(fp_node_event event) {
    static const char *const names[] = {
        "request", "grant", "probe", "signal", "scheduled", "punch", "candidate",
        "underlay", "quic", "connected", "join", "ready", "verified", "retry",
        "close", "permit", "accept", "paired", "replaced", "reject"
    };
    return (unsigned)event < sizeof(names) / sizeof(names[0]) ? names[event] : "unknown";
}
