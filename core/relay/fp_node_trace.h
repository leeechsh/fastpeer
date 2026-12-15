#ifndef FP_NODE_TRACE_H
#define FP_NODE_TRACE_H
#include <stdint.h>

/* Owner-thread only. Metadata stays in memory. Never store a grant, tunnel ID,
 * ticket, peer name, address or arbitrary error text in the diagnostic ring. */
enum { FP_NODE_HISTORY = 128 };
typedef enum {
    FP_NR_REQUEST, FP_NR_GRANT, FP_NR_PROBE, FP_NR_SIGNAL, FP_NR_SCHEDULE,
    FP_NR_PUNCH, FP_NR_CANDIDATE, FP_NR_UNDERLAY, FP_NR_QUIC, FP_NR_CONNECTED,
    FP_NR_JOIN, FP_NR_READY, FP_NR_VERIFIED, FP_NR_RETRY, FP_NR_CLOSE,
    FP_NR_PERMIT, FP_NR_ACCEPT, FP_NR_PAIRED, FP_NR_REPLACED, FP_NR_REJECT
} fp_node_event;
typedef struct {
    uint64_t at, seq;
    uint32_t generation, paths;
    unsigned attempt, role;
    fp_node_event event;
    const char *cause; /* Internal constant only. */
} fp_node_record;
typedef struct {
    uint64_t total;
    fp_node_record records[FP_NODE_HISTORY];
} fp_node_trace;
void fp_node_record_event(fp_node_trace *history, fp_node_record record);
const fp_node_record *fp_node_record_at(const fp_node_trace *history, uint64_t seq);
uint32_t fp_node_generation(uint64_t session);
const char *fp_node_event_name(fp_node_event event);
#endif
