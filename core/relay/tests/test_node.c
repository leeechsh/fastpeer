#include "fp_node.h"
#include "fp_node_trace.h"
#include "wire.h"
#include <assert.h>
int main(void) {
    fp_node_demand d = {0};
    assert(!fp_node_needed(&d, 1, true, false));
    assert(!fp_node_needed(&d, 2, false, false));
    assert(fp_node_needed(&d, 2 + FP_NODE_COLD_NS, false, false));
    assert(!fp_node_needed(&d, 3 + FP_NODE_COLD_NS, true, false));
    uint64_t now = 4 + FP_NODE_COLD_NS;
    assert(fp_node_touch(&d, now));
    assert(!fp_node_touch(&d, now + 1));
    assert(fp_node_needed(&d, now + FP_NODE_WARM_NS, true, true));
    assert(fp_node_needed(&d, now + FP_NODE_WARM_NS + 1, false, true));
    assert(!fp_node_needed(&d, now + FP_NODE_WARM_NS + 1, true, true));
    assert(fp_node_touch(&d, now + FP_NODE_WARM_NS + 2));
    unsigned cursor = 0, visits[32] = {0};
    for (unsigned turn = 0; turn < 8; ++turn) {
        unsigned left = 32, sent = 0, i;
        while (fp_node_next(&cursor, 32, &left, sent, &i)) {
            ++visits[i];
            ++sent;
        }
        assert(sent == 4);
    }
    for (unsigned i = 0; i < 32; ++i)
        assert(visits[i] == 1);
    cursor = 31;
    unsigned left = 7, sent = 0, index;
    while (fp_node_next(&cursor, 7, &left, sent, &index)) {
        assert(index < 7);
        if (index >= 5)
            ++sent;
    }
    assert(!left && sent == 2 && !fp_node_next(&cursor, 0, &left, 0, &index));
    fp_node_trace trace = {0};
    assert(!fp_node_record_at(&trace, 0));
    for (unsigned i = 0; i <= FP_NODE_HISTORY; ++i)
        fp_node_record_event(&trace, (fp_node_record){.at = i, .event = FP_NR_READY});
    assert(!fp_node_record_at(&trace, 1) && !fp_node_record_at(&trace, trace.total + 1));
    assert(fp_node_record_at(&trace, 2)->at == 1);
    assert(fp_node_record_at(&trace, trace.total)->at == FP_NODE_HISTORY);
    assert(fp_node_generation(0) == 0 && fp_node_generation(1) == 0x7c9fa136u);
    assert(fp_node_generation(1) != fp_node_generation(2));
    fp_node_table t = {0};
    uint8_t g[56] = {0};
    op_put64(g, 7);
    op_put64(g + 8, 8);
    op_put64(g + 16, 9);
    assert(!fp_node_allow(&t, g, 55, 1));
    assert(!fp_node_allow(&t, g, 56, 1));
    g[24] = 1;
    g[40] = 2;
    assert(fp_node_allow(&t, g, 56, 1));
    assert(!fp_node_join(&t, 7, 8, 9, g + 40, 2));
    assert(!fp_node_join(&t, 7, 8, 10, g + 24, 2));
    assert(fp_node_pending(&t, 7, 8, 2));
    assert(!fp_node_pending(&t, 7, 10, 2));
    assert(!fp_node_pending(&t, 7, 8, 20000000001ULL));
    assert(fp_node_join(&t, 7, 8, 9, g + 24, 2));
    assert(!fp_node_pending(&t, 7, 8, 2));
    assert(fp_node_pending(&t, 7, 9, 2));
    assert(fp_node_allow(&t, g, 56, 3));
    assert(!fp_node_join(&t, 7, 8, 9, g + 24, 4));
    assert(fp_node_join(&t, 7, 9, 8, g + 40, 4));
    g[24] = 3;
    assert(!fp_node_allow(&t, g, 56, 5));
    assert(fp_node_live(&t, 7, 20000000002ULL));
    assert(!fp_node_live(&t, 7, 20000000003ULL));
    op_put64(g, 42);
    assert(fp_node_allow(&t, g, 56, 30000000000ULL));
    assert(fp_node_join(&t, 42, 8, 9, g + 24, 30000000001ULL));
    op_put64(g, 43);
    assert(fp_node_allow(&t, g, 56, 30000000002ULL));
    assert(!fp_node_live(&t, 42, 30000000003ULL));
    assert(!fp_node_join(&t, 42, 9, 8, g + 40, 30000000003ULL));
    assert(fp_node_live(&t, 43, 30000000003ULL));
    for (unsigned i = 0; i < FP_NODE_CAPACITY; ++i) {
        op_put64(g + 16, 9+i);
        op_put64(g, 100+i);
        assert(fp_node_allow(&t, g, 56, 31000000000ULL));
    }
    op_put64(g, 200);
    op_put64(g + 16, 100);
    assert(!fp_node_allow(&t, g, 56, 31000000001ULL));
    return 0;
}
