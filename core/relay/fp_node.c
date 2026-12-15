#include "fp_node.h"
#include "secure.h"
#include "wire.h"
#include <string.h>

bool fp_node_allow(fp_node_table *table, const uint8_t *msg, size_t len, uint64_t now) {
    if (len != 56 || !op_u64(msg) || !op_u64(msg + 8) ||
        op_u64(msg + 8) >= op_u64(msg + 16) || fp_equal(msg + 24, msg + 40, 16))
        return false;
    fp_node_permit *slot = NULL, *previous = NULL;
    for (unsigned i = 0; i < FP_NODE_CAPACITY; ++i) {
        fp_node_permit *p = &table->permits[i];
        if (p->session == op_u64(msg)) {
            if (p->endpoints[0] != op_u64(msg + 8) || p->endpoints[1] != op_u64(msg + 16) ||
                !fp_equal(p->tickets, msg + 24, 32))
                return false;
            slot = p;
            break;
        }
        if (p->endpoints[0] == op_u64(msg + 8) && p->endpoints[1] == op_u64(msg + 16))
            previous = p;
        if (!slot && now >= p->expires)
            slot = p;
    }
    /* One ordered control stream owns this table. A new generation retires
     * both old legs immediately, even if a half-open JOIN is still waiting. */
    if (previous)
        slot = previous;
    if (!slot)
        return false;
    if (slot->session != op_u64(msg)) {
        *slot = (fp_node_permit){.session = op_u64(msg),
                                .endpoints = {op_u64(msg + 8), op_u64(msg + 16)}};
        memcpy(slot->tickets, msg + 24, 32);
    }
    slot->expires = now + UINT64_C(20000000000);
    return true;
}

bool fp_node_join(fp_node_table *table, uint64_t session, uint64_t from, uint64_t to,
                  const uint8_t ticket[16], uint64_t now) {
    for (unsigned i = 0; i < FP_NODE_CAPACITY; ++i) {
        fp_node_permit *p = &table->permits[i];
        if (session != p->session || now >= p->expires)
            continue;
        unsigned side = from > to;
        if (p->joined[side] || p->endpoints[side] != from || p->endpoints[1-side] != to ||
            !fp_equal(p->tickets[side], ticket, 16))
            return false;
        p->joined[side] = true;
        return true;
    }
    return false;
}

bool fp_node_live(const fp_node_table *table, uint64_t session, uint64_t now) {
    for (unsigned i = 0; i < FP_NODE_CAPACITY; ++i)
        if (table->permits[i].session == session && now < table->permits[i].expires)
            return true;
    return false;
}

bool fp_node_pending(const fp_node_table *table, uint64_t session, uint64_t from, uint64_t now) {
    if (!session || !from)
        return false;
    for (unsigned i = 0; i < FP_NODE_CAPACITY; ++i) {
        const fp_node_permit *p = &table->permits[i];
        if (p->session != session || now >= p->expires)
            continue;
        for (unsigned j = 0; j < 2; ++j)
            if (p->endpoints[j] == from && !p->joined[j])
                return true;
    }
    return false;
}
