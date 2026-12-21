#include "fp_network.h"
#include "../path/fp_path.h"
#include <string.h>

static uint32_t prefix_mask(unsigned bits) {
    return bits ? UINT32_MAX << (32 - bits) : 0;
}

bool fp_net_unicast(uint32_t address) {
    return address >= UINT32_C(0x01000000) && (address >> 24) != 127 &&
           (address >> 16) != UINT32_C(0xa9fe) && address < UINT32_C(0xe0000000);
}

int fp_net_add(fp_net_table *state, uint32_t network, unsigned bits, int owner, int shared) {
    if (!bits || bits > 32 || (network & ~prefix_mask(bits)) ||
        owner < FP_SDWAN_LOCAL || owner >= FP_SDWAN_MAX_PEERS)
        return -1;
    for (unsigned i = 0; i < state->count; ++i)
        if (state->routes[i].network == network && state->routes[i].bits == bits)
            return -1;
    if (state->count == FP_SDWAN_MAX_ROUTES)
        return -1;
    unsigned pos = state->count;
    while (pos > 0 && state->routes[pos - 1].bits < bits) {
        state->routes[pos] = state->routes[pos - 1];
        state->skipped[pos] = state->skipped[pos - 1];
        --pos;
    }
    state->routes[pos] = (fp_sdwan_route){network, bits, owner, (unsigned char)(shared != 0)};
    state->skipped[pos] = 0;
    ++state->count;
    memset(state->valid, 0, sizeof(state->valid));
    return 0;
}

void fp_net_skip(fp_net_table *state, unsigned index) {
    if (index < state->count) {
        state->skipped[index] = 1;
        memset(state->valid, 0, sizeof(state->valid));
    }
}

void fp_net_reset_skips(fp_net_table *state) {
    memset(state->skipped, 0, sizeof(state->skipped));
    memset(state->valid, 0, sizeof(state->valid));
}

int fp_net_owner(fp_net_table *state, uint32_t address) {
    if (!state)
        return FP_SDWAN_NO_ROUTE;
    unsigned cslot = ((address ^ (address >> 16)) * 2654435761u) >> (32 - FP_NET_CACHE_BITS);
    if (state->valid[cslot] && state->cache_ip[cslot] == address)
        return state->cache_owner[cslot];
    int owner = FP_SDWAN_NO_ROUTE;
    for (unsigned i = 0; i < state->count; ++i) {
        if (state->skipped[i])
            continue;
        const fp_sdwan_route *route = &state->routes[i];
        if ((address & prefix_mask(route->bits)) == route->network) {
            owner = route->owner;
            break;
        }
    }
    state->cache_ip[cslot] = address;
    state->cache_owner[cslot] = owner;
    state->valid[cslot] = 1;
    return owner;
}

static uint32_t ip_word(const uint8_t *p) {
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

int fp_sdwan_ipv4(const uint8_t *packet, size_t length, uint32_t *source, uint32_t *destination) {
    if (!packet || length < 20 || length > FP_SDWAN_MTU || packet[0] >> 4 != 4 ||
        (packet[0] & 15) < 5 || (size_t)(packet[0] & 15) * 4 > length ||
        ((size_t)packet[2] << 8 | packet[3]) != length)
        return -1;
    *source = ip_word(packet + 12);
    *destination = ip_word(packet + 16);
    return fp_net_unicast(*source) && fp_net_unicast(*destination) ? 0 : -1;
}

static uint16_t sdwan_csum_update16(uint16_t hc, uint16_t old_w, uint16_t new_w) {
    uint32_t sum = (uint32_t)(uint16_t)~hc + (uint32_t)(uint16_t)~old_w + (uint32_t)new_w;
    sum = (sum & 0xffffu) + (sum >> 16);
    sum = (sum & 0xffffu) + (sum >> 16);
    return (uint16_t)~sum;
}

void fp_sdwan_clamp_tcp_mss(uint8_t *packet, size_t length, uint16_t max_mss) {
    if (!packet || length < 44u || max_mss < 536u || (packet[0] >> 4) != 4u)
        return;
    size_t ihl = (size_t)(packet[0] & 0x0fu) * 4u;
    if (ihl < 20u || length < ihl + 24u || packet[9] != 6u)
        return;
    uint16_t frag = ((uint16_t)packet[6] << 8) | packet[7];
    if (frag & 0x1fffu)
        return;
    size_t ip_len = ((size_t)packet[2] << 8) | packet[3];
    if (ip_len < ihl + 24u || ip_len > length)
        return;
    uint8_t *tcp = packet + ihl;
    size_t tcp_avail = ip_len - ihl;
    if (!(tcp[13] & 0x02u) || (tcp[13] & 0x04u))
        return;
    size_t doff = (size_t)(tcp[12] >> 4) * 4u;
    if (doff < 24u || doff > tcp_avail)
        return;
    for (size_t pos = 20u; pos < doff;) {
        uint8_t kind = tcp[pos];
        if (kind == 0u)
            break;
        if (kind == 1u) {
            ++pos;
            continue;
        }
        if (pos + 1u >= doff)
            break;
        uint8_t opt_len = tcp[pos + 1u];
        if (opt_len < 2u || pos + opt_len > doff)
            break;
        if (kind == 2u && opt_len == 4u) {
            uint16_t cur_mss = ((uint16_t)tcp[pos + 2u] << 8) | tcp[pos + 3u];
            if (cur_mss > max_mss) {
                uint16_t hc = ((uint16_t)tcp[16] << 8) | tcp[17];
                if (((pos + 2u) & 1u) == 0u) {
                    tcp[pos + 2u] = (uint8_t)(max_mss >> 8);
                    tcp[pos + 3u] = (uint8_t)max_mss;
                    hc = sdwan_csum_update16(hc, cur_mss, max_mss);
                } else {
                    uint16_t w0_old = ((uint16_t)tcp[pos + 1u] << 8) | tcp[pos + 2u];
                    uint16_t w1_old = ((uint16_t)tcp[pos + 3u] << 8) | tcp[pos + 4u];
                    tcp[pos + 2u] = (uint8_t)(max_mss >> 8);
                    tcp[pos + 3u] = (uint8_t)max_mss;
                    uint16_t w0_new = ((uint16_t)tcp[pos + 1u] << 8) | tcp[pos + 2u];
                    uint16_t w1_new = ((uint16_t)tcp[pos + 3u] << 8) | tcp[pos + 4u];
                    hc = sdwan_csum_update16(hc, w0_old, w0_new);
                    hc = sdwan_csum_update16(hc, w1_old, w1_new);
                }
                tcp[16] = (uint8_t)(hc >> 8);
                tcp[17] = (uint8_t)hc;
            }
            return;
        }
        pos += opt_len;
    }
}

fp_net_result fp_net_inspect(fp_net_table *table, unsigned peers, fp_net_origin origin,
                             const uint8_t *packet, size_t length, fp_net_packet *p) {
    if (fp_sdwan_ipv4(packet, length, &p->src, &p->dst))
        return FP_NET_MALFORMED;
    p->from = fp_net_owner(table, p->src);
    if (origin == FP_NET_LOCAL ? p->from != FP_SDWAN_LOCAL : (unsigned)p->from >= peers)
        return FP_NET_BAD_SOURCE;
    p->to = fp_net_owner(table, p->dst);
    if (p->to == FP_SDWAN_LOCAL)
        return origin == FP_NET_LOCAL ? FP_NET_BAD_DEST : FP_NET_OK;
    return origin != FP_NET_RELAY && (unsigned)p->to < peers ? FP_NET_OK : FP_NET_BAD_DEST;
}

int fp_net_hop(int owner, bool central, int center) {
    return central && center != FP_SDWAN_LOCAL ? center : owner;
}

bool fp_net_forward(const fp_net_packet *p, bool hub, uint8_t *packet, size_t length) {
    if (!hub || p->from < 0 || p->to < 0 || p->from == p->to || length < 20 ||
        packet[8] <= 1 || (packet[0] & 15) < 5 || (size_t)(packet[0] & 15) * 4 > length)
        return false;
    --packet[8];
    packet[10] = packet[11] = 0;
    unsigned sum = 0;
    for (unsigned i = 0; i < (unsigned)(packet[0] & 15) * 4; i += 2)
        sum += ((unsigned)packet[i] << 8) | packet[i + 1];
    while (sum >> 16)
        sum = (sum & 0xffff) + (sum >> 16);
    packet[10] = (uint8_t)(~sum >> 8);
    packet[11] = (uint8_t)~sum;
    return true;
}

fp_route_kind fp_net_choose(fp_route_kind native, bool direct_verified, bool node, bool site) {
    switch (fp_path_prefer(native == FP_ROUTE_DIRECT && direct_verified, node, site)) {
    case FP_PATH_DIRECT: return FP_ROUTE_DIRECT;
    case FP_PATH_PEER_RELAY: return FP_ROUTE_NODE;
    case FP_PATH_SITE: return FP_ROUTE_SITE;
    default: return native;
    }
}

bool fp_net_wait(fp_route_kind choice, bool direct_verified, bool pending_grant) {
    return choice == FP_ROUTE_NONE || (choice == FP_ROUTE_DIRECT && !direct_verified && pending_grant);
}

bool fp_net_enqueue(fp_net_queue *q, unsigned peers, unsigned owner, const uint8_t *packet,
                    size_t length, uint64_t now, uint64_t opening_until) {
    if (peers > FP_SDWAN_MAX_PEERS || owner >= peers || !packet || !length || length > FP_SDWAN_MTU || q->count >= FP_NET_QUEUE_LIMIT)
        return false;
    bool opening = now < opening_until;
    unsigned same = 0;
    for (unsigned i = 0; i < q->count; ++i)
        if (q->items[i].owner == owner && ++same >= (opening ? 20u : 8u))
            return false;
    fp_net_pending *item = &q->items[q->count++];
    item->expires = now + (opening ? UINT64_C(5000000000) : UINT64_C(1500000000));
    item->owner = owner;
    item->length = (unsigned)length;
    memcpy(item->data, packet, length);
    return true;
}

/* Do not let the compiler elide removal of plaintext on teardown. */
static void truncate_queue(fp_net_queue *q, unsigned keep) {
    volatile unsigned char *p = (volatile unsigned char *)(q->items + keep);
    size_t bytes = (q->count - keep) * sizeof(q->items[0]);
    while (bytes--)
        *p++ = 0;
    q->count = keep;
}

unsigned fp_net_clear(fp_net_queue *q) {
    unsigned count = q->count;
    truncate_queue(q, 0);
    return count;
}

fp_net_batch fp_net_flush(fp_net_queue *q, fp_net_table *table, unsigned peers, uint64_t now,
                          fp_net_send_fn retry, void *user) {
    fp_net_batch result = {0};
    unsigned keep = 0;
    bool waiting[FP_SDWAN_MAX_PEERS] = {false};
    for (unsigned i = 0; i < q->count; ++i) {
        fp_net_pending *item = &q->items[i];
        fp_net_packet p;
        if (item->expires <= now || item->owner >= peers || item->owner >= FP_SDWAN_MAX_PEERS ||
            fp_net_inspect(table, peers, FP_NET_LOCAL, item->data, item->length, &p) != FP_NET_OK ||
            p.to != (int)item->owner) {
            ++result.rejected;
            continue;
        }
        /* Do not let a later packet overtake a waiting packet for the same
         * peer. Other peers may still drain during this pass. */
        fp_net_retry action = waiting[item->owner] ? FP_NET_WAIT :
            retry(user, item->owner, item->data, item->length, now);
        switch (action) {
        case FP_NET_WAIT:
            waiting[item->owner] = true;
            if (keep != i)
                q->items[keep] = *item;
            ++keep;
            break;
        case FP_NET_SENT: ++result.sent; break;
        case FP_NET_FAILED: ++result.failed; break;
        default: ++result.rejected; break;
        }
    }
    truncate_queue(q, keep);
    return result;
}
