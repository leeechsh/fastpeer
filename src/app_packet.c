#include "app_packet.h"
#include <string.h>

static uint16_t get16(const uint8_t *p) {
    return (uint16_t)((unsigned)p[0] << 8 | p[1]);
}
static uint32_t get32(const uint8_t *p) {
    return (uint32_t)get16(p) << 16 | get16(p + 2);
}
static void put16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}
static void put32(uint8_t *p, uint32_t v) {
    put16(p, (uint16_t)(v >> 16));
    put16(p + 2, (uint16_t)v);
}
static uint16_t checksum(uint32_t sum, const uint8_t *p, size_t n) {
    for (; n >= 2; n -= 2, p += 2)
        sum += get16(p);
    if (n)
        sum += (unsigned)*p << 8;
    while (sum >> 16)
        sum = (sum & 65535) + (sum >> 16);
    return (uint16_t)~sum;
}
static uint16_t transport_sum(const uint8_t *p, size_t n) {
    return checksum(p[9] + (unsigned)n - 20, p + 12, n - 12);
}

int fp_echo_reply(const uint8_t *p, size_t n, uint8_t reply[FP_SDWAN_MTU],
                  uint32_t *src, uint32_t *dst) {
    if (n < 28 || n > FP_SDWAN_MTU || fp_sdwan_ipv4(p, n, src, dst) ||
        p[0] != 0x45 || p[9] != 1 || (get16(p + 6) & 0xbfff) ||
        p[20] != 8 || p[21] || checksum(0, p, 20) || checksum(0, p + 20, n - 20))
        return -1;
    memcpy(reply, p, n);
    put32(reply + 12, *dst);
    put32(reply + 16, *src);
    reply[8] = 64;
    put16(reply + 10, 0);
    put16(reply + 10, checksum(0, reply, 20));
    reply[20] = 0;
    put16(reply + 22, 0);
    put16(reply + 22, checksum(0, reply + 20, n - 20));
    return 0;
}
int fp_segment_decode(fp_segment *s, const uint8_t *p, size_t n) {
    *s = (fp_segment){0};
    if (fp_sdwan_ipv4(p, n, &s->src, &s->dst) || p[0] != 0x45 || n < 28 ||
        (get16(p + 6) & 0xbfff) || checksum(0, p, 20) || (p[9] != 6 && p[9] != 17))
        return -1;
    const uint8_t *h = p + 20;
    s->udp = p[9] == 17;
    s->sport = get16(h);
    s->dport = get16(h + 2);
    if (!s->sport || !s->dport || ((!s->udp || get16(h + 6)) && transport_sum(p, n)))
        return -1;
    unsigned head = 8;
    if (s->udp) {
        if (get16(h + 4) != n - 20)
            return -1;
    } else {
        if (n < 40)
            return -1;
        head = (h[12] >> 4) * 4u;
        if (head < 20 || head > n - 20)
            return -1;
        s->seq = get32(h + 4);
        s->ack = get32(h + 8);
        s->flags = h[13];
        s->window = get16(h + 14);
        for (unsigned i = 20; i < head && h[i];) {
            if (h[i] == 1) {
                ++i;
                continue;
            }
            if (i + 1 >= head || h[i+1] < 2 || i + h[i+1] > head)
                return -1;
            if (h[i] == 2 && h[i+1] == 4)
                s->mss = get16(h + i + 2);
            i += h[i+1];
        }
    }
    s->data = h + head;
    s->length = n - 20 - head;
    return 0;
}

int fp_segment_encode(const fp_segment *s, uint8_t *p, size_t cap) {
    unsigned head = s->udp ? 8 : (s->flags & FP_SYN) ? 24 : 20;
    if (s->length > FP_SDWAN_MTU - 20 - head || cap < 20 + head + s->length ||
        (s->length && !s->data))
        return -1;
    size_t n = 20 + head + s->length;
    memset(p, 0, 20 + head);
    p[0] = 0x45;
    put16(p + 2, (uint16_t)n);
    p[6] = 0x40;
    p[8] = 64;
    p[9] = s->udp ? 17 : 6;
    put32(p + 12, s->src);
    put32(p + 16, s->dst);
    put16(p + 10, checksum(0, p, 20));
    uint8_t *h = p + 20;
    put16(h, s->sport);
    put16(h + 2, s->dport);
    if (s->udp) {
        put16(h + 4, (uint16_t)(n - 20));
    } else {
        put32(h + 4, s->seq);
        put32(h + 8, s->ack);
        h[12] = (uint8_t)(head << 2);
        h[13] = s->flags;
        put16(h + 14, s->window);
        if (head == 24) {
            h[20] = 2;
            h[21] = 4;
            put16(h + 22, s->mss ? s->mss : FP_APP_MSS);
        }
    }
    if (s->length)
        memcpy(h + head, s->data, s->length);
    uint16_t sum = transport_sum(p, n);
    put16(h + (s->udp ? 6 : 16), s->udp && !sum ? 65535 : sum);
    return (int)n;
}
