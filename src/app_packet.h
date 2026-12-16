#ifndef FP_APP_PACKET_H
#define FP_APP_PACKET_H
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include "../core/network/fp_network.h"

enum { FP_FIN = 1, FP_SYN = 2, FP_RST = 4, FP_PSH = 8, FP_ACK = 16 };
enum { FP_APP_MSS = FP_SDWAN_MTU - 40, FP_APP_UDP = FP_SDWAN_MTU - 28 };
typedef struct {
    uint32_t src, dst, seq, ack;
    uint16_t sport, dport, window, mss;
    uint8_t flags;
    bool udp;
    const uint8_t *data;
    size_t length;
} fp_segment;

/* The payload view returned by decode borrows the input packet. Addresses,
 * ports and sequence numbers are host order. No fragments or IP options. */
int fp_segment_decode(fp_segment *s, const uint8_t *packet, size_t length);
int fp_segment_encode(const fp_segment *s, uint8_t *packet, size_t capacity);
int fp_echo_reply(const uint8_t *request, size_t length, uint8_t reply[FP_SDWAN_MTU],
                  uint32_t *src, uint32_t *dst);
#endif
