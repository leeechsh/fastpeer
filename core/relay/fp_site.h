#ifndef FP_SITE_H
#define FP_SITE_H

#include "secure.h"

/* /v1/relay binary messages. The host owns the TLS socket and a fresh crypto
 * context per authenticated peer session. The relay swaps destination for source. */
enum {
    FP_SITE_DATA = 13,
    FP_SITE_PROBE = 0x8001,
    FP_SITE_REPLY = 0x8002,
    FP_SITE_MAX = 1280,
    FP_SITE_OVERHEAD = 16 + 8 + 8 + FP_TAG,
    FP_SITE_MESSAGE = FP_SITE_MAX + FP_SITE_OVERHEAD
};

int fp_site_seal(fp_crypto *crypto, uint64_t peer, uint64_t session, uint16_t sub,
                 const void *data, size_t len, uint8_t *out, size_t capacity, size_t *written);
/* Only dispatch using sub when the return value is 0. -1 drops stale,
 * malformed or replayed packets. -2 requires retiring this crypto context. */
int fp_site_open(fp_crypto *crypto, uint64_t peer, uint64_t session, const uint8_t *msg,
                 size_t len, uint16_t *sub, void *out, size_t capacity, size_t *written);

#endif
