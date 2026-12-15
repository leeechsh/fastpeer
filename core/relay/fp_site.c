#include "fp_site.h"
#include "wire.h"

enum { HEADER = 24 };

static int allowed(uint16_t sub) {
    return sub == FP_SITE_DATA || sub == FP_SITE_PROBE || sub == FP_SITE_REPLY;
}

int fp_site_seal(fp_crypto *crypto, uint64_t peer, uint64_t session, uint16_t sub,
                 const void *data, size_t len, uint8_t *out, size_t capacity, size_t *written) {
    if (!peer || !session || !allowed(sub) || !len || len > FP_SITE_MAX || !out ||
        !written || capacity < len + FP_SITE_OVERHEAD)
        return -1;
    size_t n;
    if (fp_seal(crypto, sub, session, data, len, out + HEADER, capacity - HEADER, &n))
        return -1;
    op_put64(out, peer);
    op_put64(out + 8, session);
    op_put32(out + 16, (uint32_t)n);
    op_put16(out + 20, 4);
    op_put16(out + 22, sub);
    *written = HEADER + n;
    return 0;
}

int fp_site_open(fp_crypto *crypto, uint64_t peer, uint64_t session, const uint8_t *msg,
                 size_t len, uint16_t *sub, void *out, size_t capacity, size_t *written) {
    if (!peer || !session || !msg || !sub || !out || !written || len <= FP_SITE_OVERHEAD ||
        len > FP_SITE_MESSAGE || capacity < len - FP_SITE_OVERHEAD ||
        op_u64(msg) != peer || op_u64(msg + 8) != session ||
        op_u32(msg + 16) != len - HEADER || op_u16(msg + 20) != 4)
        return -1;
    uint16_t kind = op_u16(msg + 22);
    if (!allowed(kind))
        return -1;
    int rc = fp_open(crypto, kind, session, msg + HEADER, len - HEADER, out, capacity, written);
    if (!rc)
        *sub = kind;
    return rc;
}
