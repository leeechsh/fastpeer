#ifndef FP_SITE_AUTH_H
#define FP_SITE_AUTH_H

#include "fp_enroll.h"
#include <stddef.h>
#include <stdint.h>

/* Signed admission for /fastpeer/ only. The legacy site uses TLS certificates. */
enum { FP_AUTH_MAX = 6 + 4096 + 72 };
typedef struct fp_site_identity fp_site_identity;
fp_site_identity *fp_site_identity_load(const char *cert, const char *key);
fp_site_identity *fp_site_ticket(EVP_PKEY *key, const uint8_t *ticket, size_t size);
void fp_site_identity_free(fp_site_identity *identity);
size_t fp_site_proof(const fp_site_identity *identity, const char *endpoint,
                     const uint8_t *challenge, size_t size, uint8_t out[FP_AUTH_MAX]);
#endif
