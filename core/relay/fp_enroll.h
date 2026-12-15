#ifndef FP_ENROLL_H
#define FP_ENROLL_H

#include <openssl/evp.h>
#include <stdbool.h>
#include <stdint.h>

enum { FP_TICKET_MAX = 768, FP_CLAIM_SIZE = 96 };
EVP_PKEY *fp_enroll_open(const char *path);
bool fp_enroll_sign(EVP_PKEY *key, const uint8_t *msg, size_t size, uint8_t sig[64]);
bool fp_enroll_claim(EVP_PKEY *key, const uint8_t nonce[32], uint64_t node,
                     uint8_t proof[FP_CLAIM_SIZE]);
bool fp_ticket_matches(EVP_PKEY *key, const uint8_t *ticket, size_t size, const char *node,
                       const char *url);
#endif
