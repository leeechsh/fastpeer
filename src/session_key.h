#ifndef FP_SESSION_KEY_H
#define FP_SESSION_KEY_H
#include <openssl/evp.h>
#include <stdbool.h>
#include <stdint.h>

/* Mutual proof of device keys inside one session, over its control stream:
 *
 *   caller   -> answerer  service, commit = H(caller key, caller nonce)
 *   answerer -> caller    key, nonce, signature over the offer below
 *   caller   -> answerer  key, nonce, signature over the offer and both
 *
 * The offer includes a value exported from this TLS connection, so a relayed
 * or replayed signature fails. The caller shows its key only to an answerer
 * it has verified. The commitment comes before the answerer's nonce, so
 * neither end can search for a pairing code. */
typedef struct {
    const uint8_t *binding; /* 32 bytes, equal on both ends of the connection */
    uint8_t session;
    const char *caller, *answerer, *service;
    const uint8_t *commit, *key, *nonce; /* 32 bytes each, last two: the answerer's */
} fp_key_offer;

void fp_key_commit(const uint8_t key[32], const uint8_t nonce[32], uint8_t out[32]);
/* What the answerer signs. */
void fp_key_offered(const fp_key_offer *, uint8_t digest[32]);
/* What the caller signs: the offer and its own, now revealed, key and nonce. */
void fp_key_answered(const uint8_t offered[32], const uint8_t key[32], const uint8_t nonce[32],
                     uint8_t digest[32]);
bool fp_key_sign(EVP_PKEY *, bool caller, const uint8_t digest[32], uint8_t signature[64]);
bool fp_key_verify(const uint8_t key[32], bool caller, const uint8_t digest[32], const uint8_t signature[64]);
/* Six digits that both users compare. */
void fp_key_code(const uint8_t answered[32], char code[8]);
bool fp_key_public(EVP_PKEY *, uint8_t key[32]);
bool fp_key_random(uint8_t nonce[32]);
#endif
