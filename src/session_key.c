#include "session_key.h"
#include "fastp2p_session.h"
#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Every field carries its length, so no two inputs share an encoding. */
typedef struct { const void *data; size_t size; } field;
static void digest_of(const char *label, const field *f, size_t count, uint8_t out[32]) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    bool ok = ctx && EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) == 1 &&
              EVP_DigestUpdate(ctx, label, strlen(label) + 1) == 1;
    for (size_t i = 0; ok && i < count; ++i) {
        uint8_t size = (uint8_t)f[i].size;
        ok = f[i].size < 256 && EVP_DigestUpdate(ctx, &size, 1) == 1 &&
             EVP_DigestUpdate(ctx, f[i].data, f[i].size) == 1;
    }
    /* A random digest matches nothing, so a failure here cannot pass. */
    if (!ok || EVP_DigestFinal_ex(ctx, out, NULL) != 1)
        if (RAND_bytes(out, 32) != 1)
            abort();
    EVP_MD_CTX_free(ctx);
}
void fp_key_commit(const uint8_t key[32], const uint8_t nonce[32], uint8_t out[32]) {
    digest_of("FastPeer session v1 commit", (field[]){{key, 32}, {nonce, 32}}, 2, out);
}
void fp_key_offered(const fp_key_offer *o, uint8_t digest[32]) {
    const field f[] = {{o->binding, 32}, {&o->session, 1}, {o->caller, strlen(o->caller)},
                       {o->answerer, strlen(o->answerer)}, {o->service, strlen(o->service)},
                       {o->commit, 32}, {o->key, 32}, {o->nonce, 32}};
    digest_of("FastPeer session v1 offer", f, sizeof(f) / sizeof(*f), digest);
}
void fp_key_answered(const uint8_t offered[32], const uint8_t key[32], const uint8_t nonce[32],
                     uint8_t digest[32]) {
    digest_of("FastPeer session v1 answer", (field[]){{offered, 32}, {key, 32}, {nonce, 32}}, 3, digest);
}
/* The same key also signs relay enrollment, under other prefixes. */
#define MESSAGE_SIZE 64
static void message(bool caller, const uint8_t digest[32], uint8_t out[MESSAGE_SIZE]) {
    memset(out, 0, MESSAGE_SIZE);
    snprintf((char *)out, MESSAGE_SIZE - 32, "FastPeer session v1 %s", caller ? "caller" : "answerer");
    memcpy(out + MESSAGE_SIZE - 32, digest, 32);
}
bool fp_key_sign(EVP_PKEY *key, bool caller, const uint8_t digest[32], uint8_t signature[64]) {
    uint8_t m[MESSAGE_SIZE];
    size_t n = 64;
    message(caller, digest, m);
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    bool ok = ctx && key && EVP_DigestSignInit(ctx, NULL, NULL, NULL, key) == 1 &&
              EVP_DigestSign(ctx, signature, &n, m, sizeof(m)) == 1 && n == 64;
    EVP_MD_CTX_free(ctx);
    return ok;
}
bool fp_key_verify(const uint8_t key[32], bool caller, const uint8_t digest[32], const uint8_t signature[64]) {
    uint8_t m[MESSAGE_SIZE];
    message(caller, digest, m);
    EVP_PKEY *pub = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL, key, 32);
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    bool ok = pub && ctx && EVP_DigestVerifyInit(ctx, NULL, NULL, NULL, pub) == 1 &&
              EVP_DigestVerify(ctx, signature, 64, m, sizeof(m)) == 1;
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(pub);
    return ok;
}
void fp_key_code(const uint8_t answered[32], char code[8]) {
    uint8_t d[32];
    uint64_t v = 0;
    digest_of("FastPeer session v1 code", (field[]){{answered, 32}}, 1, d);
    for (int i = 0; i < 8; ++i)
        v = v << 8 | d[i];
    snprintf(code, 8, "%06u", (unsigned)(v % 1000000));
}
bool fp_key_public(EVP_PKEY *key, uint8_t out[32]) {
    size_t n = 32;
    return key && EVP_PKEY_get_raw_public_key(key, out, &n) == 1 && n == 32;
}
bool fp_key_random(uint8_t nonce[32]) { return RAND_bytes(nonce, 32) == 1; }

int fastp2p_identity_generate(uint8_t seed[32]) {
    if (!seed)
        return FASTP2P_EINVAL;
    return RAND_priv_bytes(seed, 32) == 1 ? FASTP2P_OK : FASTP2P_EIO;
}
int fastp2p_identity_public(const uint8_t seed[32], uint8_t public_key[32]) {
    if (!seed || !public_key)
        return FASTP2P_EINVAL;
    EVP_PKEY *key = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, seed, 32);
    bool ok = fp_key_public(key, public_key);
    EVP_PKEY_free(key);
    return ok ? FASTP2P_OK : FASTP2P_EIO;
}
