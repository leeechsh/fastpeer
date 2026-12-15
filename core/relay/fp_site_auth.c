#include "fp_site_auth.h"
#include "wire.h"
#include <openssl/pem.h>
#include <stdlib.h>
#include <string.h>

struct fp_site_identity {
    EVP_PKEY *key;
    uint8_t der[4096], fingerprint[32];
    size_t size;
    bool automatic;
};

/* A background client may never prompt on stdin. */
static int no_password(char *buf, int size, int writing, void *user) {
    (void)buf;
    (void)size;
    (void)writing;
    (void)user;
    return 0;
}

void fp_site_identity_free(fp_site_identity *identity) {
    if (identity) {
        EVP_PKEY_free(identity->key);
        free(identity);
    }
}

fp_site_identity *fp_site_identity_load(const char *cert, const char *key) {
    fp_site_identity *id = calloc(1, sizeof(*id));
    if (!id)
        return NULL;
    BIO *file = BIO_new_file(cert, "rb");
    X509 *leaf = file ? PEM_read_bio_X509(file, NULL, no_password, NULL) : NULL;
    BIO_free(file);
    file = BIO_new_file(key, "rb");
    id->key = file ? PEM_read_bio_PrivateKey(file, NULL, no_password, NULL) : NULL;
    BIO_free(file);
    int n = leaf ? i2d_X509(leaf, NULL) : 0;
    unsigned char *p = id->der;
    unsigned digest = 0;
    if (n <= 0 || (size_t)n > sizeof(id->der) || !id->key ||
        EVP_PKEY_base_id(id->key) != EVP_PKEY_EC || EVP_PKEY_bits(id->key) != 256 ||
        X509_check_private_key(leaf, id->key) != 1 || i2d_X509(leaf, &p) != n ||
        X509_digest(leaf, EVP_sha256(), id->fingerprint, &digest) != 1 || digest != 32) {
        fp_site_identity_free(id);
        id = NULL;
    } else {
        id->size = (size_t)n;
    }
    X509_free(leaf);
    return id;
}

fp_site_identity *fp_site_ticket(EVP_PKEY *key, const uint8_t *ticket, size_t size) {
    if (!key || !ticket || size < 143 || size > FP_TICKET_MAX)
        return NULL;
    fp_site_identity *id = calloc(1, sizeof(*id));
    if (!id || !EVP_PKEY_up_ref(key)) {
        free(id);
        return NULL;
    }
    id->key = key;
    id->automatic = true;
    id->size = size;
    memcpy(id->der, ticket, size);
    return id;
}

size_t fp_site_proof(const fp_site_identity *id, const char *endpoint,
                     const uint8_t *challenge, size_t size, uint8_t out[FP_AUTH_MAX]) {
    static const char context[] = "FastPeer site proof v1"; /* Include the trailing NUL. */
    if (!id || !endpoint || !challenge || !out || size != 36 || memcmp(challenge, "FPC1", 4))
        return 0;
    if (id->automatic) {
        static const char domain[] = "FastPeer site proof v2";
        uint8_t msg[sizeof(domain) + 36 + FP_TICKET_MAX];
        memcpy(msg, domain, sizeof(domain));
        memcpy(msg + sizeof(domain), challenge, size);
        memcpy(msg + sizeof(domain) + size, id->der, id->size);
        memcpy(out, "FPS2", 4);
        memcpy(out + 4, id->der, id->size);
        if (!fp_enroll_sign(id->key, msg, sizeof(domain) + size + id->size, out + 4 + id->size))
            return 0;
        return 4 + id->size + 64;
    }
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    size_t sig = 72;
    int ok = ctx && EVP_DigestSignInit(ctx, NULL, EVP_sha256(), NULL, id->key) == 1 &&
             EVP_DigestSignUpdate(ctx, context, sizeof(context)) == 1 &&
             EVP_DigestSignUpdate(ctx, challenge, size) == 1 &&
             EVP_DigestSignUpdate(ctx, id->fingerprint, sizeof(id->fingerprint)) == 1 &&
             EVP_DigestSignUpdate(ctx, endpoint, strlen(endpoint)) == 1 &&
             EVP_DigestSignFinal(ctx, out + 6 + id->size, &sig) == 1;
    EVP_MD_CTX_free(ctx);
    if (!ok || !sig || sig > 72)
        return 0;
    memcpy(out, "FPS1", 4);
    op_put16(out + 4, (uint16_t)id->size);
    memcpy(out + 6, id->der, id->size);
    return 6 + id->size + sig;
}
