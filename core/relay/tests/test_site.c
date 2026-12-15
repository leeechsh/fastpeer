/* With no arguments run the framing test. The gateway's opt-in interop test
 * supplies an ephemeral loopback URL, test CA and two pairs of PEM file paths. */
#include "fp_site.h"
#include "fp_peer.h"
#include "wire.h"
#include <curl/curl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #expr); \
    exit(EXIT_FAILURE); \
} } while (0)

typedef struct {
    uint64_t id;
    fp_crypto crypto;
    CURL *ws;
} endpoint;

static size_t receive(CURL *ws, uint8_t *out, size_t capacity) {
    size_t total = 0;
    time_t end = time(NULL) + 5;
    while (time(NULL) < end) {
        size_t n = 0;
#if LIBCURL_VERSION_NUM >= 0x080200
        const struct curl_ws_frame *meta = NULL;
#else
        struct curl_ws_frame *meta = NULL;
#endif
        CURLcode rc = curl_ws_recv(ws, out + total, capacity - total, &n, &meta);
        if (rc == CURLE_AGAIN) {
            usleep(1000);
            continue;
        }
        CHECK(rc == CURLE_OK && meta && (meta->flags & CURLWS_BINARY));
        total += n;
        if (!meta->bytesleft)
            return total;
        CHECK(total < capacity);
    }
    CHECK(0);
    return 0;
}

static void connect_site(endpoint *ep, char *url, char *ca, char *cert, char *key) {
    CURL *ws = ep->ws = curl_easy_init();
    CHECK(ws);
    CHECK(!curl_easy_setopt(ws, CURLOPT_URL, url));
    CHECK(!curl_easy_setopt(ws, CURLOPT_PROXY, ""));
    CHECK(!curl_easy_setopt(ws, CURLOPT_CAINFO, ca));
    CHECK(!curl_easy_setopt(ws, CURLOPT_SSLCERT, cert));
    CHECK(!curl_easy_setopt(ws, CURLOPT_SSLKEY, key));
    CHECK(!curl_easy_setopt(ws, CURLOPT_CONNECT_ONLY, 2L));
    CHECK(!curl_easy_setopt(ws, CURLOPT_TIMEOUT, 5L));
    char error[CURL_ERROR_SIZE] = {0};
    CHECK(!curl_easy_setopt(ws, CURLOPT_ERRORBUFFER, error));
    CURLcode rc = curl_easy_perform(ws);
    if (rc != CURLE_OK)
        fprintf(stderr, "site connection: %s (%s)\n", curl_easy_strerror(rc), error);
    CHECK(rc == CURLE_OK);
    CHECK(!curl_easy_setopt(ws, CURLOPT_ERRORBUFFER, NULL));
    uint8_t ready[8];
    CHECK(receive(ws, ready, sizeof(ready)) == 8 && op_u64(ready) == ep->id);
}

static void transfer(endpoint *src, endpoint *dst, uint64_t session, uint16_t kind,
                     const uint8_t *payload, size_t len) {
    uint8_t msg[FP_SITE_MESSAGE], plain[FP_SITE_MAX];
    size_t n, written;
    uint16_t sub;
    CHECK(!fp_site_seal(&src->crypto, dst->id, session, kind, payload, len, msg, sizeof(msg), &n));
    CHECK(n == len + FP_SITE_OVERHEAD);
    if (src->ws) {
        size_t sent;
        CHECK(!curl_ws_send(src->ws, msg, n, &sent, 0, CURLWS_BINARY) && sent == n);
        CHECK(receive(dst->ws, msg, sizeof(msg)) == n);
    } else {
        op_put64(msg, src->id);
    }
    CHECK(fp_site_open(&dst->crypto, dst->id, session, msg, n, &sub, plain, sizeof(plain), &written) == -1);
    CHECK(fp_site_open(&dst->crypto, src->id, session + 1, msg, n, &sub, plain, sizeof(plain), &written) == -1);
    CHECK(!fp_site_open(&dst->crypto, src->id, session, msg, n, &sub, plain, sizeof(plain), &written));
    CHECK(sub == kind && written == len && !memcmp(payload, plain, len));
    CHECK(fp_site_open(&dst->crypto, src->id, session, msg, n, &sub, plain, sizeof(plain), &written) == -1);
}

int main(int argc, char **argv) {
    endpoint a = {.id = op_node_id("client-a")}, b = {.id = op_node_id("client-b")};
    CHECK(argc == 1 || argc == 7);
    if (argc == 7) {
        CHECK(!curl_global_init(CURL_GLOBAL_DEFAULT));
        connect_site(&a, argv[1], argv[2], argv[3], argv[4]);
        connect_site(&b, argv[1], argv[2], argv[5], argv[6]);
    }
    uint8_t seed[FP_SESSION_SECRET], challenge[32], payload[FP_SITE_MAX];
    fp_random(seed, sizeof(seed));
    fp_random(challenge, sizeof(challenge));
    fp_random(payload, sizeof(payload));
    const uint64_t session = 1001;
    CHECK(!fp_crypto_init(&a.crypto, seed, session, a.id, b.id, 1));
    CHECK(!fp_crypto_init(&b.crypto, seed, session, a.id, b.id, 0));
    fp_peer p;
    fp_peer_init(&p, 8, 500);
    fp_peer_link site = {{8, 1, FP_PATH_SITE}, 11};
    CHECK(fp_peer_begin(&p, site, 1, 20));
    transfer(&a, &b, session, FP_SITE_PROBE, challenge, sizeof(challenge));
    CHECK(!fp_peer_select(&p, 2).binding);
    transfer(&b, &a, session, FP_SITE_REPLY, challenge, sizeof(challenge));
    CHECK(fp_peer_confirm(&p, site, site, 3, 100));
    CHECK(fp_peer_select(&p, 4).binding == site.binding);
    transfer(&a, &b, session, FP_SITE_DATA, payload, sizeof(payload));
    transfer(&b, &a, session, FP_SITE_DATA, payload, sizeof(payload));
    fp_crypto_clear(&a.crypto);
    fp_crypto_clear(&b.crypto);
    if (argc == 7) {
        curl_easy_cleanup(a.ws);
        curl_easy_cleanup(b.ws);
        curl_global_cleanup();
    }
    return 0;
}
