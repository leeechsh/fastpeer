#ifndef FP_SITE_CONNECTION_H
#define FP_SITE_CONNECTION_H

#include <curl/curl.h>
#include "fp_peer.h"
#include "fp_enroll.h"
#include "fp_site.h"

/* One nonblocking WSS connection per site, owned by the client event loop.
 * All times are monotonic ns. The multi handle must outlive the connection. */
typedef struct fp_site_connection fp_site_connection;
typedef struct {
    const char *url, *ca, *cert, *key;
} fp_site_config;

typedef enum {
    FP_SITE_WAIT, FP_SITE_CONNECTING, FP_SITE_REGISTERING, FP_SITE_READY
} fp_site_state;

/* FIFO includes control frames. Reserve space for probes without reordering
 * frames that already have an AEAD sequence number. */
enum { FP_SITE_QUEUE_DATA = 240, FP_SITE_HIGH = 128, FP_SITE_LOW = 64, FP_SITE_MIN_HIGH = 32 };
typedef struct {
    unsigned depth, peak, high, low;
    uint64_t tx_bytes, rx_bytes;
    uint64_t pauses, window_cuts, full, rejected, seal_failed, discarded;
} fp_site_stats;
fp_site_stats fp_site_queue_stats(const fp_site_connection *s);
/* Encrypted, peer-to-peer RTT through this authenticated connection. */
unsigned fp_site_rtt_ms(fp_site_connection *site, uint64_t remote, uint64_t now);
bool fp_site_backpressured(const fp_site_connection *s);

fp_site_connection *fp_site_create_auto(CURLM *multi, const fp_site_config *cfg, EVP_PKEY *key,
                                        const uint8_t *ticket, size_t size);
bool fp_site_renew(fp_site_connection *s, EVP_PKEY *key, const uint8_t *ticket, size_t size);
fp_site_connection *fp_site_create(CURLM *multi, const fp_site_config *cfg);
/* Only expose the authority, never the full URL or authentication data. */
bool fp_site_authority(const fp_site_connection *site, char *out, size_t capacity);
bool fp_site_matches_url(const fp_site_connection *site, const uint8_t *url, size_t len);
bool fp_site_client_cert(const fp_site_connection *site, CURL *control);
void fp_site_suspend(fp_site_connection *s);
void fp_site_destroy(fp_site_connection *site);
fp_site_state fp_site_status(const fp_site_connection *site);
uint64_t fp_site_epoch(const fp_site_connection *site);
void fp_site_step(fp_site_connection *site, uint64_t local_id, uint64_t now);
bool fp_site_done(fp_site_connection *site, const CURLMsg *message, uint64_t now);
bool fp_site_waitfd(const fp_site_connection *site, struct curl_waitfd *fd);

/* Caller owns peer and its dedicated per-session crypto until detach/destroy.
 * Never reinitialize the same session keys on reconnect. The callback receives
 * borrowed plaintext, and must not mutate the site or its bindings. */
typedef void (*fp_site_receive)(void *user, uint64_t remote, const uint8_t *packet, size_t len);
bool fp_site_attach(fp_site_connection *site, uint64_t remote, uint64_t session,
                    fp_peer *peer, fp_crypto *crypto, fp_site_receive receive, void *user);
void fp_site_detach(fp_site_connection *site, uint64_t remote);
bool fp_site_send(fp_site_connection *site, uint64_t remote, const uint8_t *packet,
                  size_t len, uint64_t now);

#endif
