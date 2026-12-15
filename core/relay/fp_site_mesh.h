#ifndef FP_SITE_MESH_H
#define FP_SITE_MESH_H
#include "fp_site_connection.h"
#include "sdwan.h"

/* One per client. Snapshot grants apply only to mesh virtual host addresses. */
typedef struct fp_site_mesh fp_site_mesh;
enum { FP_SITE_REQUEST_SIZE = 8 + FP_SDWAN_MAX_PEERS * 16 };
enum { FP_SITE_LIMIT = 16,
       FP_SITE_REPORT_MAX = 10 + 25 * FP_SITE_LIMIT + (24 + 2 * FP_SITE_LIMIT) * FP_SDWAN_MAX_PEERS };
typedef struct {
    uint64_t id;
    char url[513];
    const uint8_t *ticket;
    size_t size;
} fp_site_offer;

/* Catalog connections are owned by the mesh. Static connections remain borrowed. */
bool fp_site_mesh_install(fp_site_mesh *m, CURLM *multi, EVP_PKEY *key, const char *ca,
                          const fp_site_offer *offers, unsigned count, bool refresh);
fp_site_connection *fp_site_mesh_at(const fp_site_mesh *m, unsigned index);
unsigned fp_site_mesh_count(const fp_site_mesh *m);
void fp_site_mesh_suspend(fp_site_mesh *m);
fp_site_connection *fp_site_mesh_selected(const fp_site_mesh *m, int owner, uint64_t now);
size_t fp_site_mesh_report(fp_site_mesh *m, uint64_t revision, uint64_t now, uint8_t *out);
void fp_site_mesh_hint(fp_site_mesh *m, const uint8_t *data, size_t len, uint64_t now);

/* A NULL site keeps node grants and authenticated probes, with no WSS transport. */
fp_site_mesh *fp_site_mesh_create(fp_site_connection *site, fp_site_receive receive, void *user);
void fp_site_mesh_revoke(fp_site_mesh *m, uint64_t remote);
void fp_site_mesh_reset(fp_site_mesh *m);
void fp_site_mesh_free(fp_site_mesh *m);
size_t fp_site_mesh_request(fp_site_mesh *m, fp_sdwan *state, uint64_t local,
                            uint64_t now, uint8_t out[FP_SITE_REQUEST_SIZE]);
/* 5/13 can retain an existing binding, never create or renew it. */
void fp_site_mesh_gap(fp_site_mesh *m);
/* Bring a snapshot forward without discarding a live nonce or any grant. */
bool fp_site_mesh_expedite(fp_site_mesh *m, uint64_t now);
void fp_site_mesh_partial(fp_site_mesh *m, fp_sdwan *state, uint64_t local, uint64_t now,
                          const uint8_t *msg, size_t size);
void fp_site_mesh_apply(fp_site_mesh *m, fp_sdwan *state, uint64_t local, uint64_t now,
                        const uint8_t *msg, size_t size);
uint64_t fp_site_mesh_grant(const fp_site_mesh *m, const fp_sdwan *state, int owner, uint64_t now);
bool fp_site_mesh_ready(const fp_site_mesh *m, const fp_sdwan *state, int owner, uint64_t now);
bool fp_site_mesh_source(const fp_site_mesh *m, const fp_sdwan *state, int owner,
                         uint64_t remote, uint32_t src, uint32_t dst);
/* 1 queued, 0 outside the site route, -1 dropped on the selected path. */
int fp_site_mesh_send(fp_site_mesh *m, fp_sdwan *state, int owner,
                       const uint8_t *packet, size_t len, uint64_t now);
/* Authenticated candidate discovery only. No packet here grants a data path. */
enum { FP_ALT_HELLO = 0xf101, FP_ALT_CHECK, FP_ALT_REPLY, FP_ALT_SIZE = 48 };
bool fp_site_mesh_probe(const fp_site_mesh *m, const fp_sdwan *state, uint64_t remote,
                        uint64_t now, bool incoming, uint8_t packet[FP_ALT_SIZE]);
#endif
