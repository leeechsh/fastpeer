#ifndef FP_SESSION_H
#define FP_SESSION_H
#include "fastp2p_session.h"
#include "quic.h"
#include <openssl/evp.h>
#include <stdbool.h>

/* Application sessions over a direct tunnel's QUIC connection.
 *
 * The hub outlives its client: handles keep it alive, so a late release is
 * safe. One lock covers all state. Application threads only touch queues and
 * flags. Functions below run on the owner thread, and only they touch QUIC. */
typedef struct fp_session_hub fp_session_hub;
typedef struct fp_session_link fp_session_link;

fp_session_hub *fp_hub_new(void (*wake)(void *), void *user);
void fp_hub_free(fp_session_hub *);
/* The Ed25519 key that sessions prove. Before going online. */
int fp_hub_set_key(fp_session_hub *, EVP_PKEY *);
/* While offline no call wakes the owner. Going offline closes everything. */
void fp_hub_online(fp_session_hub *, bool online);
bool fp_hub_stop_requested(fp_session_hub *);
void fp_hub_request_stop(fp_session_hub *);
void fp_hub_wake(fp_session_hub *);

/* Start of a step: match new sessions to links and apply deadlines. */
void fp_hub_service(fp_session_hub *, uint64_t now);
/* End of a step: run notify callbacks, without the lock. */
void fp_hub_dispatch(fp_session_hub *);
/* Next peer after *cursor that a session waits for and no link serves. */
bool fp_hub_wanted(fp_session_hub *, unsigned *cursor, char peer[32]);
bool fp_hub_uses(fp_session_hub *, const char *peer);
void fp_hub_fail(fp_session_hub *, const char *peer, int code, const char *reason);

/* q must be ready and its peer authenticated. Free the link before q.
 * self and peer are node names as the gateway knows them. */
fp_session_link *fp_link_new(fp_session_hub *, opq *q, const char *self, const char *peer, bool server);
void fp_link_free(fp_session_link *, const char *reason);
void fp_link_service(fp_session_link *, fastp2p_path_kind path, uint64_t now);
bool fp_link_busy(fp_session_link *);
#endif
