#ifndef FP_PEER_H
#define FP_PEER_H

#include "fp_path.h"

/* One single-writer instance per authorized remote peer. The owner assigns a
 * fresh scope per peer/authorization epoch and a nonzero binding per transport
 * lifetime (not a reusable tunnel index). A site binding identifies a peer on
 * a connection, not the shared connection itself. All times are monotonic ns. */
typedef struct {
    fp_path_ref ref;
    uint64_t binding;
} fp_peer_link;

typedef struct {
    uint64_t pending_binding, deadline;
    uint64_t verified_binding;
} fp_peer_slot;

typedef struct {
    fp_path paths;
    fp_peer_slot slots[FP_PATH_COUNT];
    uint64_t authorized_until;
} fp_peer;

/* A host grant binds both identities to their virtual IPv4 addresses. It
 * does not convey link readiness, a transport handle or any key material. */
typedef struct {
    uint64_t local, remote, session;
    uint32_t source, destination;
} fp_peer_grant;
bool fp_peer_matches(const fp_peer_grant *grant, uint64_t local, uint64_t remote,
                     uint32_t source, uint32_t destination);
void fp_peer_init(fp_peer *peer, uint64_t scope, uint64_t authorized_until);
void fp_peer_revoke(fp_peer *peer);

/* Begin after installing the candidate's receive mapping. A newer generation
 * replaces any pending attempt of this kind, preserving the verified route.
 * The caller authenticates the challenge response before confirm. ingress is
 * resolved from the actual receive binding, never from an untrusted frame. */
bool fp_peer_begin(fp_peer *peer, fp_peer_link candidate, uint64_t now, uint64_t deadline);
bool fp_peer_confirm(fp_peer *peer, fp_peer_link expected, fp_peer_link ingress,
                     uint64_t now, uint64_t valid_until);
void fp_peer_drop(fp_peer *peer, fp_peer_link link);

/* Read once after each batch of events. A zero link means no usable route.
 * Data from any still-verified standby is eligible, but never promotes it.
 * The caller owns crypto, link disposal and the physical connection refcount. */
fp_peer_link fp_peer_select(const fp_peer *peer, uint64_t now);
bool fp_peer_accepts(const fp_peer *peer, fp_peer_link link, uint64_t now);
bool fp_peer_holds(const fp_peer *peer, fp_peer_link link, uint64_t now);

#endif
