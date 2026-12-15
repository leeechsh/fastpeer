#ifndef FP_PATH_H
#define FP_PATH_H

#include <stdbool.h>
#include <stdint.h>

/* Internal policy only. The host owns authentication, I/O and route publication.
 * Use a fresh nonzero scope per authorized peer and authorization epoch. */
typedef enum {
    FP_PATH_NONE,
    FP_PATH_SITE,
    FP_PATH_PEER_RELAY,
    FP_PATH_DIRECT,
    FP_PATH_COUNT
} fp_path_kind;

typedef struct {
    uint64_t scope;
    uint64_t generation; /* Monotonic per kind, never a socket or array index. */
    fp_path_kind kind;
} fp_path_ref;

typedef struct {
    uint64_t latest;
    uint64_t pending;
    uint64_t verified;
    uint64_t valid_until;
} fp_path_slot;

typedef struct {
    uint64_t scope;
    fp_path_slot slots[FP_PATH_COUNT];
} fp_path;

void fp_path_init(fp_path *paths, uint64_t scope);
void fp_path_revoke(fp_path *paths);

/* Each validation attempt gets a new generation. A new probe does not
 * invalidate a working route. The host correlates responses to challenges
 * and resolves the actual ingress reference independently of the payload. */
bool fp_path_begin(fp_path *paths, fp_path_ref candidate);
bool fp_path_confirm(fp_path *paths, fp_path_ref expected, fp_path_ref ingress,
                     uint64_t now_ns, uint64_t valid_until_ns);
void fp_path_forget(fp_path *paths, fp_path_ref ref);

/* Recommendation only. Read once after processing a batch of events.
 * FP_PATH_NONE means no authorized path has fresh end-to-end evidence. */
/* Adapters must supply only authorized and currently verified candidates. */
fp_path_kind fp_path_prefer(bool direct, bool relay, bool site);
fp_path_ref fp_path_select(const fp_path *paths, uint64_t now_ns);

#endif
