#include "fp_path.h"

#include <stddef.h>

void fp_path_init(fp_path *paths, uint64_t scope) {
    *paths = (fp_path){.scope = scope};
}

void fp_path_revoke(fp_path *paths) {
    fp_path_init(paths, 0);
}

static bool valid_ref(const fp_path *paths, fp_path_ref ref) {
    return ref.scope && ref.scope == paths->scope && ref.generation &&
           ref.kind > FP_PATH_NONE && ref.kind < FP_PATH_COUNT;
}

bool fp_path_begin(fp_path *paths, fp_path_ref candidate) {
    if (!valid_ref(paths, candidate))
        return false;
    fp_path_slot *slot = &paths->slots[candidate.kind];
    if (candidate.generation <= slot->latest)
        return false;
    slot->latest = candidate.generation;
    slot->pending = candidate.generation;
    return true;
}

bool fp_path_confirm(fp_path *paths, fp_path_ref expected, fp_path_ref ingress,
                     uint64_t now_ns, uint64_t valid_until_ns) {
    if (!valid_ref(paths, expected) || expected.scope != ingress.scope ||
        expected.kind != ingress.kind || expected.generation != ingress.generation)
        return false;
    fp_path_slot *slot = &paths->slots[expected.kind];
    if (slot->pending != expected.generation)
        return false;
    slot->pending = 0;
    if (valid_until_ns <= now_ns)
        return false;
    slot->verified = expected.generation;
    slot->valid_until = valid_until_ns;
    return true;
}

void fp_path_forget(fp_path *paths, fp_path_ref ref) {
    if (!valid_ref(paths, ref))
        return;
    fp_path_slot *slot = &paths->slots[ref.kind];
    if (slot->pending == ref.generation)
        slot->pending = 0;
    if (slot->verified == ref.generation) {
        slot->verified = 0;
        slot->valid_until = 0;
    }
    /* Keep latest as a watermark so late events cannot revive a retired path. */
}

fp_path_kind fp_path_prefer(bool direct, bool relay, bool site) {
    return direct ? FP_PATH_DIRECT : relay ? FP_PATH_PEER_RELAY :
           site ? FP_PATH_SITE : FP_PATH_NONE;
}

static bool verified(const fp_path *paths, fp_path_kind kind, uint64_t now) {
    const fp_path_slot *slot = &paths->slots[kind];
    return slot->verified && now < slot->valid_until;
}

fp_path_ref fp_path_select(const fp_path *paths, uint64_t now_ns) {
    fp_path_kind k = fp_path_prefer(verified(paths, FP_PATH_DIRECT, now_ns),
                                   verified(paths, FP_PATH_PEER_RELAY, now_ns),
                                   verified(paths, FP_PATH_SITE, now_ns));
    return k ? (fp_path_ref){paths->scope, paths->slots[k].verified, k} : (fp_path_ref){0};
}
