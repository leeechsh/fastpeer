#include "fp_peer.h"

bool fp_peer_matches(const fp_peer_grant *grant, uint64_t local, uint64_t remote,
                     uint32_t source, uint32_t destination) {
    return grant && grant->session && local && remote && local != remote &&
           source && destination && source != destination &&
           grant->local == local && grant->remote == remote &&
           grant->source == source && grant->destination == destination;
}

void fp_peer_init(fp_peer *peer, uint64_t scope, uint64_t authorized_until) {
    *peer = (fp_peer){.authorized_until = authorized_until};
    fp_path_init(&peer->paths, scope);
}

void fp_peer_revoke(fp_peer *peer) {
    fp_peer_init(peer, 0, 0);
}

static bool matches(const fp_peer *peer, fp_peer_link link) {
    return link.binding && link.ref.scope && link.ref.scope == peer->paths.scope &&
           link.ref.generation && link.ref.kind > FP_PATH_NONE && link.ref.kind < FP_PATH_COUNT;
}

bool fp_peer_begin(fp_peer *peer, fp_peer_link link, uint64_t now, uint64_t deadline) {
    if (!matches(peer, link) || now >= peer->authorized_until || deadline <= now)
        return false;
    if (!fp_path_begin(&peer->paths, link.ref))
        return false;
    fp_peer_slot *slot = &peer->slots[link.ref.kind];
    slot->pending_binding = link.binding;
    slot->deadline = deadline;
    return true;
}

static bool pending(const fp_peer *peer, fp_peer_link link) {
    fp_path_kind k = link.ref.kind;
    return peer->paths.slots[k].pending == link.ref.generation &&
           peer->slots[k].pending_binding == link.binding;
}

bool fp_peer_confirm(fp_peer *peer, fp_peer_link expected, fp_peer_link ingress,
                     uint64_t now, uint64_t valid_until) {
    if (!matches(peer, expected) || !pending(peer, expected) ||
        expected.binding != ingress.binding || now >= peer->authorized_until || valid_until <= now)
        return false;
    fp_peer_slot *slot = &peer->slots[expected.ref.kind];
    if (now >= slot->deadline ||
        !fp_path_confirm(&peer->paths, expected.ref, ingress.ref, now, valid_until))
        return false;
    slot->verified_binding = slot->pending_binding;
    slot->pending_binding = slot->deadline = 0;
    return true;
}

void fp_peer_drop(fp_peer *peer, fp_peer_link link) {
    if (!matches(peer, link))
        return;
    fp_path_kind k = link.ref.kind;
    fp_peer_slot *slot = &peer->slots[k];
    if (pending(peer, link))
        slot->pending_binding = slot->deadline = 0;
    else if (peer->paths.slots[k].verified == link.ref.generation &&
             slot->verified_binding == link.binding)
        slot->verified_binding = 0;
    else
        return;
    fp_path_forget(&peer->paths, link.ref);
}

fp_peer_link fp_peer_select(const fp_peer *peer, uint64_t now) {
    if (now >= peer->authorized_until)
        return (fp_peer_link){0};
    fp_path_ref ref = fp_path_select(&peer->paths, now);
    return (fp_peer_link){ref, peer->slots[ref.kind].verified_binding};
}

bool fp_peer_accepts(const fp_peer *peer, fp_peer_link link, uint64_t now) {
    if (!matches(peer, link) || now >= peer->authorized_until)
        return false;
    fp_path_kind k = link.ref.kind;
    const fp_path_slot *path = &peer->paths.slots[k];
    return path->verified == link.ref.generation && now < path->valid_until &&
           peer->slots[k].verified_binding == link.binding;
}

bool fp_peer_holds(const fp_peer *peer, fp_peer_link link, uint64_t now) {
    if (!matches(peer, link) || now >= peer->authorized_until)
        return false;
    return (pending(peer, link) && now < peer->slots[link.ref.kind].deadline) ||
           fp_peer_accepts(peer, link, now);
}
