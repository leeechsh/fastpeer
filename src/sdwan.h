#ifndef FASTP2P_SDWAN_H
#define FASTP2P_SDWAN_H

#include <json-c/json.h>
#include <stdint.h>
#include <stddef.h>
#include "platform.h"
#include "../core/peer/fp_route_stats.h"
#include "../core/relay/fp_node.h"

#include "../core/network/fp_network.h"

#define FP_SDWAN_SHARED_METRIC_WIN 500u
#define FP_SDWAN_SHARED_METRIC_LINUX 2048u
#define FP_SDWAN_PEER_LAN_MAX 8
#define FP_USERSPACE_SERVICES 16

enum {
    FP_SDWAN_ROUTE_TUNNEL = 0,
    FP_SDWAN_ROUTE_PROBING = 1,
    FP_SDWAN_ROUTE_LAN_DIRECT = 2,
    FP_SDWAN_ROUTE_ISOLATED = 3
};

typedef struct {
    char node[32];
    struct {
        uint16_t port; /* zero only for an explicit "*" */
        unsigned char udp;
    } services[FP_USERSPACE_SERVICES];
    unsigned service_count;
    int app_index;
    uint32_t observed_pub_v4;
    uint32_t lan_ips[FP_SDWAN_PEER_LAN_MAX];
    unsigned lan_ip_count;
    uint16_t peer_port;
    unsigned char online_known;
    unsigned char is_online;
    unsigned char lookup_inflight;
    unsigned char reprobe_requested;
    uint64_t lookup_at, presence_at;
    fp_route_stats traffic;
    /* Last queued gateway sample. No tunnel handles or JSON retained. */
    struct {
        fp_route_bytes bytes[FP_ROUTE_COUNT];
        uint64_t switches, failure, created;
        const char *site, *node, *transport;
        int kind, family, relay;
        char name[32];
    } reported;
    uint64_t failure_at;
    const char *last_failure; /* allowlisted category, never a raw error */
    fp_node_demand demand;
    uint64_t retry_after, last_timeout;
    unsigned timeout_streak;
} fp_sdwan_peer;

typedef struct {
    int fd;
#ifdef _WIN32
    struct fp_sdwan_windows *windows;
    int wintun_fallback_guid;
#endif
    void (*wakeup)(void *user);
    void *wakeup_user;
    char error[256];
    char nat_warning[160];
    char ifname[32];
    int nat_backend;
    char pf_token[64];
    int permanent_error;
    unsigned read_errors;
    uint64_t rx_from_peer, rx_packets, rx_to_tun, tx_packets;
    uint64_t drop_route, drop_link, drop_parse;
    int central, center_index;
    int transport;
    int prefer_ipv4;
    int no_relay;
    char center[32];
    uint32_t address;
    uint32_t subnet;
    unsigned subnet_bits;
    uint32_t dns;
    int ignore_dns;
    int dns_applied;
    int dns_skipped_local;
    int dns_backend;
    uint64_t dns_down_at;
    uint64_t dns_retry_at;
    uint64_t route_heal_at;
#if defined(__linux__) && !defined(__ANDROID__)
    unsigned char fw4_echo, fw4_skip_checks;
    /* Modification time of OpenWrt's fw4.state; a reload changes it. */
    uint64_t fw4_state_mtime;
    unsigned char fw4_mtime_valid;
#endif
    unsigned char route_lan_bypass[FP_SDWAN_MAX_ROUTES];
    unsigned char route_installed[FP_SDWAN_MAX_ROUTES];
    unsigned char route_lan_state[FP_SDWAN_MAX_ROUTES];
    unsigned char route_probe_attempts[FP_SDWAN_MAX_ROUTES];
    unsigned char route_reverify_fails[FP_SDWAN_MAX_ROUTES];
    uint64_t route_probe_next_at[FP_SDWAN_MAX_ROUTES];
    uint64_t route_probe_deadline[FP_SDWAN_MAX_ROUTES];
    uint64_t route_reprobe_at[FP_SDWAN_MAX_ROUTES];
    uint32_t route_tested_local_pub[FP_SDWAN_MAX_ROUTES];
    uint32_t route_tested_peer_pub[FP_SDWAN_MAX_ROUTES];
    uint32_t route_tested_target_ip[FP_SDWAN_MAX_ROUTES];
    uint16_t route_tested_port[FP_SDWAN_MAX_ROUTES];
    fp_net_queue backlog;
    fp_net_table table;
    fp_sdwan_peer peers[FP_SDWAN_MAX_PEERS];
    unsigned peer_count;
    int report_event;
} fp_sdwan;

int fp_sdwan_parse(fp_sdwan *state, json_object *config, char *why, size_t why_len);
static inline int fp_sdwan_owner(fp_sdwan *state, uint32_t address) {
    return state ? fp_net_owner(&state->table, address) : FP_SDWAN_NO_ROUTE;
}
int fp_sdwan_private_or_overlay_ipv4(uint32_t address);
int fp_sdwan_is_permanent_route_error(const char *detail);
size_t fp_sdwan_format_pf_rules(const fp_sdwan *state, const char *const *ext_ifs,
                                char *out, size_t cap);

enum { FP_SDWAN_NAT_WIN_PROXY = 4 };
static inline const char *fp_sdwan_nat_name(int backend) {
    switch (backend) {
    case FP_SDWAN_NAT_WIN_PROXY: return "win-proxy";
    case 3: return "pf";
    case 2: return "iptables";
    case 1: return "nft";
    default: return "none";
    }
}

static inline int fp_sdwan_has_local_routes(const fp_sdwan *state) {
    if (!state)
        return 0;
    for (unsigned i = 0; i < state->table.count; ++i) {
        if (state->table.routes[i].owner == FP_SDWAN_LOCAL &&
            (state->table.routes[i].bits < 32 || state->table.routes[i].network != state->address))
            return 1;
    }
    return 0;
}

static inline int fp_sdwan_active(const fp_sdwan *state) {
#ifdef _WIN32
    return state && state->windows;
#else
    return state && state->fd >= 0;
#endif
}

const char *fp_sdwan_check(void);
const char *fp_sdwan_check_capability(void);
const char *fp_sdwan_start(fp_sdwan *state);
#ifdef _WIN32
void fp_sdwan_attach_wakeup(fp_sdwan *state, void (*wakeup)(void *user), void *wakeup_user);
#endif
int fp_sdwan_attach(fp_sdwan *state, int fd);
int fp_sdwan_replace(fp_sdwan *state, int fd);
int fp_sdwan_set_dns(fp_sdwan *state, int enable);
int fp_sdwan_heal(fp_sdwan *state);
int fp_sdwan_sync_routes(fp_sdwan *state);
int fp_sdwan_pin_physical_ipv4(const fp_sdwan *state, op_socket fd, uint32_t local_ipv4);
int fp_sdwan_bind_physical_ipv4(const fp_sdwan *state, op_socket fd, uint32_t local_ipv4);
int fp_sdwan_reconfigure_inplace(fp_sdwan *old_state, fp_sdwan *new_state, const char **error_out);
void fp_sdwan_stop(fp_sdwan *state);
int fp_sdwan_read(fp_sdwan *state, uint8_t packet[FP_SDWAN_MTU]);
/* A proxy delivery succeeds without writing to the system TUN. */
enum { FP_SDWAN_WRITE_PROXY = 1 };
int fp_sdwan_write(fp_sdwan *state, const uint8_t *packet, size_t length);

#endif
