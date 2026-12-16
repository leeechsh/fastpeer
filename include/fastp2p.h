#ifndef FASTP2P_H
#define FASTP2P_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif

#define FASTP2P_ABI_VERSION 1u
#define FASTP2P_VERSION "2.0.215"
#if defined(_WIN32) && !defined(FASTP2P_STATIC)
#if defined(FASTP2P_BUILDING_LIBRARY)
#define FASTP2P_API __declspec(dllexport)
#else
#define FASTP2P_API __declspec(dllimport)
#endif
#elif defined(__GNUC__)
#define FASTP2P_API __attribute__((visibility("default")))
#else
#define FASTP2P_API
#endif
typedef struct fastp2p_client fastp2p_client;
typedef enum {
    FASTP2P_OK = 0,
    FASTP2P_EINVAL = -1,
    FASTP2P_ENOMEM = -2,
    FASTP2P_ESTATE = -3,
    FASTP2P_EIO = -4,
    FASTP2P_ELIMIT = -5
} fastp2p_result;
typedef enum { FASTP2P_STOPPED, FASTP2P_CONNECTING, FASTP2P_ONLINE, FASTP2P_RECONNECTING } fastp2p_state;
typedef enum {
    FASTP2P_EVENT_STATE,
    FASTP2P_EVENT_ERROR,
    FASTP2P_EVENT_TUNNEL,
    FASTP2P_EVENT_FORWARD,
    FASTP2P_EVENT_HEARTBEAT
} fastp2p_event_type;
typedef enum { FASTP2P_TRANSPORT_TCP = 1, FASTP2P_TRANSPORT_QUIC = 2 } fastp2p_transport;
typedef struct {
    size_t struct_size;
    fastp2p_event_type type;
    fastp2p_state state;
    uint64_t id;
    int code;
    const char *message; /* Borrowed, valid only during the callback. No secrets. */
} fastp2p_event;
typedef void (*fastp2p_event_fn)(fastp2p_client *, const fastp2p_event *, void *user);
/* Authenticated gateway configuration. Borrowed JSON may contain secrets: never
 * log it. Return 0=applied, 1=saved/reload pending, negative=rejected. Handler is
 * called on the owning step thread and must not reenter the client. The library
 * never writes configuration files; the embedding host owns persistence. */
typedef int (*fastp2p_config_handler)(const char *fields_json, uint64_t revision, void *user);
FASTP2P_API int fastp2p_client_set_config_handler(fastp2p_client *, fastp2p_config_handler, void *user);
/* Where a pushed configuration may be persisted, and whether this client accepts one at all.
 * Both are optional for an embedder and deliberately so: a client that reports "no configuration
 * push support" is never sent a configuration, so an embedding layer that forgets to register a
 * handler leaves the running client on the settings it was built with - which is how a phone kept
 * the single built-in witness while the console showed six. The client therefore binds itself:
 * set_config_path binds the embedder's binder when one is registered and the built-in applier
 * otherwise, and start() binds the built-in applier if nothing was registered at all. */
typedef int (*fastp2p_config_binder)(fastp2p_client *client, const char *path, void *user);
FASTP2P_API void fastp2p_client_set_config_binder(fastp2p_config_binder binder, void *user);
FASTP2P_API int fastp2p_client_set_config_path(fastp2p_client *client, const char *path);
FASTP2P_API int fastp2p_client_config_push_supported(const fastp2p_client *client);
/* Install before start to accept restart requests from the authenticated gateway.
 * The handler runs on the owning thread. Schedule the restart after step
 * returns and leave the current instance untouched in the handler. */
typedef void (*fastp2p_restart_handler)(void *user);
FASTP2P_API int fastp2p_client_set_restart_handler(fastp2p_client *, fastp2p_restart_handler, void *user);
typedef struct {
    size_t struct_size;
    uint32_t abi_version;
    const char *gateway_host;
    uint16_t gateway_port; /* zero = 27183 */
    const char *node;      /* 8..31 ASCII; NULL/empty = hostname-based automatic name */
    uint64_t token;
    const char *ca_file;  /* NULL = system roots; chain + hostname always verified */
    uint16_t public_port; /* Peer listener port, zero = choose within 1024–9999 */
    fastp2p_event_fn on_event;
    void *user;
} fastp2p_config;

/* Automatic identity: persist the returned 32 lowercase hex digits in the host
 * application's private configuration, then set them before start on later runs.
 * A new C gateway assigns a unique name and returns it during authentication.
 * No file-system writes are performed by the C library itself. */
FASTP2P_API int fastp2p_client_set_identity(fastp2p_client *, const char *device_id);
/* Borrowed strings, valid until destroy; node contents can change on login. */
FASTP2P_API const char *fastp2p_client_device_id(const fastp2p_client *);
FASTP2P_API const char *fastp2p_client_node(const fastp2p_client *);
/* Bound peer port, or zero when the client is stopped. */
FASTP2P_API uint16_t fastp2p_client_public_port(const fastp2p_client *);
/* Optional raw IPv4 endpoint for a configured SD-WAN network. Install both
 * callbacks before start, or pass two NULLs to restore the default system TUN.
 * No device, routes or DNS are installed for this endpoint. Incompatible with
 * an attached Android TUN. The host owns user through stop and any restart.
 * Both callbacks run synchronously in step, must not block or reenter the
 * client, and must not retain packet pointers. Buffers contain one IPv4
 * datagram without link headers. read returns its length (<= capacity),
 * zero when drained, or a negative error. write returns zero on acceptance,
 * nonzero to drop. The client never retries a rejected write. */
typedef int (*fastp2p_ip_read_fn)(void *user, uint8_t *packet, size_t capacity);
typedef int (*fastp2p_ip_write_fn)(void *user, const uint8_t *packet, size_t length);
FASTP2P_API int fastp2p_client_set_ip_io(fastp2p_client *, fastp2p_ip_read_fn,
                                         fastp2p_ip_write_fn, void *user);
/* Read-only state bits. NETWORK_READY means the running client has a
 * local topology, not that login or any peer path has been verified.
 * IP_READY means an adapter is attached to that network. TUN_ACTIVE refers
 * only to the system adapter. addr, if supplied, receives the logical IPv4
 * address in host byte order or zero when the network is not ready. */
enum {
    FASTP2P_NETWORK_READY = 1u,
    FASTP2P_IP_READY = 2u,
    FASTP2P_TUN_ACTIVE = 4u
};
FASTP2P_API unsigned fastp2p_client_ip_state(const fastp2p_client *, uint32_t *addr);
/* Attach an Android SD-WAN TUN before start. The client duplicates the fd. */
FASTP2P_API int fastp2p_client_attach_sdwan_tun(fastp2p_client *, int fd);
/* Atomically swap the attached Android SD-WAN TUN fd while running (e.g. toggling VPN DNS). */
FASTP2P_API int fastp2p_client_replace_sdwan_tun(fastp2p_client *, int fd);
/* Returns 1 when SD-WAN DNS is configured and its owning peer tunnel is currently active. */
FASTP2P_API int fastp2p_client_sdwan_dns_ready(const fastp2p_client *);
typedef struct {
    size_t struct_size;
    const char *name;
    const char *bind_ip; /* NULL = 127.0.0.1; explicit address to expose a port */
    uint16_t local_port;
    const char *peer_node;
    const char *destination_host;
    uint16_t destination_port;
    const char *protocol;     /* tcp or udp */
    fastp2p_transport transport; /* TCP punch or UDP punch + QUIC */
    /* Optional: relay this rule through a specific online node instead of
     * letting the gateway pick one. Empty/NULL keeps automatic selection. */
    const char *relay_node;
} fastp2p_forward;

typedef struct {
    size_t struct_size;
    const char *name;
    const char *bind_ip; /* NULL = 127.0.0.1 */
    uint16_t local_port;
    const char *peer_node; /* FastP2P exit node. */
    fastp2p_transport transport;
    const char *username; /* NULL/empty and password empty = no authentication. */
    const char *password; /* If supplied, both strings must be 1..255 bytes. */
    const char *relay_node; /* Optional; appended compatibly to ABI 1. */
    int no_relay;           /* Optional; 1 = never fall back to a relay. */
} fastp2p_socks5;

/* Call all functions for an instance from its owning thread. Event callbacks
 * run on that thread and may request stop, but must not reenter step, destroy,
 * or change forwards. When network.AutoPortMapping is enabled in JSON, an
 * internal router mapping worker runs between start and stop. Stop and destroy
 * wait for the worker, which has a two-second deadline for router I/O during
 * shutdown. Strings are copied by create/add_forward.
 * struct_size + abi_version permit extending the API without exposing internals. */
FASTP2P_API int fastp2p_client_create(const fastp2p_config *config, fastp2p_client **out);
/* Parse the same UTF-8 configuration as the CLI. Override strings may be NULL.
 * Token is decimal text to preserve all 64 bits through mobile language bindings. */
FASTP2P_API int fastp2p_client_create_json(const char *json_utf8, const char *token_override,
                                     const char *ca_override, fastp2p_event_fn on_event, void *user,
                                     fastp2p_client **out);
FASTP2P_API int fastp2p_client_add_forward(fastp2p_client *client, const fastp2p_forward *forward,
                                     uint64_t *id);
/* RFC 1928 CONNECT / UDP ASSOCIATE, RFC 1929 optional authentication.
 * Targets: IPv4, IPv6 and DNS names resolved at the exit. BIND and UDP fragments
 * are rejected.
 * Strings copied; listener lifetime matches add_forward. Existing ABI 1 is preserved. */
FASTP2P_API int fastp2p_client_add_socks5(fastp2p_client *client, const fastp2p_socks5 *proxy, uint64_t *id);
/* Owner thread, outside callbacks. The host owns storage of the 32-byte
 * Ed25519 seed, scoped to a gateway/account. Set before start. The core
 * retains its own key across reconnects and never persists a supplied seed. */
FASTP2P_API int fastp2p_client_set_enrollment_seed(fastp2p_client *, const uint8_t *, size_t);
/* Read-only UTF-8 JSON. *needed includes NUL. ELIMIT reports required size
 * without partial output. Retry if the snapshot has grown. No credentials. */
FASTP2P_API int fastp2p_client_snapshot(const fastp2p_client *, char *, size_t, size_t *needed);
/* Request a heartbeat on an existing direct path to a named peer. */
FASTP2P_API int fastp2p_client_probe_peer(fastp2p_client *, const char *peer);

/* Optional mobile host mode on POSIX. Set once before start, then update
 * on the owner thread. Increase the nonzero generation when egress changes.
 * Loss of ONLINE or SUSPENDED releases transport resources. BACKGROUND and
 * LOW_POWER only tune idle waits. Stop cancels all automatic resumption. */
enum {
    FASTP2P_MOBILE_ONLINE = 1u,
    FASTP2P_MOBILE_BACKGROUND = 2u,
    FASTP2P_MOBILE_LOW_POWER = 4u,
    FASTP2P_MOBILE_SUSPENDED = 8u
};
FASTP2P_API int fastp2p_client_set_mobile_state(fastp2p_client *, uint64_t generation, unsigned flags);
/* Opt into session-scoped gateway routes after setting the seed, before
 * start. Only peer IPv4 /32s are accepted. Observe the epoch after step;
 * install the corresponding snapshot routes, then confirm on the owner.
 * A changed epoch invalidates any previous asynchronous completion. */
FASTP2P_API int fastp2p_client_enable_mobile_vpn(fastp2p_client *);
FASTP2P_API uint64_t fastp2p_client_route_epoch(const fastp2p_client *);
FASTP2P_API int fastp2p_client_confirm_routes(fastp2p_client *, uint64_t epoch, int installed);

/* The only cross-thread operation. Publish the client after mobile setup.
 * Stop and join all producers before destroy. Wakes may coalesce. */
FASTP2P_API int fastp2p_client_wake(fastp2p_client *);

FASTP2P_API int fastp2p_client_start(fastp2p_client *client);
/* Service once, polling at most max_wait_ms (10 ms default cap,
 * up to 250 ms when mobile and idle, 1000 ms when suspended).
 * Call repeatedly while running. Network/peer errors are reported via events;
 * reconnect is automatic. A zero wait is nonblocking. */
FASTP2P_API int fastp2p_client_step(fastp2p_client *client, unsigned max_wait_ms);
FASTP2P_API int fastp2p_client_stop(fastp2p_client *client);
FASTP2P_API void fastp2p_client_destroy(fastp2p_client *client);
FASTP2P_API fastp2p_state fastp2p_client_state(const fastp2p_client *client);
FASTP2P_API const char *fastp2p_client_last_error(const fastp2p_client *client);
#if defined(__ANDROID__)
/* Call on the native start/step thread for each family. The Android app
 * supplies ConnectivityManager's non-VPN Network handle and its route's
 * interface index. Zero means that family currently has no usable network.
 * Pass -1 for ipv6 to clear both families and resume system routing.
 * Embedders that never opt in keep Android's application routing. */
FASTP2P_API void fastp2p_android_set_underlay_network(int ipv6, uint64_t network, unsigned index);
#endif
FASTP2P_API uint32_t fastp2p_abi_version(void);
FASTP2P_API const char *fastp2p_version(void);
#ifdef __cplusplus
}
#endif
#endif
