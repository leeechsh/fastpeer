#ifndef FP_APP_ACCESS_H
#define FP_APP_ACCESS_H
#include <stdbool.h>
#include "fastp2p.h"
#include "platform.h"
#include "wire.h"

enum { FP_ACCESS_LISTENERS = 16, FP_ACCESS_FLOWS = 128 };
typedef enum { FP_ACCESS_SOCKS, FP_ACCESS_TCP, FP_ACCESS_UDP } fp_access_kind;
typedef struct {
    fp_access_kind kind;
    uint16_t port, target;
    char host[32];
} fp_access_rule;
typedef struct {
    fp_access_rule rules[FP_ACCESS_LISTENERS];
    unsigned count;
    struct {
        char peer[32];
        uint16_t port;
        bool udp;
    } inbound[FP_ACCESS_LISTENERS];
    unsigned inbound_count;
} fp_access_config;
typedef struct fp_access fp_access;

int fp_access_add(fp_access_config *, fp_access_kind, const char *spec);
int fp_access_allow(fp_access_config *, bool udp, const char *spec);
fp_access *fp_access_open(fastp2p_client *, const fp_access_config *);
uint16_t fp_access_port(const fp_access *, unsigned index);
/* Managed forwards use the existing IP adapter. NULL before/after adds/removes
 * a listener. Persist only after successful staging, before closing any flow. */
int fp_access_listening(const fp_access *, const fp_access_rule *);
int fp_access_change_forward(fp_access *, const fp_access_rule *before, const fp_access_rule *after,
                             int (*persist)(void *), void *context);
void fp_access_pump(fp_access *);
void fp_access_close(fp_access *);

/* Internal bridge to the native forwarding sockets and current topology. */
typedef struct {
    uint32_t local, remote;
    char peer[32];
} fp_access_target;
int fp_access_lookup(const fastp2p_client *, const char *host, fp_access_target *);
int fp_access_source(const fastp2p_client *, uint32_t src, uint32_t dst, fp_access_target *,
                     bool udp, uint16_t port, bool *granted);
int fp_access_connected(op_socket);
struct curl_waitfd;
typedef unsigned (*fp_access_wait_fn)(void *, struct curl_waitfd *, unsigned);
int fp_access_bind(fastp2p_client *, fastp2p_ip_read_fn, fastp2p_ip_write_fn,
                   fp_access_wait_fn, void *);
op_socket fp_access_listener(int udp, uint16_t port);
int fp_forward_flush(op_socket, op_buffer *);
#endif
