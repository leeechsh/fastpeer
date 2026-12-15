#ifndef FASTP2P_IP_PORT_H
#define FASTP2P_IP_PORT_H

#include "fastp2p.h"
#include "sdwan.h"

/* The binding belongs to the client, never to a replaceable route snapshot.
 * Zero-initialized clients use the platform adapter. */
typedef struct {
    fastp2p_ip_read_fn read;
    fastp2p_ip_write_fn write;
    void *user;
} fp_ip_port;

static inline int fp_ip_external(const fp_ip_port *port) {
    return port->read != NULL;
}

static inline int fp_ip_attached(const fp_ip_port *port, const fp_sdwan *state) {
    return state && (fp_ip_external(port) || fp_sdwan_active(state));
}

int fp_ip_poll_fd(const fp_ip_port *port, const fp_sdwan *state);
/* Positive length, zero when drained, negative with errno only when the
 * native device needs rebuilding after three non-transient failures. */
int fp_ip_read(const fp_ip_port *port, fp_sdwan *state, uint8_t packet[FP_SDWAN_MTU]);
int fp_ip_write(const fp_ip_port *port, fp_sdwan *state, const uint8_t *packet, size_t length);

#endif
