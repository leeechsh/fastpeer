#include "ip_port.h"
#include <errno.h>

int fp_ip_poll_fd(const fp_ip_port *port, const fp_sdwan *state) {
    return state && !fp_ip_external(port) ? state->fd : -1;
}

/* A host error must never consult stale errno or trigger a TUN rebuild. */
int fp_ip_read(const fp_ip_port *port, fp_sdwan *state, uint8_t packet[FP_SDWAN_MTU]) {
    if (!fp_ip_attached(port, state))
        return 0;
    if (fp_ip_external(port)) {
        int n = port->read(port->user, packet, FP_SDWAN_MTU);
        if (n < 0)
            ++state->drop_link;
        if (n > FP_SDWAN_MTU)
            ++state->drop_parse;
        return n < 0 || n > FP_SDWAN_MTU ? 0 : n;
    }
    errno = 0;
    int n = fp_sdwan_read(state, packet);
    if (n < 0) {
        if (!errno || errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
            return 0;
        if (++state->read_errors < 3)
            return 0;
    }
    if (n)
        state->read_errors = 0;
    return n;
}

/* Only called after the origin, route and (where required) grant checks.
 * Transport RX and successful local delivery are separate counters. */
int fp_ip_write(const fp_ip_port *port, fp_sdwan *state, const uint8_t *packet, size_t length) {
    if (!fp_ip_attached(port, state) || !packet || length < 20 || length > FP_SDWAN_MTU)
        return -1;
    if (fp_ip_external(port))
        return port->write(port->user, packet, length);
    return fp_sdwan_write(state, packet, length);
}
