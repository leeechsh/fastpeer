/* Exercise the packet boundary without a real adapter, network or gateway. */
#include "client.c"
#include <assert.h>
#include <limits.h>

typedef struct {
    fastp2p_client *client;
    int length, reject;
    unsigned reads, writes;
    uint8_t packet[20];
} host_io;

static int host_read(void *user, uint8_t *data, size_t capacity) {
    host_io *io = user;
    assert(io->client->in_callback && capacity == FP_SDWAN_MTU);
    assert(fastp2p_client_step(io->client, 0) == FASTP2P_ESTATE);
    ++io->reads;
    int n = io->length;
    io->length = 0;
    if (n == sizeof(io->packet))
        memcpy(data, io->packet, sizeof(io->packet));
    return n;
}

static int host_write(void *user, const uint8_t *data, size_t length) {
    host_io *io = user;
    assert(io->client->in_callback && length == sizeof(io->packet));
    assert(!memcmp(data, io->packet, length));
    ++io->writes;
    return io->reject;
}

static const char *forbid_tun(fp_sdwan *s) {
    (void)s;
    assert(!"host callback mode attempted to start a system TUN");
    return "unexpected TUN";
}

int main(void) {
    fastp2p_config cfg = {.struct_size = sizeof(cfg), .abi_version = FASTP2P_ABI_VERSION,
                          .gateway_host = "127.0.0.1", .node = "client-a", .token = 1};
    fastp2p_client *c = NULL;
    assert(!fastp2p_client_create(&cfg, &c));
    host_io io = {.client = c, .packet = {0x45,0,0,20,0,0,0,0,64,17,0,0,10,0,0,1,10,0,0,2}};
    json_object *config = json_tokener_parse(
        "{\"Subnet\":\"10.0.0.0/24\",\"Address\":\"10.0.0.1\","
        "\"Peers\":[{\"Node\":\"client-b\",\"Address\":\"10.0.0.2\"}]}");
    assert(config && !fp_client_sdwan_config(c, config));
    assert(!network_ready(c) && !ip_ready(c));
    c->running = 1;
    uint32_t addr;
    assert(fastp2p_client_ip_state(c, &addr) == FASTP2P_NETWORK_READY && addr == 0x0a000001);
    assert(network_ready(c) && !ip_ready(c));
    assert(fastp2p_client_set_ip_io(c, host_read, host_write, &io) == FASTP2P_ESTATE);
    c->running = 0;
    /* A broken native descriptor still observes the three-error threshold.
     * No real interface or OS teardown is involved. */
    uint8_t buffer[FP_SDWAN_MTU] = {0};
    c->sdwan->fd = INT_MAX;
    assert(fastp2p_client_set_ip_io(c, host_read, host_write, &io) == FASTP2P_ESTATE);
    assert(fp_ip_read(&c->ip_port, c->sdwan, buffer) == 0);
    assert(fp_ip_read(&c->ip_port, c->sdwan, buffer) == 0);
    assert(fp_ip_read(&c->ip_port, c->sdwan, buffer) < 0 && errno == EBADF);
    assert(fp_ip_write(&c->ip_port, c->sdwan, buffer, 20) != 0);
    c->sdwan->fd = -1;
    assert(fastp2p_client_set_ip_io(c, host_read, NULL, &io) == FASTP2P_EINVAL);
    assert(fastp2p_client_set_ip_io(c, NULL, host_write, &io) == FASTP2P_EINVAL);
    assert(!fastp2p_client_set_ip_io(c, host_read, host_write, &io));
    assert(fastp2p_client_attach_sdwan_tun(c, 0) == FASTP2P_ESTATE);
    assert(fastp2p_client_replace_sdwan_tun(c, 0) == FASTP2P_ESTATE);
    c->running = 1;
    sdwan_start_hook = forbid_tun;
    fp_sdwan *s = c->sdwan;
    assert(fastp2p_client_ip_state(c, &addr) == (FASTP2P_NETWORK_READY | FASTP2P_IP_READY));
    assert(network_ready(c) && ip_ready(c) && !fp_sdwan_active(s));
    assert(fp_ip_poll_fd(&c->ip_port, s) < 0);
    for (int i = 0; i < 4; ++i) {
        io.length = -1;
        errno = EIO;
        tick_sdwan(c);
    }
    assert(io.reads == 4 && s->drop_link == 4 && !s->read_errors && !c->sdwan_retry_at);
    io.length = FP_SDWAN_MTU + 1;
    tick_sdwan(c);
    io.length = 19;
    tick_sdwan(c);
    assert(s->drop_parse == 2);
    io.packet[15] = 2; /* forged source */
    io.length = 20;
    tick_sdwan(c);
    io.packet[15] = 1;
    io.packet[19] = 3; /* no owner */
    io.length = 20;
    tick_sdwan(c);
    assert(s->drop_route == 2 && !s->tx_packets);

    io.packet[15] = 2;
    io.packet[19] = 1;
    tunnel *t = &c->tunnels[0];
    strcpy(t->peer, "client-x");
    sdwan_receive(c, t, NULL, io.packet, 20);
    assert(!io.writes && s->drop_route == 3);
    strcpy(t->peer, "client-b");
    io.reject = 1;
    sdwan_receive(c, t, NULL, io.packet, 20);
    assert(io.writes == 1 && s->rx_from_peer == 1 && !s->rx_packets && s->drop_link == 5);
    io.reject = 0;
    sdwan_receive(c, t, NULL, io.packet, 20);
    assert(io.writes == 2 && s->rx_packets == 1 && !s->rx_to_tun);
    assert(!s->route_heal_at && !s->dns_applied);

    /* Replace topology without carrying old packets into the new network. */
    assert(mesh_buffer(c, 0, io.packet, 20, mono()));
    json_object *bad = json_object_new_object();
    assert(fp_client_sdwan_reconfigure(c, bad, NULL, 0) == FASTP2P_EINVAL);
    assert(c->sdwan == s && s->backlog.count == 1 && ip_ready(c));
    json_object_put(bad);
    assert(!fp_client_sdwan_reconfigure(c, config, NULL, 0));
    assert(ip_ready(c) && !fp_sdwan_active(c->sdwan) && !c->sdwan->backlog.count);
    unsigned reads = io.reads;
    fp_client_sdwan_disable(c);
    tick_sdwan(c);
    assert(!network_ready(c) && !ip_ready(c) && io.reads == reads);
    assert(!fp_client_sdwan_reconfigure(c, config, NULL, 0));
    tick_sdwan(c);
    assert(ip_ready(c) && io.reads == reads + 1);
    assert(!fastp2p_client_stop(c));
    assert(!network_ready(c) && !ip_ready(c));
    fp_client_sdwan_disable(c);
    assert(!fastp2p_client_set_ip_io(c, NULL, NULL, NULL));
    assert(!fp_ip_external(&c->ip_port));
    fastp2p_client_destroy(c);
    json_object_put(config);
    return 0;
}
