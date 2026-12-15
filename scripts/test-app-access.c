/* Real nonblocking loopback sockets, deterministic IP peer and no gateway. */
#include "client.c"
#include "app_packet.h"
#include <assert.h>
#include <unistd.h>
#include <signal.h>

static fp_access *access_port;
static fastp2p_client *client;
static uint8_t packet[FP_SDWAN_MTU];

static int local_socket(uint16_t port, int udp) {
    int fd = socket(AF_INET, udp ? SOCK_DGRAM : SOCK_STREAM, 0);
    op_addr addr;
    assert(fd >= 0 && !op_addr_from_text(&addr, "127.0.0.1", port));
    assert(!connect(fd, &addr.u.sa, addr.len));
    struct timeval tv = {2, 0};
    assert(!setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)));
    return fd;
}

static fp_segment read_ip(void) {
    fp_segment out;
    for (int i = 0; i < 1500; ++i) {
        fp_access_pump(access_port);
        int n = fp_ip_read(&client->ip_port, client->sdwan, packet);
        if (n > 0) {
            assert(!fp_segment_decode(&out, packet, (size_t)n));
            assert(out.src == 0x0a000001 && out.dst == 0x0a000002);
            return out;
        }
        op_sleep_ms(1);
    }
    assert(!"missing packet");
    return (fp_segment){0};
}

static int inject(fp_segment seg) {
    uint8_t wire[FP_SDWAN_MTU];
    int n = fp_segment_encode(&seg, wire, sizeof(wire));
    assert(n > 0);
    return fp_ip_write(&client->ip_port, client->sdwan, wire, (size_t)n);
}

static void receive_local(int fd, uint8_t *dst, size_t len) {
    size_t done = 0;
    for (int i = 0; i < 1000 && done < len; ++i) {
        fp_access_pump(access_port);
        ssize_t n = recv(fd, dst + done, len - done, MSG_DONTWAIT);
        if (n > 0)
            done += (size_t)n;
        else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
            op_sleep_ms(1);
        else
            break;
    }
    if (done != len)
        fprintf(stderr, "short read %zu/%zu\n", done, len);
    assert(done == len);
}

static void take(int fd, const uint8_t *expect, size_t len) {
    uint8_t buf[FP_SDWAN_MTU + 24];
    assert(len <= sizeof(buf));
    receive_local(fd, buf, len);
    assert(!memcmp(buf, expect, len));
}

static void stream(bool socks) {
    int fd = local_socket(fp_access_port(access_port, socks ? 0 : 1), 0);
    uint8_t req[] = {5,1,0, 5,1,0,3,8,'c','l','i','e','n','t','-','b',0,80, 'a','b','c'};
    if (socks) {
        assert(send(fd, req, 1, 0) == 1);
        fp_access_pump(access_port);
        assert(send(fd, req + 1, sizeof(req)-1, 0) == sizeof(req)-1);
    } else {
        assert(send(fd, "abc", 3, 0) == 3);
    }
    fp_segment syn = read_ip();
    assert(!syn.udp && syn.flags == FP_SYN && syn.dport == 80 && syn.mss == FP_APP_MSS);
    fp_segment peer = {.src = syn.dst, .dst = syn.src, .sport = syn.dport, .dport = syn.sport,
                       .seq = UINT32_MAX-1, .ack = syn.seq, .flags = FP_SYN|FP_ACK, .window = 4096};
    assert(inject(peer)); /* bad SYN acknowledgement */
    ++peer.ack;
    assert(!inject(peer));
    if (socks)
        take(fd, (uint8_t[]){5,0,5,0,0,1,0,0,0,0,0,0}, 12);
    fp_segment data = read_ip();
    assert(data.seq == peer.ack && data.ack == peer.seq + 1 && data.length == 3 &&
           !memcmp(data.data, "abc", 3));
    if (socks) {
        fp_segment retry = read_ip();
        assert(retry.seq == data.seq && retry.length == 3 && !memcmp(retry.data, "abc", 3));
    }
    peer.flags = FP_ACK;
    peer.ack += 3;
    peer.seq += 1;
    peer.data = (const uint8_t *)"reply";
    peer.length = 5;
    assert(!inject(peer));
    assert(inject(peer)); /* duplicate */
    take(fd, peer.data, peer.length);
    peer.seq += 5;
    assert(read_ip().ack == peer.seq);
    shutdown(fd, SHUT_WR);
    fp_segment fin = read_ip();
    assert(fin.flags == (FP_FIN|FP_ACK) && fin.seq == peer.ack);
    ++peer.ack;
    peer.flags |= FP_FIN;
    peer.length = 0;
    assert(!inject(peer));
    assert(read_ip().ack == peer.seq + 1);
    assert(recv(fd, packet, 1, 0) == 0);
    close(fd);
}

/* Lose an entire burst, then acknowledge just its first retransmission.
 * Later outstanding bytes must resume without waiting for another RTO. */
static void lost_burst(void) {
    int fd = local_socket(fp_access_port(access_port, 1), 0);
    fp_segment syn = read_ip();
    fp_segment peer = {.src = syn.dst, .dst = syn.src, .sport = syn.dport, .dport = syn.sport,
                       .seq = 800, .ack = syn.seq + 1, .flags = FP_SYN|FP_ACK,
                       .mss = 536, .window = 0};
    assert(!inject(peer));
    ++peer.seq;
    peer.flags = FP_ACK;
    assert(read_ip().flags == FP_ACK);
    uint8_t payload[1608];
    for (unsigned i = 0; i < sizeof(payload); ++i)
        payload[i] = (uint8_t)i;
    assert(send(fd, payload, sizeof(payload), 0) == sizeof(payload));
    fp_access_pump(access_port);
    assert(!fp_ip_read(&client->ip_port, client->sdwan, packet));
    peer.window = 4096;
    assert(!inject(peer));
    for (unsigned i = 0; i < 3; ++i) {
        fp_segment seg = read_ip();
        assert(seg.seq == peer.ack + i * 536 && seg.length == 536);
        assert(!memcmp(payload + i * 536, seg.data, seg.length));
    }
    fp_segment first = read_ip();
    assert(first.seq == peer.ack && first.length == 536);
    peer.ack += 536;
    assert(!inject(peer));
    for (unsigned i = 1; i < 3; ++i) {
        int n = fp_ip_read(&client->ip_port, client->sdwan, packet);
        fp_segment seg;
        assert(n == 576 && !fp_segment_decode(&seg, packet, (size_t)n));
        assert(seg.seq == peer.ack + (i - 1) * 536 && seg.length == 536);
        assert(!memcmp(payload + i * 536, seg.data, seg.length));
    }
    peer.ack += 1072;
    peer.flags |= FP_RST;
    assert(!inject(peer));
    assert(recv(fd, packet, 1, 0) <= 0);
    close(fd);
}

/* The reverse path can deliver a later segment (including FIN) first.
 * Exercise wrap, ACK progress behind a gap, overlap and stale ACKs. */
static void reordered(void) {
    int fd = local_socket(fp_access_port(access_port, 1), 0);
    fp_segment syn = read_ip();
    fp_segment peer = {.src = syn.dst, .dst = syn.src, .sport = syn.dport, .dport = syn.sport,
                       .seq = UINT32_MAX - 4, .ack = syn.seq + 1, .flags = FP_SYN|FP_ACK,
                       .window = 4096};
    assert(!inject(peer));
    uint32_t start = ++peer.seq;
    assert(read_ip().ack == start);
    assert(send(fd, "abc", 3, 0) == 3);
    assert(read_ip().length == 3);
    peer.flags = FP_ACK;
    peer.ack += 3;
    peer.seq = start + 32768;
    peer.data = (const uint8_t *)"EFGH";
    peer.length = 4;
    assert(inject(peer)); /* outside the receive window */
    assert(read_ip().ack == start);
    peer.seq = start + 4;
    peer.flags |= FP_FIN;
    assert(!inject(peer));
    assert(read_ip().ack == start);
    assert(!inject(peer)); /* same data twice */
    assert(read_ip().ack == start);
    assert(recv(fd, packet, 1, MSG_DONTWAIT) < 0);
    peer.seq = start + 2;
    peer.flags = FP_ACK;
    peer.ack -= 3; /* delayed data bearing a stale ACK */
    peer.data = (const uint8_t *)"CDEF";
    assert(!inject(peer));
    assert(read_ip().ack == start);
    peer.seq = start;
    peer.data = (const uint8_t *)"ABCD";
    assert(!inject(peer));
    fp_segment ack = read_ip();
    assert(ack.seq == syn.seq + 4 && ack.ack == start + 9);
    take(fd, (const uint8_t *)"ABCDEFGH", 8);
    assert(recv(fd, packet, 1, 0) == 0);
    shutdown(fd, SHUT_WR);
    fp_segment fin = read_ip();
    assert(fin.flags == (FP_FIN|FP_ACK));
    peer.seq = start + 9;
    peer.ack = fin.seq + 1;
    peer.length = 0;
    assert(!inject(peer));
    close(fd);
}

static void fast_retransmit(void) {
    int fd = local_socket(fp_access_port(access_port, 1), 0);
    fp_segment syn = read_ip();
    fp_segment peer = {.src = syn.dst, .dst = syn.src, .sport = syn.dport, .dport = syn.sport,
                       .seq = 900, .ack = syn.seq + 1, .flags = FP_SYN|FP_ACK,
                       .mss = 536, .window = 4096};
    assert(!inject(peer));
    ++peer.seq;
    peer.flags = FP_ACK;
    assert(read_ip().flags == FP_ACK);
    uint8_t payload[2144] = {1};
    assert(send(fd, payload, sizeof(payload), 0) == sizeof(payload));
    for (unsigned i = 0; i < 4; ++i)
        assert(read_ip().seq == peer.ack + i * 536);
    ++peer.window;
    assert(!inject(peer)); /* not a duplicate ACK */
    for (unsigned i = 0; i < 2; ++i)
        assert(!inject(peer));
    assert(!fp_ip_read(&client->ip_port, client->sdwan, packet));
    assert(!inject(peer));
    int n = fp_ip_read(&client->ip_port, client->sdwan, packet);
    fp_segment seg;
    assert(n == 576 && !fp_segment_decode(&seg, packet, (size_t)n));
    assert(seg.seq == peer.ack && !memcmp(seg.data, payload, 536));
    for (unsigned i = 0; i < 5; ++i)
        assert(!inject(peer));
    assert(!fp_ip_read(&client->ip_port, client->sdwan, packet));
    peer.ack += sizeof(payload);
    assert(!inject(peer));
    peer.flags |= FP_RST;
    assert(!inject(peer));
    close(fd);
}

/* A full receive window delivered backwards, crossing the ring and the
 * sequence wrap. An off-sequence reset cannot discard the pending bytes. */
static void reverse_window(void) {
    int fd = local_socket(fp_access_port(access_port, 1), 0);
    fp_segment syn = read_ip();
    fp_segment peer = {.src = syn.dst, .dst = syn.src, .sport = syn.dport, .dport = syn.sport,
                       .seq = UINT32_MAX - 8705, .ack = syn.seq + 1, .flags = FP_SYN|FP_ACK,
                       .window = 4096};
    assert(!inject(peer));
    uint32_t start = ++peer.seq;
    assert(read_ip().ack == start);
    static uint8_t payload[32768], result[32768];
    for (size_t i = 0; i < sizeof(payload); ++i)
        payload[i] = (uint8_t)(i ^ (i >> 9));
    for (int round = 0; round < 3; ++round) {
        for (int i = 31; i >= 0; --i) {
            peer.seq = start + i * 1024;
            peer.data = payload + i * 1024;
            peer.length = 1024;
            peer.flags = FP_ACK;
            assert(!inject(peer));
            if (i == 16) {
                peer.flags |= FP_RST;
                assert(inject(peer));
            }
        }
        start += sizeof(payload);
        assert(read_ip().ack == start);
        receive_local(fd, result, sizeof(result));
        assert(!memcmp(payload, result, sizeof(result)));
    }
    peer.flags = FP_RST|FP_ACK;
    peer.seq = start;
    peer.length = 0;
    assert(!inject(peer));
    close(fd);
}

static void datagrams(void) {
    int fd[2];
    fp_segment out[2];
    for (int i = 0; i < 2; ++i) {
        fd[i] = local_socket(fp_access_port(access_port, 2), 1);
        assert(send(fd[i], "hey", 3, 0) == 3);
        out[i] = read_ip();
        assert(out[i].udp && out[i].dport == 53 && out[i].length == 3);
        assert(!memcmp(out[i].data, "hey", 3));
    }
    assert(out[0].sport != out[1].sport);
    for (int i = 1; i >= 0; --i) {
        uint8_t b = (uint8_t)(i+1);
        fp_segment peer = {.udp = true, .src = out[i].dst, .dst = out[i].src,
                           .sport = 53, .dport = out[i].sport, .data = &b, .length = 1};
        assert(!inject(peer));
        take(fd[i], &b, 1);
        close(fd[i]);
    }
    int control = local_socket(fp_access_port(access_port, 0), 0);
    uint8_t req[] = {5,1,0, 5,3,0,1,0,0,0,0,0,0};
    assert(send(control, req, sizeof(req), 0) == sizeof(req));
    receive_local(control, packet, 12);
    assert(!packet[3]);
    int udp = local_socket((uint16_t)(packet[10]*256 + packet[11]), 1);
    uint8_t msg[] = {0,0,0,1,10,0,0,2,0,53,'a'};
    assert(send(udp, msg, sizeof(msg), 0) == sizeof(msg));
    fp_segment s = read_ip();
    assert(s.udp && s.length == 1 && *s.data == 'a');
    fp_segment peer = {.udp = true, .src = s.dst, .dst = s.src, .sport = 53,
                       .dport = s.sport, .data = msg+10, .length = 1};
    assert(!inject(peer));
    take(udp, msg, sizeof(msg));
    close(control);
    for (int i = 0; i < 20; ++i) {
        fp_access_pump(access_port);
        op_sleep_ms(1);
    }
    assert(inject(peer));
    close(udp);
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    fastp2p_config cfg = {.struct_size = sizeof(cfg), .abi_version = FASTP2P_ABI_VERSION,
                          .gateway_host = "127.0.0.1", .node = "client-a", .token = 1};
    assert(!fastp2p_client_create(&cfg, &client));
    json_object *j = json_tokener_parse(
        "{\"Subnet\":\"10.0.0.0/24\",\"Address\":\"10.0.0.1\","
        "\"Peers\":[{\"Node\":\"client-b\",\"Address\":\"10.0.0.2\",\"Routes\":[\"192.168.1.0/24\"]}]}");
    assert(j && !fp_client_sdwan_config(client, j));
    fp_access_config rules = {0};
    assert(fp_access_add(&rules, FP_ACCESS_SOCKS, "80"));
    assert(fp_access_add(&rules, FP_ACCESS_TCP, "8080::80"));
    assert(fp_access_add(&rules, FP_ACCESS_UDP, "9000:client-b:65536"));
    assert(!fp_access_add(&rules, FP_ACCESS_SOCKS, "1080"));
    assert(fp_access_add(&rules, FP_ACCESS_TCP, "1080:client-b:80"));
    assert(!fp_access_add(&rules, FP_ACCESS_TCP, "8080:10.0.0.2:80"));
    assert(!fp_access_add(&rules, FP_ACCESS_UDP, "8080:client-b:53"));
    for (unsigned i=0;i<rules.count;++i)
        rules.rules[i].port = 0;
    access_port = fp_access_open(client, &rules);
    assert(access_port);
    client->running = 1;
    fp_client_set_auto_port_mapping(client, 1);
    assert(!client->auto_port_mapping);
    assert(fastp2p_client_ip_state(client, NULL) == (FASTP2P_NETWORK_READY | FASTP2P_IP_READY));
    fp_access_target t;
    assert(fp_access_lookup(client, "192.168.1.2", &t));
    assert(fp_access_lookup(client, "10.0.0.1", &t));
    int fd = local_socket(fp_access_port(access_port, 0), 0);
    uint8_t unknown[] = {5,1,0,5,1,0,1,10,0,0,3,0,80};
    assert(send(fd, unknown, sizeof(unknown), 0) == sizeof(unknown));
    take(fd, (uint8_t[]){5,0,5,2,0,1,0,0,0,0,0,0}, 12);
    close(fd);
    stream(true);
    stream(false);
    lost_burst();
    reordered();
    fast_retransmit();
    reverse_window();
    datagrams();
    fd = local_socket(fp_access_port(access_port, 1), 0);
    fp_segment s = read_ip();
    assert(s.flags == FP_SYN);
    packet[22] ^= 1;
    assert(fp_segment_decode(&s, packet, 44));
    strcpy(client->sdwan->peers[0].node, "changed");
    fp_access_pump(access_port);
    assert(recv(fd, packet, 1, 0) <= 0);
    close(fd);
    json_object_put(j);
    fastp2p_client_destroy(client);
    fp_access_close(access_port);
    return 0;
}
