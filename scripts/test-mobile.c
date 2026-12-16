/* Mobile resource, scheduler and cancellation contracts. No real routes. */
#include "client.c"
#include <assert.h>

_Static_assert(NT == 2 * FP_SDWAN_MAX_PEERS, "keep two paths for each peer");
_Static_assert(sizeof(fastp2p_client) <= 4 * 1024 * 1024, "mobile baseline grew");
_Static_assert((32 + NP + 96 * NT + NA + NO + SDWAN_LAN_PROBE_SLOTS) *
                   sizeof(struct curl_waitfd) <= 64 * 1024, "mobile poll stack grew");

static void *wake_later(void *ctx) {
    struct timespec ts = {0, 20000000};
    nanosleep(&ts, NULL);
    assert(!fastp2p_client_wake(ctx));
    return NULL;
}

static void wake_test(fastp2p_client *c) {
    pthread_t producer;
    assert(!pthread_create(&producer, NULL, wake_later, c));
    uint64_t start = mono();
    assert(!fastp2p_client_step(c, 1000));
    uint64_t elapsed = (mono() - start) / MS;
    assert(!pthread_join(producer, NULL));
    printf("wake in %" PRIu64 " ms\n", elapsed);
    assert(elapsed < 500);
}

int main(void) {
    const unsigned on = FASTP2P_MOBILE_ONLINE, bg = FASTP2P_MOBILE_BACKGROUND;
    const unsigned low = FASTP2P_MOBILE_LOW_POWER, sleep_flag = FASTP2P_MOBILE_SUSPENDED;
    fastp2p_config cfg = {.struct_size = sizeof(cfg), .abi_version = FASTP2P_ABI_VERSION,
                          .gateway_host = "127.0.0.1", .node = "mobile-a", .token = 1};
    fastp2p_client *c;
    assert(!fastp2p_client_create(&cfg, &c));
    printf("client=%zu slots=%d poll=%zu\n", sizeof(*c), NT,
           (32 + NP + 96 * NT + NA + NO + SDWAN_LAN_PROBE_SLOTS) * sizeof(struct curl_waitfd));
    assert(mobile_wait(c, mono(), 0) == 10);
    assert(fastp2p_client_wake(c) == FASTP2P_ESTATE);
    assert(fastp2p_client_set_mobile_state(c, 0, on) == FASTP2P_EINVAL);
    assert(fastp2p_client_set_mobile_state(c, 1, 16) == FASTP2P_EINVAL);
    assert(!fastp2p_client_set_mobile_state(c, 1, 0));
    assert(!fastp2p_client_start(c) && c->mobile.paused && !c->multi);
    assert(fastp2p_client_start(c) == FASTP2P_ESTATE);
    uint8_t key[32] = {1};
    assert(fastp2p_client_set_enrollment_seed(c, key, 32) == FASTP2P_ESTATE);
    wake_test(c);
    for (int i = 0; i < 100000; ++i)
        assert(!fastp2p_client_wake(c));
    assert(!fastp2p_client_step(c, 0));
    assert(!fastp2p_client_set_mobile_state(c, 2, on | sleep_flag));
    assert(fastp2p_client_set_mobile_state(c, 1, on) == FASTP2P_ESTATE);
    assert(c->mobile.paused && !c->running);
    assert(!fastp2p_client_stop(c));
    assert(!fastp2p_client_set_mobile_state(c, 3, on));
    assert(!c->running && !c->mobile.paused && !c->multi);
    assert(fastp2p_client_step(c, 0) == FASTP2P_ESTATE);

    /* Exercise curl_multi_poll in a quiet backoff window without any sockets. */
    op_once_run(&curl_once, initialize_curl);
    c->multi = curl_multi_init();
    assert(c->multi);
    c->running = c->nat_settled = 1;
    uint64_t now = mono();
    c->reconnect_at = now + 30 * NS;
    assert(mobile_wait(c, now, 0) == 50);
    assert(!fastp2p_client_set_mobile_state(c, 3, on | bg));
    assert(mobile_wait(c, now, 0) == 150);
    assert(!fastp2p_client_set_mobile_state(c, 3, on | bg | low));
    assert(mobile_wait(c, now, 0) == 250);
    assert(!c->mobile.restarts);
    c->reconnect_at = now + 3 * MS;
    assert(mobile_wait(c, now, 0) == 3);
    c->reconnect_at = now + 30 * NS;
    c->tunnels[0].state = T_PUNCH;
    assert(mobile_wait(c, now, 0) == 10);
    c->tunnels[0].state = 0;
    c->login_ok = 1;
    c->heartbeat_at = now - 15 * NS + 7 * MS;
    assert(mobile_wait(c, now, 0) == 7);
    c->login_ok = 0;
    wake_test(c);
    uint64_t start = mono();
    unsigned steps = 0;
    do {
        assert(!fastp2p_client_step(c, 250));
        ++steps;
    } while (mono() - start < NS);
    printf("quiet backoff steps in 1s=%u\n", steps);
    assert(steps <= 8);
    assert(!fastp2p_client_set_mobile_state(c, 4, 0));
    assert(!c->multi && c->mobile.paused);
    int fd = c->mobile.wake[0];
    fastp2p_client_destroy(c);
    assert(fcntl(fd, F_GETFD) < 0 && errno == EBADF);
    return 0;
}
