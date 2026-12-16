/* Link only against the public SDK. This also checks the export lists. */
#include "fastp2p.h"
#include <assert.h>
#include <string.h>

static int empty(void *ctx, uint8_t *data, size_t capacity) {
    (void)ctx;
    (void)data;
    (void)capacity;
    return 0;
}

static int reject(void *ctx, const uint8_t *data, size_t length) {
    (void)ctx;
    (void)data;
    (void)length;
    return -1;
}

int main(void) {
    fastp2p_config cfg = {.struct_size = sizeof(cfg), .abi_version = FASTP2P_ABI_VERSION,
                          .gateway_host = "127.0.0.1", .node = "client-a", .token = 1};
    fastp2p_client *client = NULL;
    assert(fastp2p_abi_version() == FASTP2P_ABI_VERSION);
    assert(!fastp2p_client_create(&cfg, &client));
    uint8_t seed[32] = {0};
    assert(fastp2p_client_set_enrollment_seed(client, seed, 32) == FASTP2P_EINVAL);
    memset(seed, 'x', sizeof(seed));
    assert(fastp2p_client_set_enrollment_seed(client, seed, 31) == FASTP2P_EINVAL);
    assert(!fastp2p_client_set_enrollment_seed(client, seed, sizeof(seed)));
    assert(fastp2p_client_probe_peer(client, "") == FASTP2P_EINVAL);
    assert(fastp2p_client_probe_peer(client, "peer") == FASTP2P_ESTATE);
    char json[4096] = "unchanged";
    size_t n;
    assert(fastp2p_client_snapshot(client, NULL, 0, &n) == FASTP2P_ELIMIT);
    assert(n > 1 && n < sizeof(json));
    assert(fastp2p_client_snapshot(client, json, n - 1, &n) == FASTP2P_ELIMIT);
    assert(!strcmp(json, "unchanged"));
    assert(!fastp2p_client_snapshot(client, json, n, &n));
    assert(strlen(json) + 1 == n && strstr(json, "gatewayOnline") && strstr(json, "peers"));
    assert(!strstr(json, "token") && !strstr(json, "xxxx") && !strstr(json, "client-a"));
    assert(!fastp2p_client_set_ip_io(client, empty, reject, NULL));
    uint32_t addr = 42;
    assert(!fastp2p_client_ip_state(client, &addr) && !addr);
    assert(!fastp2p_client_set_ip_io(client, NULL, NULL, NULL));
    fastp2p_client_destroy(client);
    return 0;
}
